import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError } from "../api";
import type {
  FindingDetailOut,
  FindingPage,
  FindingStatus,
  ProjectMemberOut,
  ProjectRole,
  RemediationStatus,
  RemediationTaskOut,
  ScanDiffOut,
  ScanOut,
} from "../types";

interface FindingsBoardProps {
  projectId: string;
  myRole: ProjectRole;
  members: ProjectMemberOut[];
  mode: "findings" | "remediation";
  onChanged?: () => void;
}

export function FindingsBoard({
  projectId,
  myRole,
  members,
  mode,
  onChanged,
}: FindingsBoardProps) {
  const [findingsPage, setFindingsPage] = useState<FindingPage | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [detail, setDetail] = useState<FindingDetailOut | null>(null);
  const [tasks, setTasks] = useState<RemediationTaskOut[]>([]);
  const [scans, setScans] = useState<ScanOut[]>([]);

  const [statusFilter, setStatusFilter] = useState("");
  const [priorityFilter, setPriorityFilter] = useState("");
  const [search, setSearch] = useState("");

  // Triage form state
  const [triageStatus, setTriageStatus] = useState<FindingStatus>("open");
  const [triageAssignee, setTriageAssignee] = useState("");
  const [triageRationale, setTriageRationale] = useState("");
  const [acceptExpiry, setAcceptExpiry] = useState("");
  const [commentBody, setCommentBody] = useState("");

  // Scan diff state
  const [baseScanId, setBaseScanId] = useState("");
  const [targetScanId, setTargetScanId] = useState("");
  const [scanDiff, setScanDiff] = useState<ScanDiffOut | null>(null);

  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const canTriage = myRole === "project_owner" || myRole === "security_analyst";

  const upgradeCommands: string[] = [];
  const seenUpgradeKeys = new Set<string>();
  for (const f of findingsPage?.items ?? []) {
    if (f.status !== "open" && f.status !== "in_progress") continue;
    const fixVer = f.explanation?.fixed_version;
    const pkg = f.package_name;
    const eco = f.ecosystem;
    if (!fixVer || !pkg || !eco) continue;
    const key = `${eco}:${pkg}:${fixVer}`;
    if (seenUpgradeKeys.has(key)) continue;
    seenUpgradeKeys.add(key);
    if (eco === "pip") upgradeCommands.push(`pip install ${pkg}==${fixVer}`);
    else if (eco === "npm") upgradeCommands.push(`npm install ${pkg}@${fixVer}`);
    else if (eco === "go") {
      const vTag = fixVer.startsWith("v") ? fixVer : `v${fixVer}`;
      upgradeCommands.push(`go get ${pkg}@${vTag}`);
    } else if (eco === "cargo") {
      upgradeCommands.push(`cargo update -p ${pkg} --precise ${fixVer}`);
    }
  }

  async function loadAll() {
    setError(null);
    try {
      const [fPage, rTasks, sPage] = await Promise.all([
        api.listProjectFindings(projectId, {
          status: statusFilter || undefined,
          priority: priorityFilter || undefined,
          search: search || undefined,
        }),
        api.listRemediationTasks(projectId),
        api.listProjectScans(projectId),
      ]);
      setFindingsPage(fPage);
      setTasks(rTasks);
      setScans(sPage.items);
      if (fPage.items.length > 0 && !selectedFindingId) {
        setSelectedFindingId(fPage.items[0].id);
      }
      if (sPage.items.length >= 2 && !baseScanId && !targetScanId) {
        setTargetScanId(sPage.items[0].id);
        setBaseScanId(sPage.items[1].id);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load findings.");
    }
  }

  async function loadDetail(findingId: string) {
    try {
      const d = await api.getFindingDetail(findingId);
      setDetail(d);
      setTriageStatus(d.status);
      setTriageAssignee(d.assignee_id ?? "");
      setTriageRationale(d.triage_rationale ?? "");
      setAcceptExpiry(
        d.accepted_risk_expires_at ? d.accepted_risk_expires_at.slice(0, 10) : ""
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load finding detail.");
    }
  }

  useEffect(() => {
    setSelectedFindingId(null);
    setDetail(null);
    setScanDiff(null);
    void loadAll();
  }, [projectId]);

  useEffect(() => {
    void loadAll();
  }, [statusFilter, priorityFilter, search]);

  useEffect(() => {
    if (selectedFindingId) {
      void loadDetail(selectedFindingId);
    }
  }, [selectedFindingId]);

  async function handleSaveTriage(e: FormEvent) {
    e.preventDefault();
    if (!detail) return;
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      await api.updateFindingTriage(detail.id, {
        status: triageStatus,
        assignee_id: triageAssignee,
        triage_rationale: triageRationale,
        accepted_risk_expires_at:
          triageStatus === "accepted_risk" && acceptExpiry
            ? new Date(`${acceptExpiry}T23:59:59Z`).toISOString()
            : null,
      });
      setNotice("Finding triage updated.");
      await loadAll();
      await loadDetail(detail.id);
      onChanged?.();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update triage.");
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateRemediation() {
    if (!detail) return;
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      await api.createRemediationTask(detail.id, {
        assignee_id: triageAssignee || null,
      });
      setNotice("Remediation task created.");
      await loadAll();
      await loadDetail(detail.id);
      onChanged?.();
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to create remediation task."
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleAddComment(e: FormEvent) {
    e.preventDefault();
    if (!detail || !commentBody.trim()) return;
    setError(null);
    try {
      await api.addFindingComment(detail.id, commentBody);
      setCommentBody("");
      await loadDetail(detail.id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to post comment.");
    }
  }

  async function handleTaskStatus(taskId: string, nextStatus: RemediationStatus) {
    setError(null);
    setNotice(null);
    try {
      await api.updateRemediationTask(taskId, { status: nextStatus });
      setNotice(`Task updated to ${nextStatus}.`);
      await loadAll();
      if (detail) await loadDetail(detail.id);
      onChanged?.();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update task.");
    }
  }

  async function handleCompareScans(e: FormEvent) {
    e.preventDefault();
    if (!baseScanId || !targetScanId) return;
    setError(null);
    try {
      const diff = await api.getScanDiff(projectId, baseScanId, targetScanId);
      setScanDiff(diff);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to compare scans.");
    }
  }

  if (mode === "remediation") {
    return (
      <div className="space-y-6">
        {error && (
          <div className="rounded-lg border border-rose-800 bg-rose-950/60 px-4 py-2 text-xs text-rose-200">
            {error}
          </div>
        )}
        {notice && (
          <div className="rounded-lg border border-emerald-800 bg-emerald-950/60 px-4 py-2 text-xs text-emerald-200">
            {notice}
          </div>
        )}

        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
          <h3 className="text-base font-semibold text-white">
            Remediation Board ({tasks.length})
          </h3>
          <p className="mt-1 text-xs text-slate-400">
            Closure requires an updated scan verifying the vulnerable component was
            upgraded or removed (Workflow C).
          </p>

          {tasks.length === 0 ? (
            <p className="mt-4 text-xs text-slate-500">
              No remediation tasks created yet. Open any finding in &ldquo;Findings
              &amp; Risk&rdquo; and click &ldquo;Create Remediation Task&rdquo;.
            </p>
          ) : (
            <div className="mt-4 space-y-3">
              {tasks.map((t) => {
                const isOverdue =
                  t.due_date &&
                  t.status !== "verified_closed" &&
                  new Date(t.due_date) < new Date();
                return (
                  <div
                    key={t.id}
                    className="rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-200">
                            {t.finding_priority}
                          </span>
                          <span className="font-semibold text-white">{t.title}</span>
                          <span
                            className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                              t.status === "verified_closed"
                                ? "bg-emerald-950 text-emerald-300"
                                : t.status === "completed"
                                  ? "bg-sky-950 text-sky-300"
                                  : "bg-amber-950 text-amber-300"
                            }`}
                          >
                            {t.status}
                          </span>
                          {isOverdue && (
                            <span className="rounded bg-rose-950 px-1.5 py-0.5 text-[10px] text-rose-300">
                              OVERDUE
                            </span>
                          )}
                        </div>
                        <p className="mt-1.5 text-slate-300">{t.guidance}</p>
                        {t.resolution && (
                          <p className="mt-1 text-[11px] text-emerald-300">
                            Verification: {t.resolution}
                          </p>
                        )}
                      </div>

                      {canTriage && t.status !== "verified_closed" && (
                        <div className="flex flex-wrap gap-1.5">
                          {t.status === "open" && (
                            <button
                              type="button"
                              onClick={() => void handleTaskStatus(t.id, "in_progress")}
                              className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:border-slate-500"
                            >
                              Start Work
                            </button>
                          )}
                          {t.status !== "completed" && (
                            <button
                              type="button"
                              onClick={() => void handleTaskStatus(t.id, "completed")}
                              className="rounded bg-sky-700 px-2 py-1 text-[11px] font-medium text-white hover:bg-sky-600"
                            >
                              Ready for Re-Scan
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                    <div className="mt-2 flex flex-wrap justify-between gap-2 border-t border-slate-800/80 pt-2 text-[11px] text-slate-400">
                      <span>Owner: {t.assignee_email || "Unassigned"}</span>
                      <span>
                        {t.closed_scan_id
                          ? `Verified in scan ${t.closed_scan_id.slice(0, 8)}`
                          : t.due_date
                            ? `Due ${new Date(t.due_date).toLocaleDateString()}`
                            : "No due date"}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Copy-Paste Upgrade Advisor */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-base font-semibold text-white">
                Copy-Paste Upgrade Advisor ({upgradeCommands.length})
              </h3>
              <p className="mt-1 text-xs text-slate-400">
                Ready-to-run remediation commands derived from open findings with known safe versions.
              </p>
            </div>
            {upgradeCommands.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard?.writeText(upgradeCommands.join("\n"));
                  setNotice("Upgrade commands copied to clipboard.");
                }}
                className="rounded-lg border border-emerald-700 bg-emerald-950/60 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-900/60"
              >
                Copy All Commands
              </button>
            )}
          </div>
          {upgradeCommands.length === 0 ? (
            <p className="mt-3 text-xs text-slate-500">
              No pending open upgrades with fixed versions detected.
            </p>
          ) : (
            <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-emerald-300">
              {upgradeCommands.join("\n")}
            </pre>
          )}
        </section>

        {/* Scan Comparison (Before vs. After) */}
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
          <h3 className="text-base font-semibold text-white">
            Scan Comparison (Before vs. After Re-Scan)
          </h3>
          <p className="mt-1 text-xs text-slate-400">
            Compare two scans to inspect upgraded packages and verified fixed findings.
            Try uploading <code className="text-emerald-300">fixtures/sample-requirements-fixed.txt</code>{" "}
            after <code className="text-slate-200">sample-requirements.txt</code>.
          </p>

          <form
            onSubmit={handleCompareScans}
            className="mt-4 flex flex-wrap items-center gap-2 text-xs"
          >
            <select
              value={baseScanId}
              onChange={(e) => setBaseScanId(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
            >
              <option value="">Base scan (before)</option>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.scope.filename || s.id.slice(0, 8)} ({new Date(s.created_at).toLocaleTimeString()})
                </option>
              ))}
            </select>
            <span className="text-slate-400">→</span>
            <select
              value={targetScanId}
              onChange={(e) => setTargetScanId(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
            >
              <option value="">Target scan (after)</option>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.scope.filename || s.id.slice(0, 8)} ({new Date(s.created_at).toLocaleTimeString()})
                </option>
              ))}
            </select>
            <button
              type="submit"
              disabled={!baseScanId || !targetScanId}
              className="rounded-lg bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              Compare Scans
            </button>
          </form>

          {scanDiff && (
            <div className="mt-4 grid gap-4 sm:grid-cols-2 text-xs">
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                <div className="font-semibold text-emerald-300">
                  Upgraded Components ({scanDiff.upgraded_components.length})
                </div>
                <ul className="mt-2 space-y-1 font-mono text-[11px] text-slate-300">
                  {scanDiff.upgraded_components.length === 0 ? (
                    <li className="text-slate-500">None</li>
                  ) : (
                    scanDiff.upgraded_components.map((u) => (
                      <li key={u.package_name}>
                        {u.package_name}: {u.from_version} → {u.to_version}
                      </li>
                    ))
                  )}
                </ul>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                <div className="font-semibold text-emerald-300">
                  Verified Fixed CVEs ({scanDiff.fixed_findings.length})
                </div>
                <ul className="mt-2 space-y-1 font-mono text-[11px] text-slate-300">
                  {scanDiff.fixed_findings.length === 0 ? (
                    <li className="text-slate-500">None</li>
                  ) : (
                    scanDiff.fixed_findings.map((f) => (
                      <li key={f.key}>
                        {f.package_name}: {f.advisory_id} ({f.severity})
                      </li>
                    ))
                  )}
                </ul>
              </div>
            </div>
          )}
        </section>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {error && (
        <div
          role="alert"
          className="rounded-lg border border-rose-800 bg-rose-950/60 px-4 py-2 text-xs text-rose-200"
        >
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-lg border border-emerald-800 bg-emerald-950/60 px-4 py-2 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {/* Summary Bar */}
      {findingsPage && (
        <div className="grid gap-3 sm:grid-cols-5">
          {(["P1", "P2", "P3", "P4"] as const).map((p) => (
            <div
              key={p}
              className="rounded-lg border border-slate-800 bg-slate-900/70 p-3"
            >
              <div className="text-[11px] text-slate-400">Open {p}</div>
              <div className="mt-1 text-xl font-bold text-white">
                {findingsPage.summary.open_by_priority[p] ?? 0}
              </div>
            </div>
          ))}
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
            <div className="text-[11px] text-slate-400">Verified Fixed</div>
            <div className="mt-1 text-xl font-bold text-emerald-400">
              {findingsPage.summary.by_status["fixed"] ?? 0}
            </div>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-wrap gap-2 text-xs">
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search finding title, package, or CVE..."
          className="min-w-[200px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white focus:border-emerald-500 focus:outline-none"
        />
        <select
          value={priorityFilter}
          onChange={(e) => setPriorityFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
        >
          <option value="">All Priorities</option>
          <option value="P1">P1 (80–100)</option>
          <option value="P2">P2 (60–79)</option>
          <option value="P3">P3 (35–59)</option>
          <option value="P4">P4 (&lt;35)</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
        >
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="in_progress">In Progress</option>
          <option value="resolved_pending_verify">Pending Re-Scan</option>
          <option value="fixed">Verified Fixed</option>
          <option value="accepted_risk">Accepted Risk</option>
          <option value="false_positive">False Positive</option>
        </select>
      </div>

      <div className="grid gap-6 lg:grid-cols-[1fr_1.15fr]">
        {/* Findings List */}
        <div className="space-y-2 max-h-[640px] overflow-y-auto pr-1">
          {!findingsPage || findingsPage.items.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">
              No findings yet. Upload a scan (or click &ldquo;Refresh Advisories&rdquo;
              on an older scan) to generate prioritized findings.
            </div>
          ) : (
            findingsPage.items.map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setSelectedFindingId(f.id)}
                className={`w-full rounded-xl border p-3.5 text-left text-xs transition ${
                  f.id === selectedFindingId
                    ? "border-emerald-600 bg-slate-900"
                    : "border-slate-800 bg-slate-900/50 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                        f.priority === "P1"
                          ? "bg-rose-950 text-rose-300"
                          : f.priority === "P2"
                            ? "bg-orange-950 text-orange-300"
                            : "bg-amber-950 text-amber-300"
                      }`}
                    >
                      {f.priority} • {f.risk_score}
                    </span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                      {f.status}
                    </span>
                    {f.explanation?.is_kev && (
                      <span className="rounded bg-rose-700 px-1.5 py-0.5 text-[10px] font-bold text-white">
                        CISA KEV
                      </span>
                    )}
                  </div>
                  <span className="text-[11px] text-slate-400">
                    {f.assignee_email || "Unassigned"}
                  </span>
                </div>
                <div className="mt-1.5 font-medium text-white">{f.title}</div>
              </button>
            ))
          )}
        </div>

        {/* Finding Detail & Risk Explanation */}
        <div>
          {detail ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-5 text-xs">
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                      Risk Score: {detail.risk_score} / 100 ({detail.priority})
                    </span>
                    {detail.explanation.is_kev && (
                      <span className="rounded bg-rose-700 px-2 py-0.5 text-[10px] font-bold uppercase text-white">
                        CISA KEV EXPLOITED
                      </span>
                    )}
                  </div>
                  <span className="text-[11px] text-slate-400">
                    Status: <strong className="text-white">{detail.status}</strong>
                  </span>
                </div>
                <h3 className="mt-2 text-base font-bold text-white">
                  {detail.title}
                </h3>
                <div className="mt-2 space-y-1">
                  <div className="h-2 w-full overflow-hidden rounded-full bg-slate-950 ring-1 ring-slate-800">
                    <div
                      style={{ width: `${Math.min(100, Math.max(0, detail.risk_score))}%` }}
                      className={`h-full transition-all duration-300 ${
                        detail.risk_score >= 80
                          ? "bg-gradient-to-r from-rose-500 to-red-400"
                          : detail.risk_score >= 60
                            ? "bg-gradient-to-r from-orange-500 to-amber-400"
                            : "bg-gradient-to-r from-emerald-500 to-teal-400"
                      }`}
                    />
                  </div>
                </div>
                {detail.explanation.is_kev && detail.explanation.kev_details && (
                  <p className="mt-2 rounded-lg border border-rose-800 bg-rose-950/40 p-2.5 text-rose-200">
                    <strong>Active Exploitation Alert (CISA KEV):</strong>{" "}
                    {detail.explanation.kev_details.vulnerability_name || detail.explanation.kev_details.cve_id}{" "}
                    (Added {detail.explanation.kev_details.date_added || "known"} • Ransomware:{" "}
                    {detail.explanation.kev_details.known_ransomware_campaign_use || "Unknown"})
                  </p>
                )}
                {detail.explanation.recommended_action && (
                  <p className="mt-2 rounded-lg border border-emerald-900/60 bg-emerald-950/30 p-2.5 text-emerald-200">
                    <strong>Recommended Action:</strong>{" "}
                    {detail.explanation.recommended_action}
                  </p>
                )}
                {detail.explanation.closure_verification && (
                  <p className="mt-2 rounded-lg border border-emerald-800 bg-emerald-950/50 p-2.5 text-emerald-200">
                    <strong>Verified Fixed:</strong>{" "}
                    {detail.explanation.closure_verification.reason}
                  </p>
                )}
              </div>

              {/* Explainable Factor Breakdown */}
              <div>
                <div className="mb-2 font-semibold text-slate-200">
                  Explainable Risk Contributions
                </div>
                <div className="space-y-2">
                  {(detail.explanation.factors || []).map((fac) => (
                    <div
                      key={fac.factor}
                      className="rounded-lg border border-slate-800 bg-slate-950 p-2.5"
                    >
                      <div className="flex justify-between font-medium">
                        <span className="capitalize text-slate-200">
                          {fac.factor.replace("_", " ")} (weight {fac.weight_pct}%)
                        </span>
                        <span className="font-mono text-emerald-300">
                          +{fac.contribution} pts
                        </span>
                      </div>
                      <div className="mt-1 text-[11px] text-slate-400">
                        {fac.evidence}
                      </div>
                    </div>
                  ))}
                </div>
                {detail.explanation.disclaimer && (
                  <p className="mt-2 text-[10px] text-slate-500">
                    {detail.explanation.disclaimer}
                  </p>
                )}
              </div>

              {/* Triage & Remediation Controls */}
              {canTriage && (
                <form
                  onSubmit={handleSaveTriage}
                  className="space-y-3 border-t border-slate-800 pt-4"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white">
                      Triage &amp; Ownership
                    </span>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleCreateRemediation()}
                      className="rounded-lg border border-emerald-700 bg-emerald-950/60 px-2.5 py-1 text-[11px] font-medium text-emerald-200 hover:bg-emerald-900/60"
                    >
                      + Create Remediation Task
                    </button>
                  </div>

                  <div className="grid gap-2 sm:grid-cols-2">
                    <select
                      value={triageStatus}
                      onChange={(e) =>
                        setTriageStatus(e.target.value as FindingStatus)
                      }
                      className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                    >
                      <option value="open">open</option>
                      <option value="in_progress">in_progress</option>
                      <option value="resolved_pending_verify">
                        resolved_pending_verify
                      </option>
                      <option value="fixed">fixed (requires re-scan)</option>
                      <option value="accepted_risk">accepted_risk</option>
                      <option value="false_positive">false_positive</option>
                    </select>

                    <select
                      value={triageAssignee}
                      onChange={(e) => setTriageAssignee(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                    >
                      <option value="">Unassigned</option>
                      {members.map((m) => (
                        <option key={m.user_id} value={m.user_id}>
                          {m.full_name} ({m.role})
                        </option>
                      ))}
                    </select>
                  </div>

                  {(triageStatus === "accepted_risk" ||
                    triageStatus === "false_positive" ||
                    triageRationale) && (
                    <textarea
                      rows={2}
                      value={triageRationale}
                      onChange={(e) => setTriageRationale(e.target.value)}
                      placeholder="Rationale (required for false_positive or accepted_risk)..."
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                    />
                  )}

                  {triageStatus === "accepted_risk" && (
                    <div>
                      <label className="mb-1 block text-[11px] text-slate-400">
                        Risk Acceptance Expiry Date
                      </label>
                      <input
                        type="date"
                        value={acceptExpiry}
                        onChange={(e) => setAcceptExpiry(e.target.value)}
                        className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                      />
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={busy}
                    className="rounded-lg bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    Save Triage
                  </button>
                </form>
              )}

              {/* Comments */}
              <div className="border-t border-slate-800 pt-4">
                <div className="font-semibold text-slate-200">
                  Analyst Notes ({detail.comments.length})
                </div>
                <div className="mt-2 space-y-1.5">
                  {detail.comments.map((c) => (
                    <div
                      key={c.id}
                      className="rounded border border-slate-800 bg-slate-950 p-2"
                    >
                      <div className="text-slate-200">{c.body}</div>
                      <div className="mt-0.5 text-[10px] text-slate-500">
                        {c.author_email || "user"} •{" "}
                        {new Date(c.created_at).toLocaleString()}
                      </div>
                    </div>
                  ))}
                </div>
                {canTriage && (
                  <form onSubmit={handleAddComment} className="mt-2 flex gap-2">
                    <input
                      type="text"
                      value={commentBody}
                      onChange={(e) => setCommentBody(e.target.value)}
                      placeholder="Add triage note..."
                      className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-white"
                    />
                    <button
                      type="submit"
                      className="rounded-lg border border-slate-700 px-3 py-1 text-slate-200 hover:border-slate-500"
                    >
                      Post
                    </button>
                  </form>
                )}
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-dashed border-slate-800 p-8 text-center text-xs text-slate-500">
              Select a finding to inspect its explainable risk breakdown and triage
              controls.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
