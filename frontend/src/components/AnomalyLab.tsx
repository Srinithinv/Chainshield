import { useEffect, useState } from "react";
import { api, ApiError } from "../api";
import type { ModelAssessmentOut, ProjectRole, ScanOut } from "../types";

interface AnomalyLabProps {
  projectId: string;
  myRole: ProjectRole;
  onChanged?: () => void;
}

export function AnomalyLab({ projectId, myRole, onChanged }: AnomalyLabProps) {
  const [scans, setScans] = useState<ScanOut[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>("");
  const [assessments, setAssessments] = useState<ModelAssessmentOut[]>([]);
  const [reviewNote, setReviewNote] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canAct = myRole === "project_owner" || myRole === "security_analyst";
  const selectedScan = scans.find((s) => s.id === selectedScanId);
  const behavioralSignals = selectedScan?.scope?.behavioral_signals ?? [];

  useEffect(() => {
    setError(null);
    api
      .listProjectScans(projectId)
      .then((page) => {
        setScans(page.items);
        if (page.items.length > 0) {
          setSelectedScanId(page.items[0].id);
        } else {
          setSelectedScanId("");
          setAssessments([]);
        }
      })
      .catch((err) =>
        setError(err instanceof ApiError ? err.message : "Failed to load scans.")
      );
  }, [projectId]);

  async function loadAssessments(scanId: string) {
    if (!scanId) return;
    try {
      const items = await api.listScanAnomalies(scanId);
      setAssessments(items);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load ML assessments."
      );
    }
  }

  useEffect(() => {
    if (selectedScanId) {
      void loadAssessments(selectedScanId);
    }
  }, [selectedScanId]);

  async function handleRunAssess() {
    if (!selectedScanId) return;
    setError(null);
    setBusy(true);
    try {
      const res = await api.assessScanAnomalies(selectedScanId);
      setAssessments(res);
      onChanged?.();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Anomaly scoring failed.");
    } finally {
      setBusy(false);
    }
  }

  async function handleReview(
    assessmentId: string,
    review_status: "confirmed_suspicious" | "benign_false_positive"
  ) {
    setError(null);
    try {
      await api.reviewAnomaly(assessmentId, {
        review_status,
        review_note: reviewNote[assessmentId] || "",
      });
      await loadAssessments(selectedScanId);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to save review.");
    }
  }

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-violet-900/60 bg-violet-950/20 p-4 text-xs text-violet-200">
        <span className="mr-2 rounded bg-violet-900/80 px-2 py-0.5 text-[10px] font-bold uppercase text-violet-100">
          ML Advisory Only
        </span>
        Anomaly and reputation scores assist human investigation using transparent
        package metadata signals (typosquatting similarity, abnormal version jumps,
        install hooks, metadata gaps). <strong>Scores never prove malicious intent.</strong>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-800 bg-rose-950/60 px-4 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-white">
              Package Reputation &amp; Anomaly Scoring
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              Try uploading{" "}
              <code className="text-violet-300">
                fixtures/sample-suspicious-lock.json
              </code>{" "}
              in Scans, then run ML scoring here.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={selectedScanId}
              onChange={(e) => setSelectedScanId(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white"
            >
              {scans.length === 0 ? (
                <option value="">No scans available</option>
              ) : (
                scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.scope.filename || s.id.slice(0, 8)} (
                    {s.scope.component_count ?? 0} deps)
                  </option>
                ))
              )}
            </select>
            {canAct && (
              <button
                type="button"
                disabled={!selectedScanId || busy}
                onClick={() => void handleRunAssess()}
                className="rounded-lg bg-violet-600 px-3.5 py-1.5 font-semibold text-white hover:bg-violet-500 disabled:opacity-50"
              >
                {busy ? "Scoring..." : "Run Anomaly Analysis"}
              </button>
            )}
          </div>
        </div>

        {assessments.length === 0 ? (
          <div className="mt-6 rounded-lg border border-dashed border-slate-800 p-8 text-center text-xs text-slate-500">
            No ML assessments saved for this scan yet. Click &ldquo;Run Anomaly
            Analysis&rdquo; above.
          </div>
        ) : (
          <div className="mt-6 space-y-4">
            {assessments.map((a) => {
              const pct = Math.round(a.score * 100);
              const flagged = a.score >= 0.65;
              return (
                <div
                  key={a.id}
                  className={`rounded-xl border p-4 text-xs ${
                    flagged
                      ? "border-violet-700/80 bg-slate-950"
                      : "border-slate-800 bg-slate-950/70"
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-bold text-white">
                          {a.package_name}@{a.version}
                        </span>
                        <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                          {a.ecosystem}
                        </span>
                        <span
                          className={`rounded px-2 py-0.5 text-[10px] font-bold ${
                            flagged
                              ? "bg-violet-950 text-violet-300 ring-1 ring-violet-700"
                              : "bg-slate-800 text-slate-300"
                          }`}
                        >
                          ML Score: {pct}% (Rule: {Math.round(a.rule_score * 100)}%)
                        </span>
                        <span className="rounded bg-slate-900 px-2 py-0.5 text-[10px] text-slate-400">
                          Confidence: {Math.round(a.confidence * 100)}%
                        </span>
                      </div>
                      {a.explanation.typosquat_target && (
                        <div className="mt-1.5 text-amber-300">
                          Similarity alert: resembles popular package{" "}
                          <code>{a.explanation.typosquat_target}</code>
                        </div>
                      )}
                      {a.explanation.rule_reasons &&
                        a.explanation.rule_reasons.length > 0 && (
                          <div className="mt-1 text-slate-300">
                            Signals: {a.explanation.rule_reasons.join(" • ")}
                          </div>
                        )}
                    </div>

                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        a.review_status === "confirmed_suspicious"
                          ? "bg-rose-950 text-rose-300"
                          : a.review_status === "benign_false_positive"
                            ? "bg-emerald-950 text-emerald-300"
                            : "bg-amber-950 text-amber-300"
                      }`}
                    >
                      {a.review_status.replace(/_/g, " ")}
                    </span>
                  </div>

                  {/* Feature Contributions */}
                  <div className="mt-3 grid gap-2 sm:grid-cols-5">
                    {(a.explanation.top_feature_contributions || []).map((fc) => (
                      <div
                        key={fc.feature}
                        className="rounded border border-slate-800 bg-slate-900/60 p-2"
                      >
                        <div className="truncate text-[10px] text-slate-400">
                          {fc.feature}
                        </div>
                        <div className="mt-0.5 flex justify-between font-mono text-[11px]">
                          <span className="text-slate-200">{fc.value}</span>
                          <span
                            className={
                              fc.contribution >= 0
                                ? "text-violet-300"
                                : "text-emerald-300"
                            }
                          >
                            {fc.contribution >= 0 ? "+" : ""}
                            {fc.contribution}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[9px] text-slate-500">
                          {fc.available ? "observed" : "default fallback"}
                        </div>
                      </div>
                    ))}
                  </div>

                  {canAct && (
                    <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-800/80 pt-3">
                      <input
                        type="text"
                        value={reviewNote[a.id] ?? a.review_note}
                        onChange={(e) =>
                          setReviewNote((prev) => ({
                            ...prev,
                            [a.id]: e.target.value,
                          }))
                        }
                        placeholder="Human review note..."
                        className="min-w-[200px] flex-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-white"
                      />
                      <button
                        type="button"
                        onClick={() =>
                          void handleReview(a.id, "confirmed_suspicious")
                        }
                        className="rounded border border-rose-800 bg-rose-950/60 px-2.5 py-1 text-[11px] font-medium text-rose-200 hover:bg-rose-900/60"
                      >
                        Confirm Suspicious
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          void handleReview(a.id, "benign_false_positive")
                        }
                        className="rounded border border-emerald-800 bg-emerald-950/60 px-2.5 py-1 text-[11px] font-medium text-emerald-200 hover:bg-emerald-900/60"
                      >
                        Mark Benign / FP
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Static Code AST & Install-Hook Behavioral Signals */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold text-white">
              Static Code AST &amp; Install-Hook Signals ({behavioralSignals.length})
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              Read-only inspection of Python AST patterns (<code>eval</code>/<code>exec</code>,{" "}
              <code>shell=True</code>, credential reads) and <code>package.json</code> install hooks.
            </p>
          </div>
        </div>

        {behavioralSignals.length === 0 ? (
          <p className="mt-4 text-xs text-slate-500">
            No install-hook or static AST behavioral signals recorded for this scan.
            Upload a <code>package.json</code> with scripts or a safe <code>.zip</code> archive to inspect code.
          </p>
        ) : (
          <div className="mt-4 space-y-2">
            {behavioralSignals.map((sig, idx) => (
              <div
                key={`${sig.file}-${sig.rule_id}-${sig.line}-${idx}`}
                className="rounded-lg border border-amber-900/60 bg-slate-950 p-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                        sig.severity === "HIGH"
                          ? "bg-rose-950 text-rose-300"
                          : sig.severity === "MEDIUM"
                            ? "bg-amber-950 text-amber-300"
                            : "bg-slate-800 text-slate-300"
                      }`}
                    >
                      {sig.severity}
                    </span>
                    <span className="font-mono font-semibold text-white">
                      {sig.rule_id}
                    </span>
                    <span className="text-[11px] text-slate-400">
                      {sig.file}:{sig.line}
                    </span>
                  </div>
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300">
                    {sig.category}
                  </span>
                </div>
                <p className="mt-1.5 text-slate-300">{sig.detail}</p>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
