import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError } from "../api";
import type {
  ProjectRole,
  ValidationJobOut,
  ValidationTargetOut,
} from "../types";

interface ValidationLabProps {
  projectId: string;
  myRole: ProjectRole;
  userEmail: string;
}

export function ValidationLab({
  projectId,
  myRole,
  userEmail,
}: ValidationLabProps) {
  const [targets, setTargets] = useState<ValidationTargetOut[]>([]);
  const [jobs, setJobs] = useState<ValidationJobOut[]>([]);

  const [targetName, setTargetName] = useState("vuln-python-app");
  const [profile, setProfile] = useState<
    "static_secret_and_pattern_check" | "manifest_risk_audit"
  >("static_secret_and_pattern_check");
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [contactEmail, setContactEmail] = useState(userEmail);
  const [timeLimit, setTimeLimit] = useState(10);
  const [justification, setJustification] = useState(
    "Authorized isolated check on intentionally vulnerable lab fixture"
  );

  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const canAct = myRole === "project_owner" || myRole === "security_analyst";

  async function loadAll() {
    setError(null);
    try {
      const [tList, jList] = await Promise.all([
        api.listValidationTargets(),
        api.listValidationJobs(projectId),
      ]);
      setTargets(tList);
      setJobs(jList);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load validation lab."
      );
    }
  }

  useEffect(() => {
    void loadAll();
  }, [projectId]);

  async function handleRequest(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await api.requestValidationJob(projectId, {
        target_name: targetName,
        tool_profile: profile,
        authorization_confirmed: authConfirmed,
        contact_email: contactEmail,
        time_limit_seconds: timeLimit,
        justification,
      });
      setAuthConfirmed(false);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Request failed.");
    } finally {
      setBusy(false);
    }
  }

  async function handleDecision(jobId: string, action: "approve" | "reject") {
    setError(null);
    try {
      if (action === "approve") {
        await api.approveValidationJob(jobId, "Approved via Validation Lab UI");
      } else {
        await api.rejectValidationJob(jobId, "Rejected via Validation Lab UI");
      }
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Decision failed.");
    }
  }

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-sky-900/60 bg-sky-950/20 p-4 text-xs text-sky-200">
        <span className="mr-2 rounded bg-sky-900/80 px-2 py-0.5 text-[10px] font-bold uppercase text-sky-100">
          Isolated &amp; Permission-Gated
        </span>
        Validation checks execute <strong>only</strong> non-destructive, read-only
        rules against allow-listed local lab fixtures. External URLs and arbitrary
        shell commands are strictly blocked.
      </div>

      {error && (
        <div className="rounded-lg border border-rose-800 bg-rose-950/60 px-4 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      {canAct && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-6">
          <h3 className="text-base font-semibold text-white">
            Request Authorized Validation Job
          </h3>
          <form onSubmit={handleRequest} className="mt-4 space-y-4 text-xs">
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-slate-400">
                  Allow-Listed Lab Target
                </label>
                <select
                  value={targetName}
                  onChange={(e) => setTargetName(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                >
                  {targets.map((t) => (
                    <option key={t.target_name} value={t.target_name}>
                      {t.target_name} — {t.description}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="mb-1 block text-slate-400">
                  Non-Destructive Check Profile
                </label>
                <select
                  value={profile}
                  onChange={(e) =>
                    setProfile(
                      e.target.value as
                        | "static_secret_and_pattern_check"
                        | "manifest_risk_audit"
                    )
                  }
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                >
                  <option value="static_secret_and_pattern_check">
                    static_secret_and_pattern_check (AST/Regex patterns)
                  </option>
                  <option value="manifest_risk_audit">
                    manifest_risk_audit (Dependencies &amp; lifecycle hooks)
                  </option>
                </select>
              </div>

              <div>
                <label className="mb-1 block text-slate-400">Contact Email</label>
                <input
                  type="email"
                  required
                  value={contactEmail}
                  onChange={(e) => setContactEmail(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                />
              </div>

              <div>
                <label className="mb-1 block text-slate-400">
                  Time Limit (1–15 seconds)
                </label>
                <input
                  type="number"
                  min={1}
                  max={15}
                  value={timeLimit}
                  onChange={(e) => setTimeLimit(Number(e.target.value))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                />
              </div>
            </div>

            <div>
              <label className="mb-1 block text-slate-400">
                Justification / Scope Notes
              </label>
              <input
                type="text"
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
            </div>

            <label className="flex items-center gap-2 text-slate-200">
              <input
                type="checkbox"
                checked={authConfirmed}
                onChange={(e) => setAuthConfirmed(e.target.checked)}
              />
              I confirm explicit authorization to validate this isolated, user-owned
              lab fixture.
            </label>

            <button
              type="submit"
              disabled={busy}
              className="rounded-lg bg-sky-600 px-4 py-2 font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
            >
              {busy ? "Submitting..." : "Submit Validation Request"}
            </button>
          </form>
        </section>
      )}

      <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-6">
        <h3 className="text-base font-semibold text-white">
          Validation Jobs &amp; Approval Queue ({jobs.length})
        </h3>
        {jobs.length === 0 ? (
          <p className="mt-3 text-xs text-slate-500">
            No validation jobs requested yet.
          </p>
        ) : (
          <div className="mt-4 space-y-4">
            {jobs.map((job) => (
              <div
                key={job.id}
                className="rounded-xl border border-slate-800 bg-slate-950 p-4 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-bold text-white">
                      {job.target_name}
                    </span>
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300">
                      {job.tool_profile}
                    </span>
                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        job.status === "completed"
                          ? "bg-emerald-950 text-emerald-300"
                          : job.status === "rejected"
                            ? "bg-rose-950 text-rose-300"
                            : "bg-amber-950 text-amber-300"
                      }`}
                    >
                      {job.status}
                    </span>
                  </div>

                  {canAct && job.status === "pending_approval" && (
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => void handleDecision(job.id, "approve")}
                        className="rounded bg-emerald-600 px-3 py-1 font-semibold text-white hover:bg-emerald-500"
                      >
                        Approve &amp; Run
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDecision(job.id, "reject")}
                        className="rounded border border-rose-800 px-3 py-1 text-rose-300 hover:bg-rose-950/60"
                      >
                        Reject
                      </button>
                    </div>
                  )}
                </div>

                <div className="mt-1.5 text-[11px] text-slate-400">
                  Scope: <code>{job.approved_scope}</code> • Runner:{" "}
                  {job.tool_version}
                </div>

                {job.logs && (
                  <pre className="mt-3 max-h-48 overflow-auto rounded-lg border border-slate-800 bg-slate-900 p-3 font-mono text-[11px] text-slate-200">
                    {job.logs}
                  </pre>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
