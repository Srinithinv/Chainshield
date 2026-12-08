import { useEffect, useState } from "react";
import { api, ApiError } from "../api";
import type { ProjectPostureOut } from "../types";

interface ProjectOverviewProps {
  projectId: string;
  projectName: string;
  onNavigateTab: (
    tab:
      | "scans"
      | "findings"
      | "remediation"
      | "anomaly"
      | "validation"
      | "evidence"
  ) => void;
}

export function ProjectOverview({
  projectId,
  projectName,
  onNavigateTab,
}: ProjectOverviewProps) {
  const [posture, setPosture] = useState<ProjectPostureOut | null>(null);
  const [exporting, setExporting] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setError(null);
    api
      .getProjectPosture(projectId)
      .then(setPosture)
      .catch((err) =>
        setError(err instanceof ApiError ? err.message : "Failed to load posture.")
      );
  }, [projectId]);

  async function handleExport(fmt: "json" | "csv" | "pdf") {
    setError(null);
    setExporting(fmt);
    try {
      await api.downloadReport(projectId, fmt, projectName);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Report export failed.");
    } finally {
      setExporting(null);
    }
  }

  const openCount = posture?.open_findings ?? 0;
  const fixedCount = posture?.fixed_findings ?? 0;
  const totalFindings = posture?.total_findings ?? 0;
  const peakRisk = posture?.highest_open_risk ?? 0;
  const healthScore =
    posture && posture.scan_count > 0
      ? Math.max(0, Math.round(openCount === 0 ? 100 : 100 - peakRisk * 0.85))
      : 100;

  const fixedPct =
    totalFindings > 0 ? Math.round((fixedCount / totalFindings) * 100) : 0;

  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (healthScore / 100) * circumference;

  const healthColor =
    healthScore >= 80
      ? "text-emerald-400 stroke-emerald-400"
      : healthScore >= 50
        ? "text-amber-400 stroke-amber-400"
        : "text-rose-400 stroke-rose-400";

  return (
    <div className="space-y-5">
      {error && (
        <div className="rounded-xl border border-rose-800/80 bg-rose-950/60 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* Executive KPI Strip */}
      <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-5">
        <div className="cs-card relative overflow-hidden p-4">
          <div className="absolute inset-x-0 top-0 h-0.5 bg-emerald-500/70" />
          <div className="text-[11px] font-medium text-slate-400">
            Completed Scans
          </div>
          <div className="mt-1.5 text-2xl font-bold tabular-nums text-white">
            {posture?.scan_count ?? 0}
          </div>
          <div className="mt-1 truncate text-[11px] text-slate-500">
            {posture?.latest_scan?.filename || "No scans uploaded yet"}
          </div>
        </div>

        <div className="cs-card relative overflow-hidden p-4">
          <div className="absolute inset-x-0 top-0 h-0.5 bg-amber-500/70" />
          <div className="text-[11px] font-medium text-slate-400">
            Open Findings
          </div>
          <div className="mt-1.5 text-2xl font-bold tabular-nums text-amber-300">
            {openCount}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Peak Risk: <span className="font-mono text-slate-300">{peakRisk}</span> / 100
          </div>
        </div>

        <div className="cs-card relative overflow-hidden p-4">
          <div className="absolute inset-x-0 top-0 h-0.5 bg-teal-400/70" />
          <div className="text-[11px] font-medium text-slate-400">
            Verified Fixed
          </div>
          <div className="mt-1.5 text-2xl font-bold tabular-nums text-emerald-400">
            {fixedCount}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Re-scan verified ({fixedPct}%)
          </div>
        </div>

        <div className="cs-card relative overflow-hidden p-4">
          <div className="absolute inset-x-0 top-0 h-0.5 bg-sky-500/70" />
          <div className="text-[11px] font-medium text-slate-400">
            Remediation Tasks
          </div>
          <div className="mt-1.5 text-2xl font-bold tabular-nums text-sky-300">
            {posture?.remediation_tasks ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            {posture?.overdue_tasks ? (
              <span className="font-semibold text-rose-400">
                {posture.overdue_tasks} overdue
              </span>
            ) : (
              "0 overdue tasks"
            )}
          </div>
        </div>

        <div className="cs-card relative overflow-hidden p-4">
          <div className="absolute inset-x-0 top-0 h-0.5 bg-indigo-500/70" />
          <div className="text-[11px] font-medium text-slate-400">
            Signed Attestations
          </div>
          <div className="mt-1.5 text-2xl font-bold tabular-nums text-indigo-300">
            {posture?.attestation_count ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            SHA-256 + ML-DSA-65
          </div>
        </div>
      </div>

      {/* Visual Security Posture Ring + Remediation Progress */}
      <section className="cs-card grid gap-6 p-6 md:grid-cols-[220px_1fr]">
        <div className="flex flex-col items-center justify-center rounded-xl border border-slate-800/80 bg-slate-950/70 p-4">
          <div className="relative flex h-28 w-28 items-center justify-center">
            <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90">
              <circle
                cx="50"
                cy="50"
                r={radius}
                fill="none"
                stroke="currentColor"
                strokeWidth="8"
                className="text-slate-800"
              />
              <circle
                cx="50"
                cy="50"
                r={radius}
                fill="none"
                strokeWidth="8"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
                className={`${healthColor} transition-all duration-500`}
              />
            </svg>
            <div className="absolute text-center">
              <div className={`text-2xl font-extrabold tabular-nums ${healthColor.split(" ")[0]}`}>
                {healthScore}
              </div>
              <div className="text-[10px] uppercase tracking-wider text-slate-500">
                Posture
              </div>
            </div>
          </div>
          <div className="mt-2 text-center text-[11px] text-slate-400">
            {openCount === 0
              ? "Clean open-risk state"
              : `${openCount} active finding(s) tracked`}
          </div>
        </div>

        <div className="flex flex-col justify-between space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Remediation &amp; Verification Progress
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              Proportion of findings proven fixed via follow-up dependency scans vs. open exposure.
            </p>
          </div>

          <div className="space-y-2">
            <div className="flex justify-between text-xs">
              <span className="text-slate-300">
                Verified Fixed:{" "}
                <strong className="font-mono text-emerald-400">{fixedCount}</strong> /{" "}
                <span className="font-mono text-slate-400">{totalFindings}</span>
              </span>
              <span className="font-mono text-xs text-emerald-300">{fixedPct}%</span>
            </div>
            <div className="flex h-3 w-full overflow-hidden rounded-full bg-slate-950 ring-1 ring-slate-800">
              {totalFindings > 0 ? (
                <>
                  <div
                    style={{ width: `${fixedPct}%` }}
                    className="bg-gradient-to-r from-emerald-500 to-teal-400 transition-all duration-500"
                    title={`Verified Fixed: ${fixedCount}`}
                  />
                  <div
                    style={{ width: `${Math.max(0, 100 - fixedPct)}%` }}
                    className="bg-gradient-to-r from-amber-500/80 to-rose-500/80 transition-all duration-500"
                    title={`Open / Unverified: ${Math.max(0, totalFindings - fixedCount)}`}
                  />
                </>
              ) : (
                <div className="w-full bg-slate-800/60" />
              )}
            </div>
            <div className="flex flex-wrap gap-4 text-[11px] text-slate-400">
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-emerald-400" />
                Verified Fixed ({fixedCount})
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-rose-400" />
                Open / In Triage ({openCount})
              </span>
              {posture?.latest_scan && (
                <span className="ml-auto font-mono text-slate-500">
                  Latest scan: {posture.latest_scan.component_count} deps •{" "}
                  {posture.latest_scan.vulnerability_count} CVEs
                </span>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Guided Pipeline + Reports & Connectors */}
      <div className="grid gap-5 lg:grid-cols-[1.4fr_1fr]">
        <section className="cs-card p-6">
          <h3 className="text-base font-semibold text-white">
            ChainShield Security Pipeline
          </h3>
          <p className="mt-1 text-xs text-slate-400">
            Jump directly to any verification stage in this project.
          </p>

          <div className="mt-4 grid gap-3 text-xs sm:grid-cols-2">
            <button
              type="button"
              onClick={() => onNavigateTab("scans")}
              className="group rounded-xl border border-slate-800/90 bg-slate-950/75 p-3.5 text-left transition hover:border-emerald-500/60 hover:bg-slate-900"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-emerald-300">
                  1. Scan &amp; Enrich
                </span>
                <span className="text-slate-600 transition group-hover:translate-x-0.5 group-hover:text-emerald-400">
                  →
                </span>
              </div>
              <p className="mt-1 text-[11px] text-slate-400">
                Upload pip, npm, Go, Cargo, SBOMs, or safe zips and correlate CVEs + KEV.
              </p>
            </button>

            <button
              type="button"
              onClick={() => onNavigateTab("findings")}
              className="group rounded-xl border border-slate-800/90 bg-slate-950/75 p-3.5 text-left transition hover:border-amber-500/60 hover:bg-slate-900"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-amber-300">
                  2. Prioritize &amp; Verify
                </span>
                <span className="text-slate-600 transition group-hover:translate-x-0.5 group-hover:text-amber-400">
                  →
                </span>
              </div>
              <p className="mt-1 text-[11px] text-slate-400">
                Review CISA KEV flags, copy upgrade commands, and verify fixes via re-scan.
              </p>
            </button>

            <button
              type="button"
              onClick={() => onNavigateTab("anomaly")}
              className="group rounded-xl border border-slate-800/90 bg-slate-950/75 p-3.5 text-left transition hover:border-violet-500/60 hover:bg-slate-900"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-violet-300">
                  3. ML &amp; Static AST
                </span>
                <span className="text-slate-600 transition group-hover:translate-x-0.5 group-hover:text-violet-400">
                  →
                </span>
              </div>
              <p className="mt-1 text-[11px] text-slate-400">
                Inspect ML reputation scores, install hooks, and Python/JS AST patterns.
              </p>
            </button>

            <button
              type="button"
              onClick={() => onNavigateTab("validation")}
              className="group rounded-xl border border-slate-800/90 bg-slate-950/75 p-3.5 text-left transition hover:border-sky-500/60 hover:bg-slate-900"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-sky-300">
                  4. Safe Validation Lab
                </span>
                <span className="text-slate-600 transition group-hover:translate-x-0.5 group-hover:text-sky-400">
                  →
                </span>
              </div>
              <p className="mt-1 text-[11px] text-slate-400">
                Run dual-approved read-only rules on isolated test fixtures.
              </p>
            </button>

            <button
              type="button"
              onClick={() => onNavigateTab("evidence")}
              className="group rounded-xl border border-slate-800/90 bg-slate-950/75 p-3.5 text-left transition hover:border-indigo-500/60 hover:bg-slate-900 sm:col-span-2"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-indigo-300">
                  5. Tamper-Evident Evidence &amp; Post-Quantum Signatures
                </span>
                <span className="text-slate-600 transition group-hover:translate-x-0.5 group-hover:text-indigo-400">
                  →
                </span>
              </div>
              <p className="mt-1 text-[11px] text-slate-400">
                Anchor canonical SHA-256 digests and verify NIST FIPS 204 ML-DSA-65 receipts.
              </p>
            </button>
          </div>
        </section>

        <div className="space-y-5">
          {/* Export Reports */}
          <section className="cs-card p-6">
            <h3 className="text-base font-semibold text-white">
              Export Assessment Report
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              Includes scope, findings, CISA KEV flags, and SHA-256 evidence digest.
            </p>
            <div className="mt-4 grid grid-cols-3 gap-2">
              {(["pdf", "csv", "json"] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  disabled={exporting !== null}
                  onClick={() => void handleExport(fmt)}
                  className="rounded-xl border border-slate-700/80 bg-slate-950/90 px-3 py-2.5 text-xs font-semibold uppercase text-slate-100 transition hover:border-emerald-500/70 hover:bg-emerald-950/30 hover:text-emerald-300 disabled:opacity-50"
                >
                  {exporting === fmt ? "..." : fmt}
                </button>
              ))}
            </div>
          </section>

          {/* Connector Health */}
          <section className="cs-card p-6">
            <h3 className="text-base font-semibold text-white">
              Intelligence Connectors
            </h3>
            <div className="mt-3 space-y-2">
              {(posture?.connectors || []).map((c) => (
                <div
                  key={c.connector_name}
                  className="rounded-xl border border-slate-800/90 bg-slate-950/75 p-3 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold uppercase text-white">
                      {c.connector_name}
                    </span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        c.status === "healthy" || c.status === "ready"
                          ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30"
                          : "bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30"
                      }`}
                    >
                      {c.status}
                    </span>
                  </div>
                  <div className="mt-1.5 text-[11px] text-slate-400">
                    Cached: {c.cached_packages} • Advisories: {c.stored_advisories}
                  </div>
                  {c.last_error && (
                    <div className="mt-1 text-[11px] text-amber-300/90">
                      Fallback active: {c.last_error}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
