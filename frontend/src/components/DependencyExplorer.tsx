import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError } from "../api";
import type {
  ComponentPage,
  DependencyGraphOut,
  GraphNodeOut,
  ProjectRole,
  ScanOut,
  VulnerabilityPage,
} from "../types";

interface DependencyExplorerProps {
  projectId: string;
  myRole: ProjectRole;
  onScanComplete?: () => void;
}

export function DependencyExplorer({
  projectId,
  myRole,
  onScanComplete,
}: DependencyExplorerProps) {
  const [scans, setScans] = useState<ScanOut[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [componentsPage, setComponentsPage] = useState<ComponentPage | null>(null);
  const [graph, setGraph] = useState<DependencyGraphOut | null>(null);
  const [vulnsPage, setVulnsPage] = useState<VulnerabilityPage | null>(null);

  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [enriching, setEnriching] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<"vulnerabilities" | "inventory" | "graph">(
    "vulnerabilities"
  );

  // Filters
  const [search, setSearch] = useState("");
  const [ecosystem, setEcosystem] = useState("");
  const [directOnly, setDirectOnly] = useState("");
  const [resolutionStatus, setResolutionStatus] = useState("");
  const [vulnSeverity, setVulnSeverity] = useState("");

  const canSubmitScan =
    myRole === "project_owner" || myRole === "security_analyst";

  async function loadScans(selectScanId?: string) {
    try {
      const page = await api.listProjectScans(projectId);
      setScans(page.items);
      if (selectScanId) {
        setSelectedScanId(selectScanId);
      } else if (page.items.length > 0 && !selectedScanId) {
        setSelectedScanId(page.items[0].id);
      } else if (page.items.length === 0) {
        setSelectedScanId(null);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load scans.");
    }
  }

  async function loadScanDetails(scanId: string) {
    try {
      const [compData, graphData, vulnData] = await Promise.all([
        api.listScanComponents(scanId, {
          search: search || undefined,
          ecosystem: ecosystem || undefined,
          direct_only: directOnly || undefined,
          resolution_status: resolutionStatus || undefined,
        }),
        api.getScanGraph(scanId),
        api.listScanVulnerabilities(scanId, {
          severity: vulnSeverity || undefined,
          ecosystem: ecosystem || undefined,
          search: search || undefined,
        }),
      ]);
      setComponentsPage(compData);
      setGraph(graphData);
      setVulnsPage(vulnData);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load scan details."
      );
    }
  }

  useEffect(() => {
    setSelectedScanId(null);
    setComponentsPage(null);
    setGraph(null);
    setVulnsPage(null);
    void loadScans();
  }, [projectId]);

  const selectedScan = scans.find((s) => s.id === selectedScanId) ?? null;

  useEffect(() => {
    if (selectedScanId) {
      void loadScanDetails(selectedScanId);
    }
  }, [selectedScanId, selectedScan?.status, search, ecosystem, directOnly, resolutionStatus, vulnSeverity]);

  // Poll briefly if an active scan is still queued/running
  useEffect(() => {
    if (
      !selectedScan ||
      (selectedScan.status !== "queued" && selectedScan.status !== "running")
    ) {
      return;
    }
    const timer = setTimeout(() => {
      void loadScans(selectedScan.id);
      void loadScanDetails(selectedScan.id);
    }, 1000);
    return () => clearTimeout(timer);
  }, [selectedScan?.id, selectedScan?.status]);

  async function handleUpload(e: FormEvent) {
    e.preventDefault();
    if (!file) return;
    setError(null);
    setUploading(true);
    try {
      const created = await api.submitScan(projectId, file);
      setFile(null);
      await loadScans(created.id);
      onScanComplete?.();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Scan upload failed.");
    } finally {
      setUploading(false);
    }
  }

  async function handleEnrichNow() {
    if (!selectedScanId) return;
    setError(null);
    setEnriching(true);
    try {
      await api.enrichScan(selectedScanId);
      await loadScans(selectedScanId);
      await loadScanDetails(selectedScanId);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to refresh advisories."
      );
    } finally {
      setEnriching(false);
    }
  }

  const nodeById = new Map<string, GraphNodeOut>();
  if (graph) {
    for (const node of graph.nodes) {
      nodeById.set(node.id, node);
    }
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

      {/* New Scan Upload Card */}
      <section className="cs-card p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-white">
              Submit Dependency Scan
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              Drop any manifest, lockfile, SBOM, or safe source archive (max 5 MB).
            </p>
            <div className="mt-2.5 flex flex-wrap gap-1.5 text-[10px] font-mono">
              {[
                "requirements.txt",
                "pyproject.toml",
                "package.json",
                "package-lock.json",
                "go.mod",
                "Cargo.lock",
                "CycloneDX / SPDX",
                ".zip",
              ].map((tag) => (
                <span
                  key={tag}
                  className="rounded-md border border-slate-800 bg-slate-950/90 px-2 py-0.5 text-emerald-300/90"
                >
                  {tag}
                </span>
              ))}
            </div>
            <p className="mt-2 text-[11px] text-slate-500">
              Sample fixtures folder:{" "}
              <code className="text-slate-300">d:\Chainshield Project\fixtures\</code>
            </p>
          </div>
        </div>

        {canSubmitScan ? (
          <form
            onSubmit={handleUpload}
            className="mt-4 flex flex-wrap items-center gap-3 rounded-xl border border-dashed border-slate-700/80 bg-slate-950/60 p-3.5"
          >
            <input
              type="file"
              accept=".txt,.toml,.json,.zip,.mod,.lock"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              className="block flex-1 text-xs text-slate-200 file:mr-3 file:rounded-lg file:border file:border-slate-700 file:bg-slate-800 file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-100 hover:file:bg-slate-700"
            />
            <button
              type="submit"
              disabled={!file || uploading}
              className="rounded-xl bg-gradient-to-r from-emerald-600 to-teal-600 px-4 py-2 text-xs font-semibold text-white shadow-md shadow-emerald-950/40 transition hover:from-emerald-500 hover:to-teal-500 disabled:opacity-50"
            >
              {uploading ? "Scanning..." : "Upload & Scan"}
            </button>
          </form>
        ) : (
          <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-400">
            Read-only reviewer role (<code>auditor</code>): you can inspect completed
            scans and dependency graphs, but cannot submit new scans.
          </div>
        )}
      </section>

      {/* Scan History Selector */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <h3 className="text-base font-semibold text-white">
          Scan History ({scans.length})
        </h3>
        {scans.length === 0 ? (
          <p className="mt-3 text-xs text-slate-500">
            No scans submitted yet. Upload a manifest or SBOM above to build your
            first dependency inventory.
          </p>
        ) : (
          <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {scans.map((scan) => (
              <button
                key={scan.id}
                type="button"
                onClick={() => setSelectedScanId(scan.id)}
                className={`rounded-lg border p-3 text-left text-xs transition ${
                  scan.id === selectedScanId
                    ? "border-emerald-600 bg-slate-950"
                    : "border-slate-800 bg-slate-950/50 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-medium text-white">
                    {scan.scope.filename || scan.input_type}
                  </span>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                      scan.status === "completed"
                        ? "bg-emerald-950 text-emerald-300"
                        : scan.status === "failed"
                          ? "bg-rose-950 text-rose-300"
                          : "bg-amber-950 text-amber-300"
                    }`}
                  >
                    {scan.status}
                  </span>
                </div>
                <div className="mt-1 flex justify-between text-[11px] text-slate-400">
                  <span>
                    {scan.scope.component_count ?? 0} deps
                    {typeof scan.scope.vulnerability_count === "number" && (
                      <span
                        className={
                          scan.scope.vulnerability_count > 0
                            ? " text-rose-300 font-medium"
                            : " text-emerald-300"
                        }
                      >
                        {" "}
                        • {scan.scope.vulnerability_count} CVEs
                      </span>
                    )}
                  </span>
                  <span>{new Date(scan.created_at).toLocaleTimeString()}</span>
                </div>
              </button>
            ))}
          </div>
        )}
      </section>

      {/* Dependency Explorer for Selected Scan */}
      {selectedScan && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h3 className="text-base font-semibold text-white">
                Dependency Explorer — {selectedScan.scope.filename || selectedScan.id}
              </h3>
              <p className="mt-0.5 text-[11px] text-slate-400">
                SHA-256: <span className="font-mono">{selectedScan.input_hash.slice(0, 16)}...</span>{" "}
                • Parser: {selectedScan.parser_version}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {canSubmitScan && (
                <button
                  type="button"
                  disabled={enriching}
                  onClick={() => void handleEnrichNow()}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500 disabled:opacity-50"
                >
                  {enriching ? "Refreshing..." : "Refresh Advisories"}
                </button>
              )}
              <div className="flex rounded-lg bg-slate-950 p-1 text-xs">
                <button
                  type="button"
                  onClick={() => setViewMode("vulnerabilities")}
                  className={`rounded-md px-3 py-1 font-medium ${
                    viewMode === "vulnerabilities"
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:text-white"
                  }`}
                >
                  Vulnerabilities ({vulnsPage?.summary.vulnerability_count ?? 0})
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode("inventory")}
                  className={`rounded-md px-3 py-1 font-medium ${
                    viewMode === "inventory"
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:text-white"
                  }`}
                >
                  Components ({componentsPage?.summary.component_count ?? 0})
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode("graph")}
                  className={`rounded-md px-3 py-1 font-medium ${
                    viewMode === "graph"
                      ? "bg-slate-800 text-white"
                      : "text-slate-400 hover:text-white"
                  }`}
                >
                  Edges ({graph?.edges.length ?? 0})
                </button>
              </div>
            </div>
          </div>

          {selectedScan.scope.warnings && selectedScan.scope.warnings.length > 0 && (
            <div className="rounded-lg border border-amber-800/70 bg-amber-950/40 p-3 text-xs text-amber-200">
              <div className="font-semibold">
                Parse Notices ({selectedScan.scope.warnings.length})
              </div>
              <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px] text-amber-200/90">
                {selectedScan.scope.warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </div>
          )}

          {componentsPage && (
            <div className="grid gap-3 sm:grid-cols-4">
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                <div className="text-[11px] text-slate-400">Total Components</div>
                <div className="mt-1 text-xl font-bold text-white">
                  {componentsPage.summary.component_count}
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                <div className="text-[11px] text-slate-400">Direct</div>
                <div className="mt-1 text-xl font-bold text-emerald-400">
                  {componentsPage.summary.direct_count}
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                <div className="text-[11px] text-slate-400">Transitive</div>
                <div className="mt-1 text-xl font-bold text-sky-400">
                  {componentsPage.summary.transitive_count}
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                <div className="text-[11px] text-slate-400">Unresolved</div>
                <div className="mt-1 text-xl font-bold text-amber-400">
                  {componentsPage.summary.unresolved_count}
                </div>
              </div>
            </div>
          )}

          {viewMode === "vulnerabilities" ? (
            <div className="space-y-4">
              <div className="rounded-lg border border-slate-800 bg-slate-950/80 px-3 py-2 text-[11px] text-slate-400">
                <strong className="text-slate-200">Intelligence Note:</strong>{" "}
                An absent advisory is not proof that a package is safe. Unresolved
                version ranges (
                {vulnsPage?.summary.unresolved_skipped ?? 0} in this scan) are
                skipped until pinned via a lockfile or SBOM.
              </div>

              {vulnsPage?.summary.warnings && vulnsPage.summary.warnings.length > 0 && (
                <div className="rounded-lg border border-amber-800/70 bg-amber-950/40 px-3 py-2 text-[11px] text-amber-200">
                  {vulnsPage.summary.warnings.join(" • ")}
                </div>
              )}

              {vulnsPage && (
                <div className="grid gap-3 sm:grid-cols-4">
                  {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const).map((sev) => (
                    <div
                      key={sev}
                      className="rounded-lg border border-slate-800 bg-slate-950 p-3"
                    >
                      <div className="text-[11px] text-slate-400">{sev}</div>
                      <div
                        className={`mt-1 text-xl font-bold ${
                          sev === "CRITICAL"
                            ? "text-rose-400"
                            : sev === "HIGH"
                              ? "text-orange-400"
                              : sev === "MEDIUM"
                                ? "text-amber-300"
                                : "text-sky-300"
                        }`}
                      >
                        {vulnsPage.summary.severity_counts[sev] ?? 0}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              <div className="flex flex-wrap gap-2 text-xs">
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search CVE, advisory ID, or package..."
                  className="min-w-[200px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white focus:border-emerald-500 focus:outline-none"
                />
                <select
                  value={vulnSeverity}
                  onChange={(e) => setVulnSeverity(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                >
                  <option value="">All Severities</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
                <select
                  value={ecosystem}
                  onChange={(e) => setEcosystem(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                >
                  <option value="">All Ecosystems</option>
                  <option value="pip">pip</option>
                  <option value="npm">npm</option>
                </select>
              </div>

              {!vulnsPage || vulnsPage.items.length === 0 ? (
                <div className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-xs text-slate-400">
                  No known advisories matched for the current filter.
                </div>
              ) : (
                <div className="space-y-2">
                  {vulnsPage.items.map((v) => (
                    <div
                      key={v.id}
                      className="rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`rounded px-2 py-0.5 text-[10px] font-bold uppercase ${
                              v.severity === "CRITICAL"
                                ? "bg-rose-950 text-rose-300 ring-1 ring-rose-800"
                                : v.severity === "HIGH"
                                  ? "bg-orange-950 text-orange-300 ring-1 ring-orange-800"
                                  : v.severity === "MEDIUM"
                                    ? "bg-amber-950 text-amber-300 ring-1 ring-amber-800"
                                    : "bg-sky-950 text-sky-300 ring-1 ring-sky-800"
                            }`}
                          >
                            {v.severity}
                            {v.cvss_score !== null ? ` (${v.cvss_score})` : ""}
                          </span>
                          <span className="font-mono font-semibold text-white">
                            {v.advisory_id}
                          </span>
                          {v.aliases.map((alias) => (
                            <span
                              key={alias}
                              className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                            >
                              {alias}
                            </span>
                          ))}
                        </div>
                        <span className="text-[11px] text-slate-400">
                          source: <code className="text-slate-200">{v.source_attribution}</code> •
                          confidence: {v.match_confidence}
                        </span>
                      </div>

                      <p className="mt-2 text-slate-200">{v.summary}</p>

                      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-2 text-[11px] text-slate-400">
                        <div>
                          Package:{" "}
                          <span className="font-mono text-white">
                            {v.package_name}@{v.installed_version}
                          </span>{" "}
                          ({v.direct_flag ? "direct" : `transitive d=${v.depth}`})
                          {v.fixed_version && (
                            <span className="ml-2 text-emerald-300">
                              • Fixed in: <code>{v.fixed_version}</code>
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-3">
                          {v.cwe_ids.length > 0 && (
                            <span className="font-mono">{v.cwe_ids.join(", ")}</span>
                          )}
                          <span>
                            Retrieved {new Date(v.retrieved_at).toLocaleDateString()}
                          </span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : viewMode === "inventory" ? (
            <>
              <div className="flex flex-wrap gap-2 text-xs">
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search package name or purl..."
                  className="min-w-[200px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white focus:border-emerald-500 focus:outline-none"
                />
                <select
                  value={ecosystem}
                  onChange={(e) => setEcosystem(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                >
                  <option value="">All Ecosystems</option>
                  <option value="pip">pip</option>
                  <option value="npm">npm</option>
                  <option value="unknown">unknown</option>
                </select>
                <select
                  value={directOnly}
                  onChange={(e) => setDirectOnly(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                >
                  <option value="">Direct &amp; Transitive</option>
                  <option value="true">Direct Only</option>
                  <option value="false">Transitive Only</option>
                </select>
                <select
                  value={resolutionStatus}
                  onChange={(e) => setResolutionStatus(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                >
                  <option value="">All Resolution States</option>
                  <option value="resolved">Resolved</option>
                  <option value="unresolved">Unresolved</option>
                </select>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3">Package</th>
                      <th className="py-2 pr-3">Version</th>
                      <th className="py-2 pr-3">Ecosystem</th>
                      <th className="py-2 pr-3">Type / Depth</th>
                      <th className="py-2 pr-3">License</th>
                      <th className="py-2">purl</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {!componentsPage || componentsPage.items.length === 0 ? (
                      <tr>
                        <td
                          colSpan={6}
                          className="py-6 text-center text-slate-500"
                        >
                          No components match the current filters.
                        </td>
                      </tr>
                    ) : (
                      componentsPage.items.map((c) => (
                        <tr key={`${c.component_id}-${c.source_file}`}>
                          <td className="py-2 pr-3 font-medium text-white">
                            {c.package_name}
                            <div className="text-[10px] text-slate-500">
                              {c.source_file}
                            </div>
                          </td>
                          <td className="py-2 pr-3">
                            {c.resolution_status === "resolved" ? (
                              <span className="font-mono text-slate-200">
                                {c.version}
                              </span>
                            ) : (
                              <span className="rounded bg-amber-950 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
                                unresolved ({c.raw_spec || "unpinned"})
                              </span>
                            )}
                          </td>
                          <td className="py-2 pr-3 font-mono text-emerald-300">
                            {c.ecosystem}
                          </td>
                          <td className="py-2 pr-3">
                            <span
                              className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                                c.direct_flag
                                  ? "bg-emerald-950 text-emerald-300"
                                  : "bg-sky-950 text-sky-300"
                              }`}
                            >
                              {c.direct_flag ? "direct" : "transitive"} (d={c.depth})
                            </span>
                          </td>
                          <td className="py-2 pr-3 text-slate-300">
                            {c.license_id || "—"}
                          </td>
                          <td className="py-2 font-mono text-[11px] text-slate-400">
                            {c.purl}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
              {!graph || graph.edges.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No dependency edges recorded for this scan.
                </p>
              ) : (
                graph.edges.map((edge, idx) => {
                  const parent = edge.parent_component_id
                    ? nodeById.get(edge.parent_component_id)
                    : null;
                  const child = nodeById.get(edge.child_component_id);
                  return (
                    <div
                      key={`${edge.parent_component_id ?? "root"}-${edge.child_component_id}-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-2 font-mono">
                        <span className="text-slate-400">
                          {parent
                            ? `${parent.package_name}@${parent.version}`
                            : "Project Root"}
                        </span>
                        <span className="text-emerald-400">→</span>
                        <span className="font-semibold text-white">
                          {child
                            ? `${child.package_name}@${child.version}`
                            : edge.child_component_id}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400">
                        depth {edge.depth} • {edge.source_file}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
