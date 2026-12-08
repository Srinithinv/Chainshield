import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError } from "../api";
import type {
  AuditEventOut,
  ProjectMemberOut,
  ProjectOut,
  ProjectRole,
} from "../types";
import { AnomalyLab } from "./AnomalyLab";
import { DependencyExplorer } from "./DependencyExplorer";
import { EvidenceAndPqc } from "./EvidenceAndPqc";
import { FindingsBoard } from "./FindingsBoard";
import { ProjectOverview } from "./ProjectOverview";
import { ValidationLab } from "./ValidationLab";

interface ProjectDetailProps {
  project: ProjectOut;
  currentUserId: string;
  currentUserEmail: string;
  onProjectUpdated: (updated: ProjectOut) => void;
  onActivityChange?: () => void;
}

type ProjectTab =
  | "overview"
  | "scans"
  | "findings"
  | "remediation"
  | "anomaly"
  | "validation"
  | "evidence"
  | "members";

const TABS: Array<{ id: ProjectTab; label: string }> = [
  { id: "overview", label: "Overview" },
  { id: "scans", label: "Scans" },
  { id: "findings", label: "Findings" },
  { id: "remediation", label: "Remediation" },
  { id: "anomaly", label: "ML & AST" },
  { id: "validation", label: "Validation" },
  { id: "evidence", label: "Evidence & PQC" },
  { id: "members", label: "Team & Audit" },
];

export function ProjectDetail({
  project,
  currentUserId,
  currentUserEmail,
  onProjectUpdated,
  onActivityChange,
}: ProjectDetailProps) {
  const [section, setSection] = useState<ProjectTab>("overview");
  const [members, setMembers] = useState<ProjectMemberOut[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEventOut[]>([]);
  const [memberEmail, setMemberEmail] = useState("");
  const [memberRole, setMemberRole] = useState<ProjectRole>("security_analyst");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const isOwner = project.my_role === "project_owner";

  async function loadDetails() {
    setError(null);
    try {
      const [mList, aPage] = await Promise.all([
        api.listMembers(project.id),
        api.listProjectAudit(project.id),
      ]);
      setMembers(mList);
      setAuditEvents(aPage.items);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load project details."
      );
    }
  }

  useEffect(() => {
    void loadDetails();
  }, [project.id]);

  async function handleAddMember(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await api.upsertMember(project.id, { email: memberEmail, role: memberRole });
      setMemberEmail("");
      await loadDetails();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not update member.");
    } finally {
      setBusy(false);
    }
  }

  async function handleRemoveMember(userId: string) {
    setError(null);
    try {
      await api.removeMember(project.id, userId);
      await loadDetails();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not remove member.");
    }
  }

  async function handleToggleArchive() {
    setError(null);
    const nextStatus = project.status === "active" ? "archived" : "active";
    try {
      const updated = await api.updateProject(project.id, { status: nextStatus });
      onProjectUpdated(updated);
      await loadDetails();
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to update project status."
      );
    }
  }

  return (
    <div className="space-y-5">
      <div className="relative overflow-hidden rounded-2xl border border-slate-800/90 bg-gradient-to-br from-slate-900/95 via-slate-900/80 to-slate-950 p-6 shadow-xl shadow-black/25">
        <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-emerald-500/60 to-transparent" />
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-xl font-bold tracking-tight text-white">
                {project.name}
              </h2>
              <span className="rounded-full border border-slate-700/80 bg-slate-800/80 px-2.5 py-0.5 text-[11px] font-medium text-slate-200">
                {project.my_role}
              </span>
              <span
                className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                  project.status === "active"
                    ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30"
                    : "bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30"
                }`}
              >
                {project.status}
              </span>
            </div>
            <p className="mt-2 max-w-2xl text-xs leading-relaxed text-slate-400">
              {project.description || "Isolated software supply-chain workspace."}
            </p>
          </div>

          {isOwner && (
            <button
              type="button"
              onClick={handleToggleArchive}
              className="rounded-xl border border-slate-700/80 bg-slate-950/80 px-3.5 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-500 hover:text-white"
            >
              {project.status === "active" ? "Archive Project" : "Restore Project"}
            </button>
          )}
        </div>

        <dl className="mt-5 grid gap-4 border-t border-slate-800/80 pt-4 text-xs sm:grid-cols-3">
          <div>
            <dt className="text-[11px] text-slate-500">Asset Criticality</dt>
            <dd className="mt-1 font-semibold uppercase tracking-wide text-slate-100">
              {project.criticality}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] text-slate-500">Supported Ecosystems</dt>
            <dd className="mt-1 flex flex-wrap gap-1.5">
              {project.ecosystems.map((eco) => (
                <span
                  key={eco}
                  className="rounded-md bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-emerald-300 ring-1 ring-slate-800"
                >
                  {eco}
                </span>
              ))}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] text-slate-500">Authorized Scope Note</dt>
            <dd className="mt-1 text-slate-300">
              {project.authorized_scope_note || "Not specified"}
            </dd>
          </div>
        </dl>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-xl border border-rose-800/80 bg-rose-950/60 px-4 py-2.5 text-xs text-rose-200"
        >
          {error}
        </div>
      )}

      {/* Sleek Segmented Tab Bar */}
      <div className="flex flex-wrap gap-1 rounded-2xl border border-slate-800/80 bg-slate-900/70 p-1.5 text-xs backdrop-blur-sm">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setSection(t.id)}
            className={`rounded-xl px-3.5 py-2 font-medium transition ${
              section === t.id
                ? "bg-gradient-to-r from-emerald-600 to-teal-600 text-white shadow-md shadow-emerald-950/40"
                : "text-slate-400 hover:bg-slate-800/70 hover:text-white"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {section === "overview" ? (
        <ProjectOverview
          projectId={project.id}
          projectName={project.name}
          onNavigateTab={(tab) => setSection(tab)}
        />
      ) : section === "scans" ? (
        <DependencyExplorer
          projectId={project.id}
          myRole={project.my_role}
          onScanComplete={() => {
            void loadDetails();
            onActivityChange?.();
          }}
        />
      ) : section === "findings" || section === "remediation" ? (
        <FindingsBoard
          projectId={project.id}
          myRole={project.my_role}
          members={members}
          mode={section}
          onChanged={() => {
            void loadDetails();
            onActivityChange?.();
          }}
        />
      ) : section === "anomaly" ? (
        <AnomalyLab
          projectId={project.id}
          myRole={project.my_role}
          onChanged={() => {
            void loadDetails();
            onActivityChange?.();
          }}
        />
      ) : section === "validation" ? (
        <ValidationLab
          projectId={project.id}
          myRole={project.my_role}
          userEmail={currentUserEmail}
        />
      ) : section === "evidence" ? (
        <EvidenceAndPqc projectId={project.id} myRole={project.my_role} />
      ) : (
        <div className="grid gap-6 lg:grid-cols-2">
          <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-6">
            <h3 className="text-base font-semibold text-white">
              Project Members ({members.length})
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              Access is isolated per project and enforced server-side.
            </p>

            <ul className="mt-4 divide-y divide-slate-800">
              {members.map((m) => (
                <li
                  key={m.user_id}
                  className="flex items-center justify-between py-2.5 text-xs"
                >
                  <div>
                    <div className="font-medium text-slate-100">
                      {m.full_name}{" "}
                      {m.user_id === currentUserId && (
                        <span className="text-slate-400">(you)</span>
                      )}
                    </div>
                    <div className="text-slate-400">{m.email}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-200">
                      {m.role}
                    </span>
                    {isOwner && (
                      <button
                        type="button"
                        onClick={() => handleRemoveMember(m.user_id)}
                        className="rounded px-2 py-0.5 text-rose-400 hover:bg-rose-950/60"
                      >
                        Remove
                      </button>
                    )}
                  </div>
                </li>
              ))}
            </ul>

            {isOwner && (
              <form
                onSubmit={handleAddMember}
                className="mt-4 space-y-2 border-t border-slate-800 pt-4"
              >
                <div className="text-xs font-medium text-slate-300">
                  Add or Update Member Role
                </div>
                <div className="flex flex-wrap gap-2">
                  <input
                    type="email"
                    required
                    value={memberEmail}
                    onChange={(e) => setMemberEmail(e.target.value)}
                    placeholder="registered-user@example.com"
                    className="min-w-[180px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white focus:border-emerald-500 focus:outline-none"
                  />
                  <select
                    value={memberRole}
                    onChange={(e) => setMemberRole(e.target.value as ProjectRole)}
                    className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  >
                    <option value="security_analyst">security_analyst</option>
                    <option value="auditor">auditor</option>
                    <option value="project_owner">project_owner</option>
                  </select>
                  <button
                    type="submit"
                    disabled={busy}
                    className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    Save
                  </button>
                </div>
              </form>
            )}
          </section>

          <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-6">
            <h3 className="text-base font-semibold text-white">
              Project Audit Trail
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              Append-only log of project actions and denied access attempts.
            </p>

            <div className="mt-4 max-h-72 space-y-2 overflow-y-auto pr-1">
              {auditEvents.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No audit events recorded yet.
                </p>
              ) : (
                auditEvents.map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded-lg border border-slate-800 bg-slate-950 p-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium text-slate-200">
                        {ev.action}
                      </span>
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          ev.outcome === "success"
                            ? "bg-emerald-950 text-emerald-300"
                            : "bg-rose-950 text-rose-300"
                        }`}
                      >
                        {ev.outcome}
                      </span>
                    </div>
                    <div className="mt-1 flex justify-between text-[11px] text-slate-400">
                      <span>{ev.actor_email || "system"}</span>
                      <span>{new Date(ev.timestamp).toLocaleString()}</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
