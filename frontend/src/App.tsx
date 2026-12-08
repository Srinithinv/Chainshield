import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError, getStoredTokens } from "./api";
import { AdminPanel } from "./components/AdminPanel";
import { AuthScreen } from "./components/AuthScreen";
import { ProjectDetail } from "./components/ProjectDetail";
import { ResearchLab } from "./components/ResearchLab";
import type {
  Criticality,
  MeResponse,
  NotificationFeedOut,
  ProjectOut,
} from "./types";

export default function App() {
  const [me, setMe] = useState<MeResponse | null>(null);
  const [projects, setProjects] = useState<ProjectOut[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);
  const [tab, setTab] = useState<"projects" | "research" | "admin">("projects");
  const [notifications, setNotifications] = useState<NotificationFeedOut | null>(
    null
  );
  const [showNotifPopover, setShowNotifPopover] = useState(false);

  const [booting, setBooting] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // New project form state
  const [showCreate, setShowCreate] = useState(false);
  const [projName, setProjName] = useState("");
  const [projDesc, setProjDesc] = useState("");
  const [projCrit, setProjCrit] = useState<Criticality>("medium");
  const [projScope, setProjScope] = useState("Local isolated test fixtures only");
  const [ecoPip, setEcoPip] = useState(true);
  const [ecoNpm, setEcoNpm] = useState(true);
  const [ecoGo, setEcoGo] = useState(true);
  const [ecoCargo, setEcoCargo] = useState(true);

  async function refreshNotifications() {
    try {
      const feed = await api.getNotifications();
      setNotifications(feed);
    } catch {
      // Non-critical
    }
  }

  async function loadWorkspace() {
    setError(null);
    try {
      const [meData, projectPage, feed] = await Promise.all([
        api.me(),
        api.listProjects(),
        api.getNotifications(),
      ]);
      setMe(meData);
      setProjects(projectPage.items);
      setNotifications(feed);
      if (projectPage.items.length > 0 && !selectedProjectId) {
        setSelectedProjectId(projectPage.items[0].id);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Session expired.");
      setMe(null);
    } finally {
      setBooting(false);
    }
  }

  useEffect(() => {
    const { accessToken } = getStoredTokens();
    if (accessToken) {
      void loadWorkspace();
    } else {
      setBooting(false);
    }
  }, []);

  async function handleSignOut() {
    await api.logout();
    setMe(null);
    setProjects([]);
    setNotifications(null);
    setSelectedProjectId(null);
    setTab("projects");
  }

  async function handleCreateProject(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const ecosystems: string[] = [];
    if (ecoPip) ecosystems.push("pip");
    if (ecoNpm) ecosystems.push("npm");
    if (ecoGo) ecosystems.push("go");
    if (ecoCargo) ecosystems.push("cargo");
    if (ecosystems.length === 0) {
      setError("Select at least one supported ecosystem (pip, npm, go, or cargo).");
      return;
    }

    try {
      const created = await api.createProject({
        organization_id: me?.organizations[0]?.id,
        name: projName,
        description: projDesc,
        criticality: projCrit,
        ecosystems,
        authorized_scope_note: projScope,
      });
      setProjects((prev) => [created, ...prev]);
      setSelectedProjectId(created.id);
      setShowCreate(false);
      setProjName("");
      setProjDesc("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not create project.");
    }
  }

  async function handleMarkAllRead() {
    await api.markAllNotificationsRead();
    await refreshNotifications();
  }

  if (booting) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400">
        Loading ChainShield workspace...
      </div>
    );
  }

  if (!me) {
    return <AuthScreen onAuthenticated={() => void loadWorkspace()} />;
  }

  const selectedProject =
    projects.find((p) => p.id === selectedProjectId) ?? null;

  return (
    <div className="cs-backdrop min-h-screen text-slate-100">
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#080d1a]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-3">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-emerald-500/25 to-teal-500/10 text-emerald-400 ring-1 ring-emerald-500/40">
              <svg
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                className="h-4.5 w-4.5"
              >
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-base font-bold tracking-tight text-white">
                  ChainShield
                </span>
                <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                  v1.0
                </span>
              </div>
              <div className="text-[10px] text-slate-500">
                Supply Chain Security &amp; PQC Integrity
              </div>
            </div>
          </div>

          <nav className="flex flex-wrap items-center gap-1.5 text-xs">
            <button
              type="button"
              onClick={() => setTab("projects")}
              className={`rounded-xl px-3.5 py-1.5 font-medium transition ${
                tab === "projects"
                  ? "bg-slate-800 text-white shadow-sm ring-1 ring-slate-700"
                  : "text-slate-400 hover:bg-slate-800/50 hover:text-white"
              }`}
            >
              Workspace
            </button>
            <button
              type="button"
              onClick={() => setTab("research")}
              className={`rounded-xl px-3.5 py-1.5 font-medium transition ${
                tab === "research"
                  ? "bg-indigo-950/90 text-indigo-200 ring-1 ring-indigo-600/50"
                  : "text-slate-400 hover:bg-slate-800/50 hover:text-white"
              }`}
            >
              Quantum &amp; ML Lab
            </button>
            {me.user.global_role === "platform_admin" && (
              <button
                type="button"
                onClick={() => setTab("admin")}
                className={`rounded-xl px-3.5 py-1.5 font-medium transition ${
                  tab === "admin"
                    ? "bg-slate-800 text-white shadow-sm ring-1 ring-slate-700"
                    : "text-slate-400 hover:bg-slate-800/50 hover:text-white"
                }`}
              >
                Admin &amp; Policy
              </button>
            )}

            {/* Notifications Bell */}
            <div className="relative ml-1">
              <button
                type="button"
                onClick={() => setShowNotifPopover((v) => !v)}
                className="relative flex items-center gap-1.5 rounded-xl border border-slate-700/80 bg-slate-900/90 px-3 py-1.5 text-slate-200 transition hover:border-slate-500"
                title="Notifications"
              >
                <svg
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  className="h-3.5 w-3.5 text-slate-300"
                >
                  <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
                  <path d="M13.73 21a2 2 0 0 1-3.46 0" />
                </svg>
                <span>Alerts</span>
                {notifications && notifications.unread_count > 0 && (
                  <span className="rounded-full bg-rose-600 px-1.5 py-0.5 text-[10px] font-bold leading-none text-white">
                    {notifications.unread_count}
                  </span>
                )}
              </button>

              {showNotifPopover && (
                <div className="absolute right-0 mt-2 w-80 rounded-xl border border-slate-800 bg-slate-900 p-4 shadow-2xl">
                  <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                    <span className="font-semibold text-white">
                      Notifications
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleMarkAllRead()}
                      className="text-[11px] text-emerald-400 hover:underline"
                    >
                      Mark all read
                    </button>
                  </div>
                  <div className="mt-2 max-h-64 space-y-2 overflow-y-auto">
                    {!notifications || notifications.items.length === 0 ? (
                      <p className="py-4 text-center text-slate-500">
                        No notifications yet.
                      </p>
                    ) : (
                      notifications.items.map((n) => (
                        <div
                          key={n.id}
                          className={`rounded-lg border p-2.5 ${
                            n.is_read
                              ? "border-slate-800 bg-slate-950/60 text-slate-400"
                              : "border-emerald-900/70 bg-slate-950 text-slate-100"
                          }`}
                        >
                          <div className="font-semibold">{n.title}</div>
                          <div className="mt-0.5 text-[11px] opacity-85">
                            {n.message}
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            <div className="ml-2 border-l border-slate-800 pl-3 text-right">
              <div className="font-medium text-slate-200">
                {me.user.full_name}
              </div>
              <div className="text-[11px] text-slate-400">
                {me.user.global_role}
              </div>
            </div>
            <button
              type="button"
              onClick={() => void handleSignOut()}
              className="ml-1 rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300 hover:border-slate-500"
            >
              Sign Out
            </button>
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-8">
        {error && (
          <div
            role="alert"
            className="mb-6 rounded-lg border border-rose-800 bg-rose-950/60 px-4 py-2 text-xs text-rose-200"
          >
            {error}
          </div>
        )}

        {tab === "admin" ? (
          <AdminPanel />
        ) : tab === "research" ? (
          <ResearchLab />
        ) : (
          <div className="grid gap-6 lg:grid-cols-[260px_1fr]">
            <aside className="space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-400">
                  Projects ({projects.length})
                </h2>
                <button
                  type="button"
                  onClick={() => setShowCreate((v) => !v)}
                  className="rounded-lg bg-emerald-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-emerald-500"
                >
                  {showCreate ? "Close" : "+ New"}
                </button>
              </div>

              {showCreate && (
                <form
                  onSubmit={handleCreateProject}
                  className="space-y-3 rounded-xl border border-slate-800 bg-slate-900 p-4 text-xs"
                >
                  <div className="font-semibold text-white">Create Project</div>
                  <input
                    type="text"
                    required
                    minLength={2}
                    value={projName}
                    onChange={(e) => setProjName(e.target.value)}
                    placeholder="Project name"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                  />
                  <textarea
                    rows={2}
                    value={projDesc}
                    onChange={(e) => setProjDesc(e.target.value)}
                    placeholder="Description"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                  />
                  <select
                    value={projCrit}
                    onChange={(e) => setProjCrit(e.target.value as Criticality)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                  >
                    <option value="low">Criticality: Low</option>
                    <option value="medium">Criticality: Medium</option>
                    <option value="high">Criticality: High</option>
                    <option value="critical">Criticality: Critical</option>
                  </select>
                  <div className="flex flex-wrap items-center gap-3 text-slate-300">
                    <label className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={ecoPip}
                        onChange={(e) => setEcoPip(e.target.checked)}
                      />
                      pip
                    </label>
                    <label className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={ecoNpm}
                        onChange={(e) => setEcoNpm(e.target.checked)}
                      />
                      npm
                    </label>
                    <label className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={ecoGo}
                        onChange={(e) => setEcoGo(e.target.checked)}
                      />
                      go
                    </label>
                    <label className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={ecoCargo}
                        onChange={(e) => setEcoCargo(e.target.checked)}
                      />
                      cargo
                    </label>
                  </div>
                  <input
                    type="text"
                    value={projScope}
                    onChange={(e) => setProjScope(e.target.value)}
                    placeholder="Authorized scope note"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                  />
                  <button
                    type="submit"
                    className="w-full rounded-lg bg-emerald-600 py-1.5 font-semibold text-white hover:bg-emerald-500"
                  >
                    Create
                  </button>
                </form>
              )}

              <div className="space-y-2">
                {projects.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-slate-800 p-4 text-xs text-slate-500">
                    No projects yet. Click &ldquo;+ New&rdquo; to create your first
                    isolated project.
                  </div>
                ) : (
                  projects.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => setSelectedProjectId(p.id)}
                      className={`w-full rounded-xl border p-3.5 text-left transition ${
                        p.id === selectedProjectId
                          ? "border-emerald-500/60 bg-gradient-to-br from-emerald-950/35 to-slate-900 shadow-lg shadow-emerald-950/20"
                          : "border-slate-800/80 bg-slate-900/50 hover:border-slate-700 hover:bg-slate-900/80"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-sm font-semibold text-white">
                          {p.name}
                        </span>
                        <span
                          className={`rounded-md px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                            p.criticality === "critical"
                              ? "bg-rose-500/15 text-rose-300 ring-1 ring-rose-500/30"
                              : p.criticality === "high"
                                ? "bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30"
                                : "bg-slate-800 text-slate-300"
                          }`}
                        >
                          {p.criticality}
                        </span>
                      </div>
                      <div className="mt-2 flex flex-wrap gap-1">
                        {p.ecosystems.map((eco) => (
                          <span
                            key={eco}
                            className="rounded bg-slate-950/80 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300/90 ring-1 ring-slate-800"
                          >
                            {eco}
                          </span>
                        ))}
                      </div>
                      <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                        <span>{p.my_role}</span>
                        <span className="text-emerald-400/90">{p.status}</span>
                      </div>
                    </button>
                  ))
                )}
              </div>
            </aside>

            <section className="min-w-0">
              {selectedProject ? (
                <ProjectDetail
                  project={selectedProject}
                  currentUserId={me.user.id}
                  currentUserEmail={me.user.email}
                  onProjectUpdated={(updated) =>
                    setProjects((prev) =>
                      prev.map((item) => (item.id === updated.id ? updated : item))
                    )
                  }
                  onActivityChange={() => void refreshNotifications()}
                />
              ) : (
                <div className="rounded-xl border border-dashed border-slate-800 p-10 text-center text-sm text-slate-500">
                  Select or create a project to inspect posture, scans, findings,
                  and integrity attestations.
                </div>
              )}
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
