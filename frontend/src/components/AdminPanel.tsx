import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError } from "../api";
import type { AuditEventOut, UserPublic } from "../types";

export function AdminPanel() {
  const [users, setUsers] = useState<UserPublic[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEventOut[]>([]);
  const [weights, setWeights] = useState<Record<string, number>>({
    severity: 35,
    exploit_evidence: 20,
    exposure: 15,
    reachability: 15,
    criticality: 10,
    confidence: 5,
  });
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function loadAdminData() {
    setError(null);
    try {
      const [userPage, auditPage, policy] = await Promise.all([
        api.listUsersAdmin(),
        api.listPlatformAudit(),
        api.getRiskPolicy(),
      ]);
      setUsers(userPage.items);
      setAuditEvents(auditPage.items);
      setWeights(policy.weights);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load admin data.");
    }
  }

  useEffect(() => {
    void loadAdminData();
  }, []);

  async function handleRoleChange(
    userId: string,
    role: "platform_admin" | "member"
  ) {
    setError(null);
    try {
      await api.updateUserRole(userId, role);
      await loadAdminData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Role update failed.");
    }
  }

  async function handleStatusChange(
    userId: string,
    status: "active" | "disabled"
  ) {
    setError(null);
    try {
      await api.updateUserStatus(userId, status);
      await loadAdminData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Status update failed.");
    }
  }

  async function handleSaveWeights(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await api.updateRiskPolicy(weights);
      setNotice("Risk scoring weights updated.");
      await loadAdminData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update policy.");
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
      {notice && (
        <div className="rounded-lg border border-emerald-800 bg-emerald-950/60 px-4 py-2 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-6">
        <h2 className="text-lg font-semibold text-white">
          Configurable Risk Scoring Policy (M14)
        </h2>
        <p className="mt-1 text-xs text-slate-400">
          Adjust relative weights used by the contextual 0–100 priority engine on
          future scans.
        </p>
        <form onSubmit={handleSaveWeights} className="mt-4 space-y-4">
          <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6 text-xs">
            {Object.entries(weights).map(([key, val]) => (
              <label key={key} className="block">
                <span className="mb-1 block capitalize text-slate-400">
                  {key.replace("_", " ")}
                </span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={val}
                  onChange={(e) =>
                    setWeights((prev) => ({
                      ...prev,
                      [key]: Number(e.target.value),
                    }))
                  }
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
                />
              </label>
            ))}
          </div>
          <button
            type="submit"
            className="rounded-lg bg-emerald-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            Save Risk Weights
          </button>
        </form>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <h2 className="text-lg font-semibold text-white">
          User &amp; Role Administration
        </h2>
        <p className="mt-1 text-xs text-slate-400">
          Platform administrators manage global roles and account status without
          implicit access to private project contents.
        </p>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-4">User</th>
                <th className="py-2 pr-4">Global Role</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-2.5 pr-4">
                    <div className="font-medium text-slate-100">{u.full_name}</div>
                    <div className="text-slate-400">{u.email}</div>
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-slate-200">
                    {u.global_role}
                  </td>
                  <td className="py-2.5 pr-4">
                    <span
                      className={`rounded px-2 py-0.5 text-[11px] ${
                        u.status === "active"
                          ? "bg-emerald-950 text-emerald-300"
                          : "bg-rose-950 text-rose-300"
                      }`}
                    >
                      {u.status}
                    </span>
                  </td>
                  <td className="py-2.5 space-x-2">
                    <button
                      type="button"
                      onClick={() =>
                        handleRoleChange(
                          u.id,
                          u.global_role === "platform_admin"
                            ? "member"
                            : "platform_admin"
                        )
                      }
                      className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:border-slate-500"
                    >
                      {u.global_role === "platform_admin"
                        ? "Set Member"
                        : "Set Admin"}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        handleStatusChange(
                          u.id,
                          u.status === "active" ? "disabled" : "active"
                        )
                      }
                      className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:border-slate-500"
                    >
                      {u.status === "active" ? "Disable" : "Activate"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <h2 className="text-lg font-semibold text-white">
          Platform Audit Events
        </h2>
        <div className="mt-4 max-h-80 space-y-2 overflow-y-auto pr-1">
          {auditEvents.map((ev) => (
            <div
              key={ev.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs"
            >
              <div>
                <span className="font-mono font-medium text-slate-100">
                  {ev.action}
                </span>{" "}
                <span className="text-slate-400">
                  by {ev.actor_email || ev.actor_id || "anonymous"}
                </span>
              </div>
              <div className="flex items-center gap-3">
                <span
                  className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                    ev.outcome === "success"
                      ? "bg-emerald-950 text-emerald-300"
                      : "bg-rose-950 text-rose-300"
                  }`}
                >
                  {ev.outcome}
                </span>
                <span className="text-[11px] text-slate-500">
                  {new Date(ev.timestamp).toLocaleString()}
                </span>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
