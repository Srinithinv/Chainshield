import { useEffect, useState } from "react";
import { api, ApiError } from "../api";
import type {
  AttestationOut,
  AttestationVerifyOut,
  ProjectRole,
  ScanOut,
} from "../types";

interface EvidenceAndPqcProps {
  projectId: string;
  myRole: ProjectRole;
}

export function EvidenceAndPqc({ projectId, myRole }: EvidenceAndPqcProps) {
  const [scans, setScans] = useState<ScanOut[]>([]);
  const [selectedScanId, setSelectedScanId] = useState("");
  const [signWithPqc, setSignWithPqc] = useState(true);
  const [attestations, setAttestations] = useState<AttestationOut[]>([]);
  const [verifyResult, setVerifyResult] = useState<
    Record<string, AttestationVerifyOut>
  >({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canCreate = myRole === "project_owner" || myRole === "security_analyst";

  async function loadAll() {
    setError(null);
    try {
      const [sPage, aList] = await Promise.all([
        api.listProjectScans(projectId),
        api.listAttestations(projectId),
      ]);
      setScans(sPage.items);
      if (sPage.items.length > 0 && !selectedScanId) {
        setSelectedScanId(sPage.items[0].id);
      }
      setAttestations(aList);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load attestations."
      );
    }
  }

  useEffect(() => {
    setSelectedScanId("");
    setVerifyResult({});
    void loadAll();
  }, [projectId]);

  async function handleCreate() {
    if (!selectedScanId) return;
    setError(null);
    setBusy(true);
    try {
      await api.createAttestation(projectId, {
        scan_id: selectedScanId,
        sign_with_pqc: signWithPqc,
      });
      await loadAll();
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Attestation creation failed."
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleVerify(attId: string, tamper = false) {
    setError(null);
    try {
      const res = await api.verifyAttestation(
        attId,
        tamper ? '{"tampered_by_test":true}' : undefined
      );
      setVerifyResult((prev) => ({ ...prev, [attId]: res }));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Verification failed.");
    }
  }

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-indigo-900/60 bg-indigo-950/20 p-4 text-xs text-indigo-200">
        <span className="mr-2 rounded bg-indigo-900/80 px-2 py-0.5 text-[10px] font-bold uppercase text-indigo-100">
          Off-Chain Privacy + Post-Quantum Signing
        </span>
        Full assessment reports stay protected off-chain. Only the minimal{" "}
        <code>SHA-256</code> digest, assessment ID, schema version, and timestamp
        are anchored—paired with classical-hardware{" "}
        <strong>NIST FIPS 204 ML-DSA-65</strong> signatures.
      </div>

      {error && (
        <div className="rounded-lg border border-rose-800 bg-rose-950/60 px-4 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      {canCreate && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-6">
          <h3 className="text-base font-semibold text-white">
            Create Tamper-Evident Attestation
          </h3>
          <p className="mt-1 text-xs text-slate-400">
            Canonicalizes the scan assessment report, anchors its SHA-256 digest
            (using local Hardhat RPC when active or local tamper-evident ledger
            mode), and signs with ML-DSA-65.
          </p>

          <div className="mt-4 flex flex-wrap items-center gap-3 text-xs">
            <select
              value={selectedScanId}
              onChange={(e) => setSelectedScanId(e.target.value)}
              className="min-w-[220px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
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

            <label className="flex items-center gap-2 text-slate-200">
              <input
                type="checkbox"
                checked={signWithPqc}
                onChange={(e) => setSignWithPqc(e.target.checked)}
              />
              Sign with ML-DSA-65 (PQC)
            </label>

            <button
              type="button"
              disabled={!selectedScanId || busy}
              onClick={() => void handleCreate()}
              className="rounded-lg bg-indigo-600 px-4 py-2 font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {busy ? "Attesting..." : "Create Attestation"}
            </button>
          </div>
        </section>
      )}

      <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-6">
        <h3 className="text-base font-semibold text-white">
          Recorded Attestations ({attestations.length})
        </h3>
        {attestations.length === 0 ? (
          <p className="mt-3 text-xs text-slate-500">
            No attestations created yet.
          </p>
        ) : (
          <div className="mt-4 space-y-4">
            {attestations.map((att) => {
              const ver = verifyResult[att.id];
              return (
                <div
                  key={att.id}
                  className="rounded-xl border border-slate-800 bg-slate-950 p-4 text-xs space-y-3"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                          {att.digest_algorithm}
                        </span>
                        <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                          {att.ledger_mode}
                        </span>
                        {att.signatures.map((sig) => (
                          <span
                            key={sig.id}
                            className="rounded bg-indigo-950 px-2 py-0.5 text-[10px] font-semibold text-indigo-300 ring-1 ring-indigo-800"
                          >
                            {sig.algorithm} • {sig.verification_status}
                          </span>
                        ))}
                      </div>
                      <div className="mt-2 font-mono text-[11px] text-slate-300 break-all">
                        Digest: {att.digest}
                      </div>
                      <div className="mt-1 font-mono text-[11px] text-slate-500">
                        Ledger Tx: {att.ledger_tx_id} • Chain: {att.chain_id}
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => void handleVerify(att.id, false)}
                        className="rounded-lg bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500"
                      >
                        Verify Integrity
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleVerify(att.id, true)}
                        className="rounded-lg border border-amber-800 px-3 py-1.5 text-amber-300 hover:bg-amber-950/40"
                      >
                        Simulate Tamper Test
                      </button>
                    </div>
                  </div>

                  {ver && (
                    <div
                      className={`rounded-lg border p-3 ${
                        ver.overall_valid
                          ? "border-emerald-800 bg-emerald-950/40 text-emerald-200"
                          : "border-rose-800 bg-rose-950/40 text-rose-200"
                      }`}
                    >
                      <div className="font-bold">
                        {ver.overall_valid
                          ? "VERIFIED: Off-chain report matches anchored digest & ML-DSA-65 signature."
                          : "TAMPER DETECTED: Digest or ML-DSA-65 signature mismatch!"}
                      </div>
                      <div className="mt-1 font-mono text-[11px]">
                        Digest Match: {String(ver.digest_matches)} • PQC Signature
                        Valid: {String(ver.pqc_signature_valid)}
                      </div>
                      <div className="mt-1 text-[11px] opacity-80">
                        {ver.notice}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
