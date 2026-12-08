# ChainShield Threat Model (Phase 0 Baseline)

Aligned with *ChainShield Project Master Document v1.0* (Sections 8, 12, 21, 24).

---

## 1. Assets to Protect
1. User credentials, password hashes, JWT signing secrets, and PQC/blockchain local dev keys.
2. Project isolation boundaries (scans, findings, uploaded manifests/archives, reports).
3. Integrity of audit logs (`AuditEvent`) and assessment evidence digests.
4. Host workstation stability and filesystem boundaries (preventing path escape, archive bombs, or rogue execution).

---

## 2. Threats & Required Controls

| ID | Threat | Attack Surface | Mitigation / Control | Verification Phase |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | **Broken Access Control / IDOR** | `/api/v1/projects/{id}`, `/scans/{id}`, `/findings/{id}` | Server-side RBAC + explicit project membership check on every query; deny-by-default. | Phase 1 |
| **T-02** | **Credential / Token Compromise** | Login, session refresh | `Argon2id` password hashing, rate-limited login, short-lived JWTs + refresh rotation, env-only signing secrets. | Phase 1 |
| **T-03** | **Upload Abuse (Path Traversal / Zip Bomb)** | M3 manifest/archive/SBOM upload | Strict extension & MIME allow-list, max file size & decompressed ratio caps, canonical path normalization rejecting `..`/absolute paths, no symlinks. | Phase 2 |
| **T-04** | **SSRF via Repository URL** | M3 repository URL ingestion | Strict HTTPS allow-list, DNS/IP check blocking loopback/link-local/private RFC1918/metadata IPs, redirect disabled or re-validated. | Phase 2 |
| **T-05** | **Malicious Package Metadata / Prompt Injection** | Package names, READMEs, advisory text | Treat all external text as untrusted data; parameterized SQL (ORM), HTML escaping in React, strict input schemas; sanitize/isolate before any future AI summary. | Phase 2–5 |
| **T-06** | **Unauthorized or Destructive Validation** | M8 validation runner | Explicit authorization record, allow-listed local lab target paths/URLs only, analyst approval gate, non-destructive checks only, hard subprocess timeout, no arbitrary shell strings (`shell=False`). | Phase 6 |
| **T-07** | **Hash Canonicalization / Replay / On-Chain Leak** | M11 blockchain attestation | Deterministic JSON canonicalization before SHA-256; store only `(hash, assessmentId, schemaVersion, timestamp)` on-chain; reject duplicate/unauthorized submissions. | Phase 7 |
| **T-08** | **Weak or Custom Cryptography** | M12a PQC module | Use vetted standardized PQC library only; never expose private keys in DB tables or API responses; clearly mark local dev keys as non-production. | Phase 7 |
| **T-09** | **Misleading Claims / Unverified Closure** | M9, M13, UI | Closure requires re-scan or documented risk acceptance with expiry; UI labels distinguish facts vs heuristics vs ML scores. | Phase 4–5 |
