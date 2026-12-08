# ChainShield Implementation Backlog & Acceptance Criteria

Aligned with *ChainShield Project Master Document v1.0* (Sections 27 & 29).  
Rule: Complete Phases 0–4 end-to-end before Phases 5–8. A milestone is complete only with code, tests, run instructions, and documented limitations.

---

## Phase 0 – Foundation (Current)
- [x] Approve 8 GB RAM-safe architecture ([ADR-001](ADR-001-laptop-safe-stack.md))
- [x] Define architecture diagram & module boundaries ([ARCHITECTURE.md](ARCHITECTURE.md))
- [x] Define threat model ([THREAT_MODEL.md](THREAT_MODEL.md))
- [x] Set up isolated Python `.venv` + FastAPI `/api/v1/health` + `pytest`
- [x] Set up React + TypeScript + Webpack 5 + Tailwind CSS v3 frontend shell
- **Exit Criterion:** Health endpoint and baseline tests pass locally with zero background daemons.

## Phase 1 – Core Platform
- [x] SQLite schema + Alembic migrations (`User`, `RefreshToken`, `Organization`, `Project`, `ProjectMember`, `AuditEvent`)
- [x] `Argon2id` auth, JWT + refresh rotation, RBAC enforcement & IDOR tests
- [x] Project CRUD + membership API + Login/Projects/Admin React UI
- **Exit Criterion:** Users can register/login, create projects, manage role-scoped membership, and verify audit events.

## Phase 2 – Dependency Analysis
- [x] Safe file/SBOM upload validation (size, type, traversal, zip-bomb checks)
- [x] Parsers: `pip` (`requirements.txt`, `pyproject.toml`), `npm` (`package.json`, `package-lock.json`), `CycloneDX` JSON, `SPDX` JSON
- [x] Normalized `Component` (`purl`) + `DependencyEdge` (direct/transitive) + Dependency Explorer UI
- **Exit Criterion:** Known fixture projects match expected component inventories in tests.

## Phase 3 – Vulnerability Intelligence
- [x] `OSV` connector with local SQLite response cache, rate limiting & timestamps
- [x] Version-range matching (PEP 440 + SemVer), deduplication, and source attribution
- [x] Curated precision/recall test cases & Vulnerabilities UI tab
- **Exit Criterion:** Curated affected/unaffected version test cases pass precision/recall assertions.

## Phase 4 – Risk & Remediation (MVP Complete)
- [x] Explainable 0–100 contextual scoring, configurable risk policy, finding workflow, assignments, re-scan comparison
- [x] End-to-end remediation lifecycle & strict closure verification gate demonstrated
- **Exit Criterion:** End-to-end scan → prioritize → remediate → re-scan closure demonstrated.

## Phase 5 – AI / ML Anomaly Scoring
- [x] Documented dataset + metadata feature pipeline (group-split zero leakage)
- [x] Rule baseline vs Logistic Regression / Random Forest / Isolation Forest
- [x] Evaluation report (precision, recall, F1, PR-AUC, ROC-AUC, FPR) + UI feature explanations & human review
- **Exit Criterion:** Reproducible evaluation script/report and advisory UI flags.

## Phase 6 – Safe Validation
- [x] Authorization declaration, allow-list, analyst approval gate, separation of duties & audit trail
- [x] Isolated local runner against intentionally vulnerable sample fixture projects (`fixtures/vulnerable_labs/`)
- **Exit Criterion:** Non-destructive checks execute only on approved local targets with full logs.

## Phase 7 – Integrity, PQC & Quantum Lab
- [x] Canonical report SHA-256 digest + verification & tamper detection endpoint
- [x] Solidity smart contract (`blockchain/contracts/ChainShieldAttestation.sol`), Hardhat tests + graceful local ledger mode
- [x] Standardized `ML-DSA-65 (FIPS 204)` PQC signature PoC with test-vector verification
- [x] Bounded 4-qubit ZZFeatureMap quantum-kernel experiment vs classical RBF-SVM & Random Forest baselines
- **Exit Criterion:** Tamper verification, PQC rejection of modified digests, and reproducible quantum baseline report.

## Phase 8 – Productization
- [x] PDF/CSV/JSON report exports with scope, timestamps, limitations, and evidence hash
- [x] In-app Notifications, Executive Posture dashboard, GitHub Actions CI (`.github/workflows/ci.yml`), and full UI polish
- **Exit Criterion:** Portfolio-ready reproducible release.
