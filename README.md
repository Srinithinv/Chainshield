# ChainShield

**An AI-Driven Software Supply Chain Security, Vulnerability Intelligence, and Quantum-Resilient Integrity Platform**

[![Backend Tests](https://img.shields.io/badge/pytest-27%20passed-10b981?style=flat-square)](backend/tests)
[![Python](https://img.shields.io/badge/Python-3.12-3776ab?style=flat-square)](backend/requirements.txt)
[![React + TypeScript](https://img.shields.io/badge/Frontend-React%2019%20%2B%20TypeScript-06b6d4?style=flat-square)](frontend/package.json)
[![PQC](https://img.shields.io/badge/PQC-NIST%20FIPS%20204%20ML--DSA--65-6366f1?style=flat-square)](backend/app/modules/attestation/pqc.py)

ChainShield is a full-stack, local-first **Software Supply Chain Security (SSCS)** platform built to inspect third-party dependencies, correlate known vulnerabilities with **CISA KEV** active-exploit intelligence, detect suspicious packages and install-hook payloads via **Machine Learning & static AST inspection**, enforce **mandatory re-scan proof before closing findings**, and seal assessment reports with **SHA-256 digests + Post-Quantum (`ML-DSA-65`) signatures**.

Designed to run smoothly on an **8 GB RAM workstation** with zero Docker, PostgreSQL, or Redis background daemons ([ADR-001](docs/ADR-001-laptop-safe-stack.md)).

---

## Table of Contents
1. [Key Problems Solved](#1-key-problems-solved)
2. [Architecture & Tech Stack](#2-architecture--tech-stack)
3. [Implemented Capabilities (Phases 0–8)](#3-implemented-capabilities-phases-08)
4. [Security Controls & Guardrails](#4-security-controls--guardrails)
5. [Repository Structure](#5-repository-structure)
6. [Getting Started (Windows PowerShell)](#6-getting-started-windows-powershell)
7. [CLI Scanner Usage](#7-cli-scanner-usage)
8. [Measured Evaluation Benchmarks](#8-measured-evaluation-benchmarks)
9. [API Overview](#9-api-overview)
10. [Verification & Tests](#10-verification--tests)
11. [Honest Limitations & Design Choices](#11-honest-limitations--design-choices)

---

## 1. Key Problems Solved

| Challenge in Software Teams | How ChainShield Solves It |
| :--- | :--- |
| **Blind dependency sprawl** | Parses `pip`, `npm`, `Go`, `Rust Cargo`, `CycloneDX`, and `SPDX` SBOMs into a normalized direct + transitive component graph (`purl`). |
| **CVSS alert fatigue** | Computes an explainable **0–100 contextual risk score** combining CVSS, **CISA KEV** active-exploit flags, direct/transitive depth, criticality, and version-match confidence. |
| **Premature ticket closure** | Enforces a `closure_evidence_required` workflow: findings cannot be marked `fixed` without uploading a new scan proving the vulnerable version was upgraded or removed. |
| **Zero-day / typosquatted packages** | Combines an interpretable **scikit-learn** anomaly ensemble with a read-only **Python AST & `package.json` install-hook analyzer**. |
| **Tamperable audit reports** | Generates deterministic `SHA-256` canonical digests anchored on Hardhat EVM (or local tamper-evident ledger) + **NIST FIPS 204 `ML-DSA-65`** signatures. |

---

## 2. Architecture & Tech Stack

```mermaid
flowchart LR
    UI["React 19 + TypeScript + Tailwind UI<br/>(Webpack 5 • Port 5173)"] -->|/api/v1 REST| API["FastAPI Modular Monolith<br/>(Python 3.12 • Port 8000)"]
    CLI["ChainShield Local CLI<br/>(python -m app.cli scan)"] --> CORE

    subgraph CORE["Backend Modules"]
        AUTH["Auth & RBAC<br/>(Argon2id + JWT Rotation)"]
        ING["Safe Ingestion + Parsers<br/>(pip, npm, Go, Cargo, SBOMs)"]
        VULN["OSV + CISA KEV<br/>Enrichment & Cache"]
        RISK["0-100 Risk Engine &<br/>Re-Scan Closure Gate"]
        ML["ML Anomaly + AST<br/>& Install-Hook Inspector"]
        VAL["Authorized Static<br/>Validation Lab"]
        PQC["Attestation + ML-DSA-65<br/>+ 4-Qubit Quantum Lab"]
    end

    API --> CORE
    CORE --> DB[("SQLite WAL + Alembic<br/>./data/chainshield.db")]
    CORE --> FS[("Local Object Storage<br/>./data/storage/")]
    VULN -->|Live + Offline Fallback| EXT["OSV.dev & CISA KEV Feeds"]
    PQC -->|Optional Local RPC| EVM["Hardhat Solidity<br/>ChainShieldAttestation.sol"]
```

| Layer | Technology | Rationale |
| :--- | :--- | :--- |
| **Backend API** | Python 3.12, FastAPI, SQLAlchemy 2, Alembic | Unified modular monolith; avoids JVM + dual-service RAM overhead. |
| **Database & Jobs** | SQLite (WAL mode) + In-process background tasks | Zero always-on daemon footprint while preserving migrations & async scan states. |
| **Frontend UI** | React 19, TypeScript, Webpack 5, Tailwind CSS v3 | Pure-JS bundler pipeline avoids native `.node`/`.exe` blocks under Windows 11 Application Control. |
| **Security & Crypto** | `argon2-cffi`, `PyJWT`, `dilithium-py` (`ML-DSA-65`) | Memory-hard password hashing, rotating refresh tokens, and NIST FIPS 204 post-quantum signatures. |
| **ML & Quantum** | `scikit-learn`, `numpy`, NumPy 4-qubit `ZZFeatureMap` (+ Qiskit optional) | Interpretable anomaly classification and bounded quantum kernel research benchmark. |
| **Reporting & Smart Contract** | `fpdf2`, Solidity `0.8.x` + Hardhat | PDF/CSV/JSON assessment exports + `ChainShieldAttestation.sol`. |

---

## 3. Implemented Capabilities (Phases 0–8)

- **Phase 0 – Foundation:** System architecture ([ARCHITECTURE.md](docs/ARCHITECTURE.md)), threat model ([THREAT_MODEL.md](docs/THREAT_MODEL.md)), hardware-safe architecture decision ([ADR-001](docs/ADR-001-laptop-safe-stack.md)), and backlog ([BACKLOG.md](docs/BACKLOG.md)).
- **Phase 1 – Core Platform:** User registration/login (`Argon2id`), HS256 JWT access tokens + refresh token rotation with reuse detection, sliding-window login rate limiter, multi-project isolation, RBAC (`platform_admin`, `project_owner`, `security_analyst`, `auditor`), and append-only audit logs.
- **Phase 2 – Multi-Ecosystem Dependency & SBOM Analysis:** Safe ingestion for `requirements.txt`, `pyproject.toml`, `package.json`, `package-lock.json`, `go.mod`, `Cargo.lock`, `CycloneDX` JSON, `SPDX` JSON, and `.zip` archives; component graph & canonical `purl` generation.
- **Phase 3 – Vulnerability & Active-Exploit Intelligence:** Exact PEP 440 + SemVer 2.0.0 version-range evaluation, live **OSV** API + **CISA KEV** active-exploit feed sync, SQLite `AdvisoryCache` TTL caching, deduplication, and offline curated baseline fallback.
- **Phase 4 – Contextual Risk & Verifiable Remediation:** Configurable 6-factor 0–100 risk engine (`P1–P4` with CISA KEV boost), copy-paste upgrade advisor (`pip`, `npm`, `go`, `cargo`), findings triage, separation of `resolved_pending_verify` → `fixed` verified only on follow-up scan, regression reopening, and `scan-diff`.
- **Phase 5 – AI/ML Anomaly & Static Behavioral Detection:** Family-grouped 240-sample training/evaluation benchmark (Rule baseline, Logistic Regression, Random Forest, Isolation Forest), per-feature explanations, analyst review workflow, plus real read-only **Python AST & `package.json` install-hook inspection**.
- **Phase 6 – Safe Validation Lab:** Allow-listed local fixture validation (`fixtures/vulnerable_labs/`) enforcing explicit written scope confirmation, time limits (1–15s), and **separation-of-duties** (requester cannot self-approve).
- **Phase 7 – Tamper-Evident Integrity, PQC & Quantum Lab:** Canonical `SHA-256` digests anchored via Hardhat EVM or local ledger mode, `ML-DSA-65` keygen/sign/verify with live tamper simulation, and a 4-qubit `ZZFeatureMap` quantum kernel vs. classical RBF-SVM & Random Forest experiment runner.
- **Phase 8 – Productization & CLI:** Executive posture ring gauge & KPI dashboard, one-click `PDF` / `CSV` / `JSON` reports, in-app alert notifications, local repo CLI scanner (`app.cli`), and GitHub Actions CI ([ci.yml](.github/workflows/ci.yml)).

---

## 4. Security Controls & Guardrails

- **Upload Hardening:** Enforces 5 MB max upload, UTF-8/null-byte check, extension allow-list, zip path-traversal blocking (`..`, drive letters, absolute paths), symlink rejection, entry-count caps, and 50:1 compression-ratio zip-bomb protection.
- **SSRF Protection:** Project `repo_url` validation rejects `http://`, `localhost`, loopback, link-local, and RFC 1918 private IP ranges.
- **Auth & Session Security:** Argon2id password hashes, opaque refresh tokens hashed with SHA-256 in DB, single-use refresh rotation with automatic family revocation on token reuse, and last-admin protection.
- **CSV Formula Injection Defense:** All CSV exports sanitize leading `=`, `+`, `-`, `@`, `\t`, and `\r` characters.
- **Zero Unsandboxed Execution:** Validation Lab and AST checks are strictly read-only on allow-listed paths; arbitrary URLs and shell execution are blocked.

---

## 5. Repository Structure

```text
Chainshield/
├── backend/
│   ├── app/
│   │   ├── core/             # Security (Argon2id, JWT, rate limit), storage, errors
│   │   ├── modules/          # auth, projects, audit, ingestion, dependencies,
│   │   │                     # vulnerabilities, risk, ml_anomaly, validation,
│   │   │                     # attestation, quantum_lab, reporting
│   │   ├── cli.py            # Standalone local repository & SBOM CLI scanner
│   │   ├── config.py         # Pydantic settings & local-safe defaults
│   │   └── main.py           # FastAPI application entrypoint
│   ├── alembic/              # Database migrations (0001–0005)
│   ├── tests/                # 27 automated security, parser, ML, PQC & API tests
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/       # AuthScreen, ProjectOverview, DependencyExplorer,
│   │   │                     # FindingsBoard, AnomalyLab, ValidationLab,
│   │   │                     # EvidenceAndPqc, ResearchLab, AdminPanel
│   │   ├── api.ts            # Typed fetch client with automatic token refresh
│   │   └── types.ts          # End-to-end TypeScript domain contracts
│   └── webpack.config.cjs    # Pure-JS Webpack 5 + Tailwind v3 configuration
├── blockchain/               # Hardhat Solidity contract (ChainShieldAttestation.sol)
├── fixtures/                 # Ready-to-scan pip, npm, Go, Cargo, SBOM & lab fixtures
├── docs/                     # ADR-001, Architecture, Threat Model, Backlog
├── .github/workflows/ci.yml  # Automated CI (pytest + TypeScript + Webpack build)
├── start-chainshield.ps1     # Dual-terminal Windows PowerShell launcher
└── README.md
```

---

## 6. Getting Started (Windows PowerShell)

### Prerequisites
- **Python 3.12+**
- **Node.js 20+ & npm**

### First-Time Setup
```powershell
git clone https://github.com/Srinithinv/Chainshield.git
cd Chainshield

# 1. Backend virtual environment & dependencies
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m alembic upgrade head

# 2. Frontend dependencies
cd ..\frontend
npm install
```

> **Windows 11 Note:** Invoke Python tools via `.\.venv\Scripts\python.exe -m ...` (e.g., `-m uvicorn`, `-m pytest`, `-m alembic`) so Windows Application Control never blocks `.exe` launcher shims.

### Run the Platform
**Option A — One-command launcher:**
```powershell
cd Chainshield
.\start-chainshield.ps1
```

**Option B — Manual two-terminal run:**
```powershell
# Terminal 1 (Backend API)
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000

# Terminal 2 (Frontend UI)
cd frontend
npm run dev
```

Open **`http://localhost:5173`** in your browser (`http://127.0.0.1:8000/docs` for OpenAPI Swagger).  
*(The first user registered on a fresh database automatically receives the `platform_admin` role.)*

---

## 7. CLI Scanner Usage

Scan any local project folder or manifest file offline/online and optionally generate a **CycloneDX 1.5 SBOM**:

```powershell
cd backend
.\.venv\Scripts\python.exe -m app.cli scan "..\fixtures"
.\.venv\Scripts\python.exe -m app.cli scan "..\fixtures" --export-sbom "sbom.cdx.json" --json
```

Outputs discovered manifests, parsed component counts, prioritized CVEs with `[CISA KEV]` tags, static Python AST / `package.json` install-hook warnings, and ready-to-run upgrade commands.

---

## 8. Measured Evaluation Benchmarks

All values below were directly measured from ChainShield's evaluation suite without altering runtime data:

### Phase 5 — ML Supply-Chain Anomaly Models (`chainshield-ml-v1.0`)
- **Dataset:** `chainshield-synthetic-pkg-reputation-v1` (240 samples: 85 suspicious, 155 benign; `GroupShuffleSplit` 70% train = 165 / 30% test = 75 grouped by package family, seed 42, zero family leakage).

| Model | Precision | Recall | F1 | PR-AUC | ROC-AUC | FPR | Confusion Matrix (`TN / FP / FN / TP`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Rule Baseline** | 1.0000 | 0.7600 | 0.8636 | 1.0000 | 1.0000 | 0.0000 | `50 / 0 / 6 / 19` |
| **Logistic Regression** | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | `50 / 0 / 0 / 25` |
| **Random Forest** | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | `50 / 0 / 0 / 25` |
| **Isolation Forest** | 0.8333 | 1.0000 | 0.9091 | 0.9985 | 0.9992 | 0.1000 | `45 / 5 / 0 / 25` |

### Phase 7 — Quantum Kernel vs. Classical Baselines (`chainshield-reduced-4feature-pkg-risk`)
- **Setup:** 60 samples, 4 features scaled to $[0, \pi]$, 4-qubit `ZZFeatureMap` kernel (`circuit_depth = 7`, `shots = 1024`, `random_seed = 42`), backend `numpy_zz_statevector_simulator (os_application_control_blocked_qiskit_dll)`.

| Classifier | Accuracy | Precision | Recall | F1 | PR-AUC | Runtime (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Quantum Kernel SVC** | 0.8889 | 0.8889 | 0.8889 | 0.8889 | 0.9536 | 2250.37 |
| **Classical RBF-SVM** | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 2.49 |
| **Classical Random Forest** | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 41.92 |

---

## 9. API Overview

| Prefix | Highlights |
| :--- | :--- |
| `/api/v1/auth/*` | Register, login, refresh rotation, logout, `/me`, admin user/role management |
| `/api/v1/projects/*` | Project CRUD, membership RBAC, project audit events, `/posture`, `/reports/export` (`pdf`/`csv`/`json`) |
| `/api/v1/projects/{id}/scans` | Manifest/SBOM/zip upload with idempotency, components, dependency graph, vulnerabilities, `/enrich` |
| `/api/v1/risk/*` | Findings queue, explainable breakdown, triage & closure gate, remediation tasks, `scan-diff`, org risk policy |
| `/api/v1/ml/*` | Run scan anomaly scoring, analyst review, model evaluation & governance report |
| `/api/v1/validation/*` | Allow-listed targets, job request, separation-of-duties approve/reject, job execution |
| `/api/v1/attestation/*` | Create SHA-256 + `ML-DSA-65` attestation, verify integrity, simulate tamper detection |
| `/api/v1/quantum/*` | Execute and list bounded Quantum Kernel vs. Classical baseline runs |
| `/api/v1/notifications/*` | In-app scan/finding notification feed & mark-read actions |

---

## 10. Verification & Tests

```powershell
# Backend unit, security, parser, KEV, AST, PQC & CLI tests (27 tests)
cd backend
.\.venv\Scripts\python.exe -m pytest tests -v

# Frontend TypeScript check + production Webpack bundle
cd ..\frontend
npm run build
```

*(Optionally, run local Hardhat Solidity tests in `./blockchain` with `npx hardhat test` after `npm install`.)*

---

## 11. Honest Limitations & Design Choices

- **ML Dataset Scope:** Reputation models are trained on an internal synthetic benchmark (`chainshield-synthetic-pkg-reputation-v1`), not proprietary malicious registry tarballs. ML scores are advisory decision-support signals, paired with deterministic static AST/install-hook inspection.
- **Quantum Benchmarking Honesty:** The 4-qubit quantum kernel experiment demonstrates encoding and classical-vs-quantum comparison only; classical simulation incurs $O(N^2 \cdot 2^n)$ kernel overhead and provides no quantum speedup or accuracy gain over RBF-SVM/Random Forest. Because Windows 11 Application Control blocks `qiskit._accelerate.pyd`, ChainShield runs an exact deterministic NumPy statevector simulation of the same circuit.
- **Blockchain Mode:** Anchoring targets a local Hardhat EVM node (`ChainShieldAttestation.sol`); when no Hardhat RPC node is active, ChainShield records canonical SHA-256 digests in a local tamper-evident ledger mode explicitly labeled in records and the UI.
- **Deferred Optional Assistant (M10):** Local/cloud LLM RAG chat was intentionally omitted per `ADR-001` to respect the 8 GB RAM constraint and prevent unintended source leakage.
