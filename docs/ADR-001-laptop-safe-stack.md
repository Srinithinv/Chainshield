# ADR-001: 8 GB RAM Laptop-Safe Architecture & Open Choice Resolutions

**Date:** 2026-12-05  
**Status:** Accepted (User Approved)  
**Target Workstation:** Windows 11, Intel Core i5-1235U, 8.00 GB RAM (7.69 GB usable), no Docker/PostgreSQL installed.

---

## 1. Context

The ChainShield Project Master Document (v1.0, Sections 13–14) recommends a modular monolith in Java (Spring Boot) + Python (FastAPI) + PostgreSQL + MinIO + Redis/RabbitMQ + Docker Compose + Hardhat + Qiskit.

On an 8 GB RAM Windows 11 workstation, running Docker Desktop (WSL2), a JVM backend, a Python backend, a PostgreSQL server, MinIO, and a message broker concurrently consumes 3–5 GB of memory beyond Windows and browser overhead, causing swap thrashing and degraded system responsiveness.

---

## 2. Decisions

### 2.1 Unified Lightweight Backend (Python 3.12 + FastAPI)
* **Decision:** Consolidate the REST API, RBAC, orchestration, dependency/SBOM parsing, vulnerability enrichment, ML inference, PQC, and Qiskit modules into one modular **Python 3.12 + FastAPI** backend (`backend/app/modules/`).
* **Rationale:** Eliminates the JVM + Python dual-runtime memory penalty (~300–500 MB total vs. ~1.2–1.6 GB), avoids cross-service auth serialization complexity during single-developer prototyping, and uses Python 3.12.10 already installed on the machine.
* **Portability Guarantee:** Module boundaries, REST endpoints (`/api/v1/...`), and repository interfaces follow Sections 15–19 so a Spring Boot gateway can be introduced later without changing domain logic or the React UI contract.

### 2.2 Zero-Daemon Persistence & Storage (SQLite + Local Filesystem)
* **Decision:** Use **SQLite** (`./data/chainshield.db` via SQLAlchemy + Alembic migrations) instead of a running PostgreSQL server, and `./data/storage/` behind a `StorageProvider` interface instead of MinIO.
* **Rationale:** 0 MB idle RAM, zero Windows background services, and trivial backup/reset. Standard SQLAlchemy models remain PostgreSQL-compatible.

### 2.3 In-Process Async Job Queue
* **Decision:** Use an in-process async worker + SQLite job state table instead of Redis or RabbitMQ daemons.
* **Rationale:** Preserves retry, idempotency, and observable job status (`queued`, `running`, `completed`, `failed`) without running a separate broker process.

### 2.4 Frontend Styling & Bundler
* **Decision:** **React + TypeScript + Webpack 5 + Tailwind CSS v3** (pure-JS toolchain).
* **Rationale:** Windows 11 Application Control on the target laptop blocks unsigned native `.node`/`.exe` binaries (`rollup-win32-x64-msvc.node`, `esbuild.exe`, `pip.exe` wrappers). Pure-JS Webpack 5 + `ts-loader` + Tailwind CSS v3 compiles cleanly with zero native addon blocks, and backend scripts invoke `.venv\Scripts\python.exe -m ...` directly.

### 2.5 Authentication Mechanism (Phase 1)
* **Decision:** `Argon2id` password hashing (`argon2-cffi`) + short-lived signed JWT access tokens with refresh-token rotation and strict server-side RBAC checks.

### 2.6 Initial MVP Ecosystem & SBOM Scope (Phase 2)
* **Decision:** Start with Python `pip` (`requirements.txt`, `pyproject.toml`) and Node.js `npm` (`package.json`, `package-lock.json`), plus `CycloneDX` JSON and `SPDX` JSON SBOMs. Additional ecosystems (Maven/Go/Rust) remain future enhancements.

### 2.7 Optional Modules & Safe Validation (Phases 5–7)
* **Decision:**
  * **M10 Optional LLM Assistant / RAG:** Deferred past MVP (Phases 0–4) per Section 28 to prevent scope creep and avoid local LLM RAM pressure or unintended external source-code exposure.
  * **Phase 6 Safe Validation:** Runs strictly allow-listed, non-destructive static/dependency checks inside isolated local test directories with subprocess timeouts and no arbitrary shell execution, avoiding Docker Desktop.
  * **Phase 7 Hardhat & Qiskit:** Run on-demand only during tests/lab actions on small, bounded datasets.

### 2.8 Phase 7 Windows Application Control & PQC/PDF Findings
* **Decision:** Keep `qiskit`/`qiskit-aer` optional behind a graceful fallback to an exact NumPy 4-qubit `ZZFeatureMap` statevector simulator (`numpy_zz_statevector_simulator`), and use pure-Python `dilithium-py` (`ML-DSA-65`) and `fpdf2` (`2.9.0`) for PQC and PDF reporting.
* **Rationale:** Windows 11 Application Control on the target laptop blocks `qiskit._accelerate.pyd` from loading. The NumPy 4-qubit statevector simulator implements the identical angle + ZZ entanglement kernel circuit deterministically with zero native DLL dependency. Pure-Python `dilithium-py==1.5.1` (`ML-DSA-65`, FIPS 204) and `fpdf2==2.9.0` load and pass verification cleanly within the isolated `.venv`.

---

## 3. Consequences
* **Positive:** Full system runs comfortably under ~500 MB RAM, starts in seconds, leaves zero background processes on exit, and preserves 100% of ChainShield's functional scope and security boundaries.
* **Trade-offs:** Single-node SQLite concurrency (mitigated by WAL mode and async job serialization) and local-filesystem storage (abstracted behind an interface). Any documentation/reports will explicitly state this 8 GB-safe local profile.
