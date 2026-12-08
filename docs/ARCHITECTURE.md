# ChainShield Architecture Specification (Phase 0 Baseline)

Canonical reference: *ChainShield Project Master Document v1.0* (Sections 13, 15, 17–19) and [ADR-001](ADR-001-laptop-safe-stack.md).

---

## 1. Logical Component Diagram

```mermaid
flowchart TB
    UI["Browser UI (React + TypeScript + Tailwind)"]
    API["FastAPI Modular Monolith (/api/v1)\nAuth / RBAC / Audit / Orchestration"]
    DB[("SQLite DB (WAL)\nUsers, Projects, Scans, Findings, Audit")]
    OBJ["Local Object Storage (./data/storage)\nUploads, SBOMs, Reports"]
    Q["In-Process Async Job Runner\nRetries, Idempotency, Status"]

    subgraph Workers["Core & Security Modules"]
        DEP["M4: Dependency & SBOM Parsers (pip, npm, CycloneDX, SPDX)"]
        VULN["M5: Vulnerability Connectors (OSV / NVD + Cache)"]
        RISK["M7: Contextual Risk Engine (0-100 Explainable)"]
        VAL["M8: Safe Validation Runner (Allow-listed, Isolated Fixtures)"]
    end

    subgraph Optional["Optional / On-Demand Research Modules"]
        ML["M6: ML Anomaly & Reputation (scikit-learn)"]
        BC["M11: Hardhat Local Chain Adapter (Hash Attestations Only)"]
        PQC["M12a: Standardized PQC Signing (ML-DSA / ML-KEM)"]
        QIS["M12b: Qiskit + Aer Bounded Experiments"]
    end

    UI -->|HTTPS/HTTP REST| API
    API --> DB
    API --> OBJ
    API --> Q
    Q --> DEP
    Q --> VULN
    Q --> RISK
    Q --> VAL
    Q -.->|Optional| ML
    Q -.->|Optional| BC
    Q -.->|Optional| PQC
    Q -.->|Optional| QIS
```

---

## 2. Core Architectural Rules

1. **Graceful Degradation:** Core workflows (project management, dependency inventory, vulnerability enrichment, explainable risk scoring, remediation tracking) **must function normally** when Blockchain, PQC, Qiskit, or ML modules are disabled or unavailable.
2. **RBAC & Project Isolation:** Every API endpoint enforces authentication and project membership server-side. No module bypasses API authorization.
3. **Off-Chain Confidentiality:** Source archives, SBOMs, findings, and full reports remain in protected local storage and SQLite. Only canonical SHA-256 digests, `assessmentId`, `schemaVersion`, and timestamps are anchored on-chain when enabled.
4. **PQC vs. Quantum Separation:**
   * **PQC** runs on classical hardware using vetted libraries—never custom cryptography.
   * **Qiskit** runs bounded simulator experiments compared fairly against classical baselines on identical splits—never claimed as quantum advantage without statistical proof.
5. **Explainability & Labelling:** UI and API outputs must clearly label *verified facts*, *external advisory data*, *deterministic heuristics*, and *ML advisory scores*.

---

## 3. Planned Backend Module Layout (`backend/app/modules/`)

| Module | Master Doc ID | Target Phase |
| :--- | :--- | :--- |
| `auth` | M1 | Phase 1 |
| `projects` | M2 | Phase 1 |
| `audit` | M14 | Phase 1 |
| `ingestion` | M3 | Phase 2 |
| `dependencies` | M4 | Phase 2 |
| `vulnerabilities` | M5 | Phase 3 |
| `risk` | M7 | Phase 4 |
| `remediation` | M9 | Phase 4 |
| `ml_anomaly` | M6 | Phase 5 |
| `validation` | M8 | Phase 6 |
| `attestation` | M11 | Phase 7 |
| `quantum_pqc` | M12 | Phase 7 |
| `reporting` | M13 | Phase 8 |
