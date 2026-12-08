"""Pydantic schemas for reproducible Quantum vs Classical baseline experiments."""

from datetime import datetime
from pydantic import BaseModel, Field


class QuantumExperimentRunRequest(BaseModel):
    """Parameters for running a small, bounded quantum-kernel vs classical experiment."""

    sample_count: int = Field(default=60, ge=24, le=80)
    shots: int = Field(default=1024, ge=128, le=4096)
    random_seed: int = Field(default=42, ge=0, le=9999)


class QuantumExperimentOut(BaseModel):
    """Saved quantum experiment result compared fairly against classical baselines."""

    id: str
    dataset_name: str
    feature_count: int
    sample_count: int
    encoding_method: str
    ansatz_or_kernel: str
    shots: int
    backend_name: str
    circuit_depth: int
    random_seed: int
    quantum_metrics: dict
    classical_svm_metrics: dict
    classical_rf_metrics: dict
    limitations_note: str
    created_at: datetime
