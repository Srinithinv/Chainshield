"""Pydantic schemas for ML package reputation/anomaly scoring and evaluation."""

from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field


ReviewStatus = Literal["pending_review", "confirmed_suspicious", "benign_false_positive"]


class ModelAssessmentOut(BaseModel):
    """Advisory ML assessment for a component in a scan."""

    id: str
    project_id: str
    scan_id: str
    component_id: str | None
    finding_id: str | None
    package_name: str
    ecosystem: str
    version: str
    model_version: str
    score: float
    rule_score: float
    confidence: float
    review_status: str
    reviewer_id: str | None
    review_note: str
    available_features: list[str]
    features: dict[str, float]
    explanation: dict
    created_at: datetime
    updated_at: datetime


class AnomalyReviewRequest(BaseModel):
    """Human-in-the-loop review decision for an ML anomaly score."""

    review_status: ReviewStatus
    review_note: str = Field(default="", max_length=1000)


class ModelEvaluationOut(BaseModel):
    """Published evaluation metrics and dataset provenance for Phase 5 ML models."""

    model_version: str
    dataset: dict
    models: dict
    logistic_coefficients: dict[str, float]
    random_forest_importances: dict[str, float]
