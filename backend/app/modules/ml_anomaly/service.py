"""Service and API router for advisory ML anomaly analysis (M6)."""

from fastapi import APIRouter, Depends, status
import numpy as np
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.db import get_db
from app.models import (
    Component,
    ComponentVulnerability,
    Finding,
    ModelAssessment,
    Scan,
    ScanComponent,
    User,
    utc_now,
)
from app.modules.audit.service import record_audit_event
from app.modules.auth.dependencies import get_current_user
from app.modules.dependencies.service import get_scan_authorized
from app.modules.ml_anomaly.features import (
    FEATURE_ORDER,
    compute_rule_baseline_score,
    extract_package_features,
)
from app.modules.ml_anomaly.schemas import (
    AnomalyReviewRequest,
    ModelAssessmentOut,
    ModelEvaluationOut,
)
from app.modules.ml_anomaly.trainer import MODEL_VERSION, train_and_evaluate_models
from app.modules.projects.service import ALL_PROJECT_ROLES, require_project_access


def _to_assessment_out(row: ModelAssessment) -> ModelAssessmentOut:
    return ModelAssessmentOut(
        id=row.id,
        project_id=row.project_id,
        scan_id=row.scan_id,
        component_id=row.component_id,
        finding_id=row.finding_id,
        package_name=row.package_name,
        ecosystem=row.ecosystem,
        version=row.version,
        model_version=row.model_version,
        score=row.score,
        rule_score=row.rule_score,
        confidence=row.confidence,
        review_status=row.review_status,
        reviewer_id=row.reviewer_id,
        review_note=row.review_note,
        available_features=row.available_features_json,
        features=row.feature_snapshot_json,
        explanation=row.explanation_json,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def run_anomaly_assessment_for_scan(
    db: Session,
    *,
    scan: Scan,
    actor_id: str | None = None,
) -> list[ModelAssessmentOut]:
    """Run rule + interpretable ML anomaly scoring across components in a scan."""
    bundle, _report = train_and_evaluate_models(force_retrain=False)
    scaler = bundle["scaler"]
    lr = bundle["logistic_regression"]
    iso = bundle["isolation_forest"]

    rows = db.execute(
        select(ScanComponent, Component)
        .join(Component, Component.id == ScanComponent.component_id)
        .where(ScanComponent.scan_id == scan.id)
    ).all()

    # Count matched CVEs per component
    vuln_counts_rows = db.execute(
        select(ComponentVulnerability.component_id, func.count(ComponentVulnerability.id))
        .where(ComponentVulnerability.scan_id == scan.id)
        .group_by(ComponentVulnerability.component_id)
    ).all()
    vuln_counts = {cid: int(cnt) for cid, cnt in vuln_counts_rows}

    # Replace previous assessments for this scan cleanly
    db.execute(delete(ModelAssessment).where(ModelAssessment.scan_id == scan.id))
    db.flush()

    seen_comp_ids: set[str] = set()
    created_rows: list[ModelAssessment] = []
    now = utc_now()

    for sc, comp in rows:
        if comp.id in seen_comp_ids:
            continue
        seen_comp_ids.add(comp.id)

        features, available, ctx = extract_package_features(
            ecosystem=comp.ecosystem,
            package_name=comp.package_name,
            version=comp.version,
            license_id=sc.license_id,
            purl=comp.purl,
            metadata=comp.metadata_json,
            advisory_count=vuln_counts.get(comp.id, 0),
        )
        rule_score, rule_reasons = compute_rule_baseline_score(features)

        vec = np.array([[features[k] for k in FEATURE_ORDER]], dtype=float)
        vec_scaled = scaler.transform(vec)
        lr_prob = float(lr.predict_proba(vec_scaled)[0, 1])

        raw_iso = float(-iso.decision_function(vec_scaled)[0])
        iso_score = float(np.clip((raw_iso - bundle["iso_lo"]) / bundle["iso_span"], 0.0, 1.0))

        # Per-feature linear contribution in log-odds space
        coefs = lr.coef_[0]
        contributions = [
            {
                "feature": feat_name,
                "value": features[feat_name],
                "available": feat_name in available,
                "contribution": round(float(vec_scaled[0, i] * coefs[i]), 3),
            }
            for i, feat_name in enumerate(FEATURE_ORDER)
        ]
        contributions.sort(key=lambda item: abs(item["contribution"]), reverse=True)

        # Confidence scales with proportion of observed vs fallback features
        confidence = round(len(available) / len(FEATURE_ORDER), 2)
        blended_score = round(0.65 * lr_prob + 0.35 * rule_score, 4)

        linked_finding_id = None
        if blended_score >= 0.65:
            finding_key = f"anomaly:{comp.ecosystem}:{comp.package_name}:{comp.version}"
            existing_f = db.scalar(
                select(Finding).where(
                    Finding.project_id == scan.project_id,
                    Finding.finding_key == finding_key,
                )
            )
            if not existing_f:
                f = Finding(
                    project_id=scan.project_id,
                    scan_id=scan.id,
                    first_seen_scan_id=scan.id,
                    component_id=comp.id,
                    vulnerability_id=None,
                    finding_key=finding_key,
                    finding_type="suspicious_package",
                    title=f"Suspicious signals on {comp.package_name}@{comp.version} (ML advisory)",
                    severity="HIGH" if blended_score >= 0.80 else "MEDIUM",
                    risk_score=round(blended_score * 100.0, 1),
                    priority="P2" if blended_score >= 0.80 else "P3",
                    status="open",
                    explanation_json={
                        "score_0_to_100": round(blended_score * 100.0, 1),
                        "advisory_only": True,
                        "recommended_action": (
                            "Human review required: verify package provenance, maintainer, and "
                            "install scripts before trusting this dependency."
                        ),
                        "disclaimer": (
                            "ML anomaly score is advisory only and does NOT prove malicious intent."
                        ),
                    },
                    created_at=now,
                    updated_at=now,
                )
                db.add(f)
                db.flush()
                linked_finding_id = f.id
            else:
                linked_finding_id = existing_f.id

        assessment = ModelAssessment(
            project_id=scan.project_id,
            scan_id=scan.id,
            component_id=comp.id,
            finding_id=linked_finding_id,
            package_name=comp.package_name,
            ecosystem=comp.ecosystem,
            version=comp.version,
            model_version=MODEL_VERSION,
            feature_snapshot_json=features,
            available_features_json=available,
            score=blended_score,
            rule_score=rule_score,
            confidence=confidence,
            review_status="pending_review",
            explanation_json={
                "logistic_probability": round(lr_prob, 4),
                "isolation_forest_score": round(iso_score, 4),
                "rule_reasons": rule_reasons,
                "typosquat_target": ctx["typosquat_target"],
                "missing_registry_signals": ctx["missing_registry_signals"],
                "top_feature_contributions": contributions[:5],
                "advisory_disclaimer": (
                    "Advisory signal only: human review is required; this score is not proof of malicious intent."
                ),
            },
            created_at=now,
            updated_at=now,
        )
        db.add(assessment)
        created_rows.append(assessment)

    record_audit_event(
        db,
        actor_id=actor_id,
        project_id=scan.project_id,
        action="ml.anomaly_assessed",
        target_type="scan",
        target_id=scan.id,
        outcome="success",
        metadata={"assessed_components": len(created_rows), "model_version": MODEL_VERSION},
    )
    db.commit()
    for row in created_rows:
        db.refresh(row)

    created_rows.sort(key=lambda r: r.score, reverse=True)
    return [_to_assessment_out(r) for r in created_rows]


router = APIRouter(prefix="/api/v1", tags=["ml_anomaly"])


@router.post("/scans/{scan_id}/anomaly-assess", response_model=list[ModelAssessmentOut])
def assess_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ModelAssessmentOut]:
    """Run explainable ML & rule-based anomaly scoring on a scan's components."""
    scan = get_scan_authorized(db, scan_id=scan_id, user=current_user)
    require_project_access(
        db,
        project_id=scan.project_id,
        user=current_user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="ml.assess",
    )
    return run_anomaly_assessment_for_scan(db, scan=scan, actor_id=current_user.id)


@router.get("/scans/{scan_id}/anomalies", response_model=list[ModelAssessmentOut])
def get_scan_anomalies(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ModelAssessmentOut]:
    """List ML anomaly assessments for an authorized scan."""
    scan = get_scan_authorized(db, scan_id=scan_id, user=current_user)
    rows = db.scalars(
        select(ModelAssessment)
        .where(ModelAssessment.scan_id == scan.id)
        .order_by(ModelAssessment.score.desc())
    ).all()
    return [_to_assessment_out(r) for r in rows]


@router.patch("/anomalies/{assessment_id}/review", response_model=ModelAssessmentOut)
def review_anomaly(
    assessment_id: str,
    payload: AnomalyReviewRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ModelAssessmentOut:
    """Record human review decision on an advisory ML assessment."""
    row = db.get(ModelAssessment, assessment_id)
    if not row:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="assessment_not_found",
            message="Model assessment not found.",
        )
    require_project_access(
        db,
        project_id=row.project_id,
        user=current_user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="ml.review",
    )
    row.review_status = payload.review_status
    row.review_note = payload.review_note.strip()
    row.reviewer_id = current_user.id
    row.updated_at = utc_now()
    record_audit_event(
        db,
        actor_id=current_user.id,
        project_id=row.project_id,
        action="ml.assessment_reviewed",
        target_type="model_assessment",
        target_id=row.id,
        outcome="success",
        metadata={"review_status": row.review_status},
    )
    db.commit()
    db.refresh(row)
    return _to_assessment_out(row)


@router.get("/ml/evaluation", response_model=ModelEvaluationOut)
def get_ml_evaluation(
    _current_user: User = Depends(get_current_user),
) -> ModelEvaluationOut:
    """Return reproducible model training and evaluation metrics."""
    _bundle, report = train_and_evaluate_models(force_retrain=False)
    return ModelEvaluationOut(**report)
