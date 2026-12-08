"""Safe, allow-listed non-destructive validation runner and approval API (M8)."""

import json
from pathlib import Path
import re
from fastapi import APIRouter, Depends, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import PROJECT_ROOT
from app.core.errors import AppError
from app.db import get_db
from app.models import ProjectMember, User, ValidationJob, utc_now
from app.modules.audit.service import record_audit_event
from app.modules.auth.dependencies import get_current_user
from app.modules.dependencies.parsers.npm_parser import parse_package_json
from app.modules.dependencies.parsers.pip_parser import parse_requirements_txt
from app.modules.projects.service import ALL_PROJECT_ROLES, require_project_access
from app.modules.validation.schemas import (
    ValidationDecisionRequest,
    ValidationJobCreateRequest,
    ValidationJobOut,
    ValidationTargetOut,
)
from app.modules.vulnerabilities.curated_advisories import CURATED_ADVISORIES
from app.modules.vulnerabilities.versioning import match_version_against_affected


LABS_ROOT = (PROJECT_ROOT / "fixtures" / "vulnerable_labs").resolve()
RUNNER_VERSION = "chainshield-safe-runner/1.0"

ALLOWED_TARGETS: dict[str, dict[str, str]] = {
    "vuln-python-app": {
        "description": "Intentionally vulnerable Python sample fixture (Flask 2.2.2, unsafe YAML/subprocess patterns)",
        "scope": "local-fixture://fixtures/vulnerable_labs/vuln-python-app",
    },
    "vuln-npm-app": {
        "description": "Intentionally vulnerable Node.js sample fixture (postinstall hook, axios 1.6.0)",
        "scope": "local-fixture://fixtures/vulnerable_labs/vuln-npm-app",
    },
}

STATIC_RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "CS-STAT-001",
        "HIGH",
        re.compile(r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True"),
        "Subprocess invocation with shell=True detected.",
    ),
    (
        "CS-STAT-002",
        "HIGH",
        re.compile(r"yaml\.load\s*\("),
        "Potentially unsafe yaml.load() call detected.",
    ),
    (
        "CS-STAT-003",
        "MEDIUM",
        re.compile(r"(DEMO_API_TOKEN|API_SECRET|PASSWORD)\s*=\s*['\"][^'\"]{8,}['\"]"),
        "Hardcoded credential/token pattern detected in source fixture.",
    ),
    (
        "CS-STAT-004",
        "HIGH",
        re.compile(r"\"(preinstall|postinstall|install)\"\s*:"),
        "Lifecycle install script hook detected in package.json.",
    ),
]


def _to_job_out(job: ValidationJob) -> ValidationJobOut:
    return ValidationJobOut(
        id=job.id,
        project_id=job.project_id,
        requested_by_id=job.requested_by_id,
        approved_by_id=job.approved_by_id,
        target_name=job.target_name,
        approved_scope=job.approved_scope,
        authorization_record=job.authorization_record,
        tool_profile=job.tool_profile,
        status=job.status,
        command_profile=job.command_profile,
        tool_version=job.tool_version,
        logs=job.logs,
        result_summary=job.result_summary_json,
        started_at=job.started_at,
        completed_at=job.completed_at,
        created_at=job.created_at,
    )


def _execute_safe_static_profile(target_dir: Path, profile: str) -> tuple[str, dict]:
    """Run read-only, non-destructive Python-native checks inside an allow-listed dir."""
    log_lines = [
        f"[{utc_now().isoformat()}] Starting {RUNNER_VERSION}",
        f"Profile: {profile}",
        f"Target (read-only local fixture): {target_dir.name}",
    ]
    findings: list[dict] = []

    if profile == "static_secret_and_pattern_check":
        for path in sorted(target_dir.rglob("*")):
            if not path.is_file() or not path.resolve().is_relative_to(target_dir):
                continue
            if path.suffix.lower() not in {".py", ".json", ".txt", ".yml", ".yaml"}:
                continue
            content = path.read_text(encoding="utf-8", errors="replace")
            for idx, line in enumerate(content.splitlines(), start=1):
                for rule_id, sev, pat, msg in STATIC_RULES:
                    if pat.search(line):
                        findings.append(
                            {
                                "rule_id": rule_id,
                                "severity": sev,
                                "file": path.name,
                                "line": idx,
                                "message": msg,
                            }
                        )
                        log_lines.append(f"  [{sev}] {rule_id} at {path.name}:{idx} -> {msg}")

    elif profile == "manifest_risk_audit":
        for path in sorted(target_dir.rglob("*")):
            if not path.is_file() or not path.resolve().is_relative_to(target_dir):
                continue
            if path.name == "requirements.txt":
                parsed = parse_requirements_txt(path.read_bytes(), path.name)
            elif path.name == "package.json":
                pkg_raw = json.loads(path.read_text(encoding="utf-8"))
                if pkg_raw.get("scripts"):
                    findings.append(
                        {
                            "rule_id": "CS-MAN-SCRIPT",
                            "severity": "HIGH",
                            "file": path.name,
                            "line": 1,
                            "message": f"Lifecycle scripts present: {', '.join(pkg_raw['scripts'].keys())}",
                        }
                    )
                parsed = parse_package_json(path.read_bytes(), path.name)
            else:
                continue

            for comp in parsed.components:
                for adv in CURATED_ADVISORIES:
                    matched, fixed, _ = match_version_against_affected(
                        ecosystem=comp.ecosystem,
                        package_name=comp.package_name,
                        version=comp.version,
                        affected_ranges=adv["affected_ranges"],
                    )
                    if matched:
                        findings.append(
                            {
                                "rule_id": adv["advisory_id"],
                                "severity": adv["severity"],
                                "file": path.name,
                                "line": 1,
                                "message": f"{comp.package_name}@{comp.version} vulnerable (fixed in {fixed})",
                            }
                        )
                        log_lines.append(
                            f"  [{adv['severity']}] {adv['advisory_id']} on {comp.package_name}@{comp.version}"
                        )

    log_lines.append(f"[{utc_now().isoformat()}] Completed with {len(findings)} finding(s).")
    return "\n".join(log_lines), {"finding_count": len(findings), "findings": findings}


router = APIRouter(prefix="/api/v1", tags=["validation"])


@router.get("/validation-jobs/targets", response_model=list[ValidationTargetOut])
def list_allowed_targets(
    _current_user: User = Depends(get_current_user),
) -> list[ValidationTargetOut]:
    """List allow-listed isolated local lab targets permitted for validation."""
    return [
        ValidationTargetOut(
            target_name=name,
            description=meta["description"],
            scope=meta["scope"],
        )
        for name, meta in ALLOWED_TARGETS.items()
    ]


@router.post(
    "/projects/{project_id}/validation-jobs",
    response_model=ValidationJobOut,
    status_code=status.HTTP_201_CREATED,
)
def request_validation_job(
    project_id: str,
    payload: ValidationJobCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ValidationJobOut:
    """Request an authorized, scoped validation job (starts pending_approval)."""
    require_project_access(
        db,
        project_id=project_id,
        user=current_user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="validation.request",
    )

    if not payload.authorization_confirmed:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="authorization_required",
            message="Explicit authorization declaration is required before requesting validation.",
        )

    if payload.target_name not in ALLOWED_TARGETS:
        raise AppError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="target_not_allowlisted",
            message=(
                f"Target '{payload.target_name}' is not in the isolated local lab allow-list. "
                f"Permitted targets: {', '.join(sorted(ALLOWED_TARGETS))}."
            ),
        )

    meta = ALLOWED_TARGETS[payload.target_name]
    job = ValidationJob(
        project_id=project_id,
        requested_by_id=current_user.id,
        target_name=payload.target_name,
        approved_scope=meta["scope"],
        authorization_record={
            "authorization_confirmed": True,
            "contact_email": payload.contact_email.strip(),
            "time_limit_seconds": payload.time_limit_seconds,
            "justification": payload.justification.strip(),
        },
        tool_profile=payload.tool_profile,
        status="pending_approval",
        command_profile=f"safe_non_destructive:{payload.tool_profile}",
        tool_version=RUNNER_VERSION,
    )
    db.add(job)
    db.flush()

    record_audit_event(
        db,
        actor_id=current_user.id,
        project_id=project_id,
        action="validation.requested",
        target_type="validation_job",
        target_id=job.id,
        outcome="success",
        metadata={"target_name": job.target_name, "tool_profile": job.tool_profile},
    )
    db.commit()
    db.refresh(job)
    return _to_job_out(job)


@router.get("/projects/{project_id}/validation-jobs", response_model=list[ValidationJobOut])
def list_validation_jobs(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ValidationJobOut]:
    """List validation jobs for an authorized project."""
    require_project_access(
        db,
        project_id=project_id,
        user=current_user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="validation.list",
    )
    jobs = db.scalars(
        select(ValidationJob)
        .where(ValidationJob.project_id == project_id)
        .order_by(ValidationJob.created_at.desc())
    ).all()
    return [_to_job_out(j) for j in jobs]


@router.post("/validation-jobs/{job_id}/approve", response_model=ValidationJobOut)
def approve_and_run_validation(
    job_id: str,
    payload: ValidationDecisionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ValidationJobOut:
    """Approve and execute a pending validation job inside an isolated local target."""
    job = db.get(ValidationJob, job_id)
    if not job:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="validation_job_not_found",
            message="Validation job not found.",
        )

    _proj, membership = require_project_access(
        db,
        project_id=job.project_id,
        user=current_user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="validation.approve",
    )

    if job.status != "pending_approval":
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_job_state",
            message=f"Job is '{job.status}', not pending_approval.",
        )

    # Separation of duties: if other analysts/owners exist in the project, require another reviewer
    other_approvers = (
        db.scalar(
            select(func.count(ProjectMember.id)).where(
                ProjectMember.project_id == job.project_id,
                ProjectMember.role.in_(["project_owner", "security_analyst"]),
                ProjectMember.user_id != current_user.id,
            )
        )
        or 0
    )
    if job.requested_by_id == current_user.id and other_approvers > 0:
        raise AppError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="separation_of_duties_required",
            message="Another security analyst or project owner must approve this validation job.",
        )

    target_dir = (LABS_ROOT / job.target_name).resolve()
    if (
        job.target_name not in ALLOWED_TARGETS
        or not target_dir.is_relative_to(LABS_ROOT)
        or not target_dir.is_dir()
    ):
        raise AppError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="target_not_allowlisted",
            message="Target directory failed isolation allow-list check.",
        )

    job.approved_by_id = current_user.id
    job.authorization_record = {
        **job.authorization_record,
        "approved_by_role": membership.role,
        "approval_note": payload.note.strip(),
        "self_approved_single_member_project": job.requested_by_id == current_user.id,
    }
    job.status = "running"
    job.started_at = utc_now()
    db.flush()

    logs, result_summary = _execute_safe_static_profile(target_dir, job.tool_profile)
    job.logs = logs
    job.result_summary_json = result_summary
    job.status = "completed"
    job.completed_at = utc_now()

    record_audit_event(
        db,
        actor_id=current_user.id,
        project_id=job.project_id,
        action="validation.approved_and_completed",
        target_type="validation_job",
        target_id=job.id,
        outcome="success",
        metadata={
            "target_name": job.target_name,
            "finding_count": result_summary.get("finding_count", 0),
        },
    )
    db.commit()
    db.refresh(job)
    return _to_job_out(job)


@router.post("/validation-jobs/{job_id}/reject", response_model=ValidationJobOut)
def reject_validation_job(
    job_id: str,
    payload: ValidationDecisionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ValidationJobOut:
    """Reject a pending validation job."""
    job = db.get(ValidationJob, job_id)
    if not job:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="validation_job_not_found",
            message="Validation job not found.",
        )
    require_project_access(
        db,
        project_id=job.project_id,
        user=current_user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="validation.reject",
    )
    if job.status != "pending_approval":
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_job_state",
            message=f"Job is '{job.status}', not pending_approval.",
        )
    job.status = "rejected"
    job.approved_by_id = current_user.id
    job.authorization_record = {
        **job.authorization_record,
        "rejection_note": payload.note.strip(),
    }
    job.completed_at = utc_now()
    record_audit_event(
        db,
        actor_id=current_user.id,
        project_id=job.project_id,
        action="validation.rejected",
        target_type="validation_job",
        target_id=job.id,
        outcome="success",
        metadata={"note": payload.note.strip()},
    )
    db.commit()
    db.refresh(job)
    return _to_job_out(job)
