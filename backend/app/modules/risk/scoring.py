"""Explainable contextual risk scoring engine (0-100, configurable weights)."""

from dataclasses import dataclass


DEFAULT_RISK_WEIGHTS: dict[str, float] = {
    "severity": 35.0,
    "exploit_evidence": 20.0,
    "exposure": 15.0,
    "reachability": 15.0,
    "criticality": 10.0,
    "confidence": 5.0,
}

HIGH_RISK_CWES = {
    "CWE-78": "OS Command Injection",
    "CWE-94": "Code Injection",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-89": "SQL Injection",
    "CWE-22": "Path Traversal",
    "CWE-79": "Cross-site Scripting (XSS)",
    "CWE-200": "Exposure of Sensitive Information",
    "CWE-522": "Insufficiently Protected Credentials",
    "CWE-400": "Uncontrolled Resource Consumption (DoS)",
    "CWE-674": "Uncontrolled Recursion (DoS)",
}

EXPLOIT_KEYWORDS = (
    "remote execution",
    "command injection",
    "arbitrary code",
    "ssrf",
    "xss",
    "cross-site",
    "leak",
    "bypass",
    "denial of service",
    "denial-of-service",
)


@dataclass(frozen=True)
class RiskScoreResult:
    """Explainable risk calculation output."""

    risk_score: float
    priority: str
    explanation: dict


def _severity_factor(severity: str, cvss_score: float | None) -> tuple[float, str]:
    if cvss_score is not None:
        val = max(0.0, min(1.0, cvss_score / 10.0))
        return val, f"CVSS base score {cvss_score:.1f}/10 ({severity})"
    mapping = {
        "CRITICAL": 0.95,
        "HIGH": 0.78,
        "MEDIUM": 0.52,
        "LOW": 0.25,
        "UNKNOWN": 0.40,
    }
    val = mapping.get(severity.upper(), 0.40)
    return val, f"Qualitative severity {severity.upper()}"


def _exploit_evidence_factor(
    cwe_ids: list[str], summary: str, *, is_kev: bool = False
) -> tuple[float, str]:
    if is_kev:
        return (
            1.00,
            "Actively exploited in the wild (listed in CISA Known Exploited Vulnerabilities catalog)",
        )
    matched_cwes = [c for c in cwe_ids if c.upper() in HIGH_RISK_CWES]
    lower_summary = summary.lower()
    matched_kws = [kw for kw in EXPLOIT_KEYWORDS if kw in lower_summary]

    if matched_cwes and matched_kws:
        return 0.90, f"High-risk CWEs ({', '.join(matched_cwes)}) + keywords ({', '.join(matched_kws[:2])})"
    if matched_cwes:
        return 0.75, f"High-risk CWE classes: {', '.join(matched_cwes)}"
    if matched_kws:
        return 0.65, f"Advisory text signals: {', '.join(matched_kws[:2])}"
    return 0.30, "No known exploitability CWE or keyword signals in advisory"


def _exposure_factor(direct_flag: bool, depth: int, is_dev: bool) -> tuple[float, str]:
    if is_dev:
        return 0.40, "Development/optional dependency scope"
    if direct_flag:
        return 1.00, "Direct dependency declared by project"
    if depth <= 2:
        return 0.70, f"Shallow transitive dependency (depth={depth})"
    return 0.45, f"Deep transitive dependency (depth={depth})"


def _reachability_factor(direct_flag: bool, depth: int, is_dev: bool) -> tuple[float, str]:
    if is_dev:
        return 0.35, "Dev/test-only proxy (lower production reachability)"
    if direct_flag:
        return 0.95, "Direct import surface proxy (depth=1)"
    if depth == 2:
        return 0.65, "Transitive reachability proxy (depth=2)"
    return 0.40, f"Indirect transitive reachability proxy (depth={depth})"


def _criticality_factor(project_criticality: str) -> tuple[float, str]:
    mapping = {
        "critical": 1.00,
        "high": 0.80,
        "medium": 0.55,
        "low": 0.30,
    }
    crit = project_criticality.lower()
    return mapping.get(crit, 0.55), f"Project asset criticality: {crit}"


def _confidence_factor(match_confidence: str) -> tuple[float, str]:
    mapping = {"high": 1.00, "medium": 0.70, "low": 0.40}
    conf = match_confidence.lower()
    return mapping.get(conf, 0.70), f"Version-match confidence: {conf}"


def compute_contextual_risk(
    *,
    severity: str,
    cvss_score: float | None,
    cwe_ids: list[str],
    summary: str,
    direct_flag: bool,
    depth: int,
    is_dev: bool,
    project_criticality: str,
    match_confidence: str,
    fixed_version: str | None,
    weights: dict[str, float] | None = None,
    is_kev: bool = False,
    kev_details: dict | None = None,
) -> RiskScoreResult:
    """Calculate an explainable 0-100 contextual risk score and priority tier."""
    active_weights = {**DEFAULT_RISK_WEIGHTS, **(weights or {})}
    total_weight = sum(max(0.0, float(v)) for v in active_weights.values()) or 100.0

    raw_factors = {
        "severity": _severity_factor(severity, cvss_score),
        "exploit_evidence": _exploit_evidence_factor(cwe_ids, summary, is_kev=is_kev),
        "exposure": _exposure_factor(direct_flag, depth, is_dev),
        "reachability": _reachability_factor(direct_flag, depth, is_dev),
        "criticality": _criticality_factor(project_criticality),
        "confidence": _confidence_factor(match_confidence),
    }

    contributions: list[dict] = []
    score_sum = 0.0
    for key, (factor_val, evidence_text) in raw_factors.items():
        w_raw = max(0.0, float(active_weights.get(key, 0.0)))
        w_norm = (w_raw / total_weight) * 100.0
        contrib = round(factor_val * w_norm, 2)
        score_sum += contrib
        contributions.append(
            {
                "factor": key,
                "raw_score": round(factor_val, 3),
                "weight_pct": round(w_norm, 1),
                "contribution": contrib,
                "evidence": evidence_text,
            }
        )

    final_score = round(min(100.0, max(0.0, score_sum)), 1)
    if final_score >= 80.0:
        priority = "P1"
    elif final_score >= 60.0:
        priority = "P2"
    elif final_score >= 35.0:
        priority = "P3"
    else:
        priority = "P4"

    recommendation = (
        f"Upgrade package to {fixed_version} or higher and submit a new scan to verify closure."
        if fixed_version
        else "Review advisory references, apply vendor mitigation or remove package, then re-scan to verify."
    )

    explanation = {
        "score_0_to_100": final_score,
        "priority": priority,
        "is_kev": bool(is_kev),
        "kev_details": kev_details,
        "factors": contributions,
        "recommended_action": recommendation,
        "fixed_version": fixed_version,
        "disclaimer": (
            "Priority score (0-100) is a weighted contextual heuristic aid, "
            "not a calibrated exploit probability."
        ),
    }
    return RiskScoreResult(risk_score=final_score, priority=priority, explanation=explanation)
