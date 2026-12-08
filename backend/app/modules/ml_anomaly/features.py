"""Transparent package-reputation feature extraction (no future-information leakage)."""

from difflib import SequenceMatcher
import re


POPULAR_PACKAGES: dict[str, tuple[str, ...]] = {
    "pip": (
        "requests",
        "flask",
        "django",
        "urllib3",
        "numpy",
        "pandas",
        "pyyaml",
        "jinja2",
        "fastapi",
        "starlette",
        "werkzeug",
        "httpx",
        "pytest",
        "sqlalchemy",
        "pydantic",
        "cryptography",
        "boto3",
        "pillow",
    ),
    "npm": (
        "axios",
        "lodash",
        "express",
        "react",
        "react-dom",
        "follow-redirects",
        "form-data",
        "moment",
        "chalk",
        "semver",
        "webpack",
        "typescript",
        "tailwindcss",
        "ms",
        "debug",
    ),
}

FEATURE_ORDER: tuple[str, ...] = (
    "name_typosquat_similarity",
    "version_jump_score",
    "has_install_script",
    "package_age_days",
    "release_burst_ratio",
    "maintainer_count",
    "metadata_inconsistency",
    "known_advisory_ratio",
)


def _typosquat_similarity(ecosystem: str, package_name: str) -> tuple[float, str | None]:
    """Return similarity to nearest popular package (0.0 if exact legitimate match)."""
    eco = "pip" if ecosystem.lower() in {"pip", "pypi"} else ecosystem.lower()
    targets = POPULAR_PACKAGES.get(eco, ())
    clean = package_name.strip().lower()
    if clean in targets:
        return 0.0, None

    best_ratio = 0.0
    best_target: str | None = None
    for target in targets:
        ratio = SequenceMatcher(None, clean, target).ratio()
        if ratio > best_ratio:
            best_ratio = ratio
            best_target = target

    if best_ratio >= 0.72:
        return round(best_ratio, 3), best_target
    return 0.0, None


def _version_jump_score(version: str) -> float:
    """Detect suspicious high major version numbers typical of dependency confusion."""
    if not version or version == "unresolved":
        return 0.25
    m = re.match(r"^v?(\d+)", version.strip())
    if not m:
        return 0.1
    major = int(m.group(1))
    if major >= 90:
        return 1.0
    if major >= 50:
        return 0.75
    if major >= 20:
        return 0.35
    return 0.0


def extract_package_features(
    *,
    ecosystem: str,
    package_name: str,
    version: str,
    license_id: str | None,
    purl: str,
    metadata: dict | None,
    advisory_count: int = 0,
) -> tuple[dict[str, float], list[str], dict]:
    """
    Extract deterministic feature vector, available-feature list, and human notes.
    Only features genuinely observed from manifest/SBOM/advisory state are listed
    in available_features; defaults are disclosed transparently.
    """
    meta = metadata or {}
    available: list[str] = ["name_typosquat_similarity", "version_jump_score", "metadata_inconsistency", "known_advisory_ratio"]

    typo_sim, typo_target = _typosquat_similarity(ecosystem, package_name)
    ver_jump = _version_jump_score(version)

    # Lifecycle script indicator (when present in metadata or package_json)
    if "has_install_script" in meta:
        has_script = 1.0 if meta["has_install_script"] else 0.0
        available.append("has_install_script")
    else:
        has_script = 0.0

    if "package_age_days" in meta and isinstance(meta["package_age_days"], (int, float)):
        age_days = float(meta["package_age_days"])
        available.append("package_age_days")
    else:
        # Neutral baseline when registry age snapshot is unavailable offline
        age_days = 365.0

    if "release_burst_ratio" in meta and isinstance(meta["release_burst_ratio"], (int, float)):
        burst = float(meta["release_burst_ratio"])
        available.append("release_burst_ratio")
    else:
        burst = 0.15

    if "maintainer_count" in meta and isinstance(meta["maintainer_count"], (int, float)):
        maintainers = float(meta["maintainer_count"])
        available.append("maintainer_count")
    else:
        maintainers = 2.0

    inconsistency = 0.0
    if ecosystem == "unknown":
        inconsistency += 0.5
    if not license_id:
        inconsistency += 0.3
    if not version or version == "unresolved":
        inconsistency += 0.2
    inconsistency = round(min(1.0, inconsistency), 3)

    adv_ratio = round(min(5, max(0, advisory_count)) / 5.0, 3)

    features = {
        "name_typosquat_similarity": typo_sim,
        "version_jump_score": ver_jump,
        "has_install_script": has_script,
        "package_age_days": age_days,
        "release_burst_ratio": burst,
        "maintainer_count": maintainers,
        "metadata_inconsistency": inconsistency,
        "known_advisory_ratio": adv_ratio,
    }
    context = {
        "typosquat_target": typo_target,
        "missing_registry_signals": [f for f in FEATURE_ORDER if f not in available],
    }
    return features, available, context


def compute_rule_baseline_score(features: dict[str, float]) -> tuple[float, list[str]]:
    """Transparent deterministic rule baseline in [0.0, 1.0] for comparison with ML."""
    score = 0.0
    reasons: list[str] = []

    if features["name_typosquat_similarity"] >= 0.78:
        score += 0.42
        reasons.append(f"High typosquat similarity ({features['name_typosquat_similarity']:.2f})")
    if features["version_jump_score"] >= 0.75:
        score += 0.30
        reasons.append(f"Abnormal high major version ({features['version_jump_score']:.2f})")
    if features["has_install_script"] >= 1.0:
        score += 0.25
        reasons.append("Install/lifecycle script declared")
    if features["package_age_days"] < 30:
        score += 0.15
        reasons.append(f"Very new package ({int(features['package_age_days'])} days)")
    if features["metadata_inconsistency"] >= 0.5:
        score += 0.12
        reasons.append("Incomplete or inconsistent package metadata")

    return round(min(1.0, score), 4), reasons
