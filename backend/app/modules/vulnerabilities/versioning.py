"""Version-range matching for PEP 440 (pip) and SemVer (npm) OSV advisory ranges."""

from dataclasses import dataclass
import re
from packaging.version import InvalidVersion, Version


SEMVER_RE = re.compile(
    r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)


@dataclass(frozen=True)
class SemVerKey:
    """Comparable SemVer representation following SemVer 2.0.0 precedence."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[tuple[int, int | str], ...]
    is_prerelease: bool

    def _cmp_tuple(self) -> tuple:
        # Release versions have higher precedence than pre-release versions (1 > 0)
        return (self.major, self.minor, self.patch, 0 if self.is_prerelease else 1, self.prerelease)

    def __lt__(self, other: "SemVerKey") -> bool:
        return self._cmp_tuple() < other._cmp_tuple()

    def __le__(self, other: "SemVerKey") -> bool:
        return self._cmp_tuple() <= other._cmp_tuple()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVerKey):
            return NotImplemented
        return self._cmp_tuple() == other._cmp_tuple()

    def __gt__(self, other: "SemVerKey") -> bool:
        return self._cmp_tuple() > other._cmp_tuple()

    def __ge__(self, other: "SemVerKey") -> bool:
        return self._cmp_tuple() >= other._cmp_tuple()


def parse_semver(raw: str) -> SemVerKey | None:
    """Parse a SemVer string; return None if invalid."""
    m = SEMVER_RE.match(raw.strip())
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre_raw = m.group(4)
    if not pre_raw:
        return SemVerKey(major, minor, patch, (), False)
    parts: list[tuple[int, int | str]] = []
    for ident in pre_raw.split("."):
        if ident.isdigit():
            parts.append((0, int(ident)))
        else:
            parts.append((1, ident))
    return SemVerKey(major, minor, patch, tuple(parts), True)


def _parse_version(ecosystem: str, raw: str) -> Version | SemVerKey | None:
    eco = ecosystem.lower()
    if eco in {"pip", "pypi"}:
        try:
            return Version(raw.strip())
        except InvalidVersion:
            return None
    if eco in {"npm", "go", "golang", "cargo", "crates.io"}:
        return parse_semver(raw)
    try:
        return Version(raw.strip())
    except InvalidVersion:
        return parse_semver(raw)


def _version_in_osv_range(
    ecosystem: str,
    target_ver: Version | SemVerKey,
    events: list[dict],
) -> tuple[bool, str | None]:
    """Evaluate OSV introduced/fixed/last_affected event intervals."""
    affected = False
    fixed_ver: str | None = None

    for event in events:
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            intro = str(event["introduced"]).strip()
            if intro == "0":
                affected = True
            else:
                intro_v = _parse_version(ecosystem, intro)
                if intro_v is not None and type(intro_v) is type(target_ver):
                    if target_ver >= intro_v:
                        affected = True
        elif "fixed" in event:
            fixed_raw = str(event["fixed"]).strip()
            fixed_v = _parse_version(ecosystem, fixed_raw)
            if fixed_v is not None and type(fixed_v) is type(target_ver):
                if target_ver >= fixed_v:
                    affected = False
                elif affected and fixed_ver is None:
                    fixed_ver = fixed_raw
        elif "last_affected" in event:
            last_raw = str(event["last_affected"]).strip()
            last_v = _parse_version(ecosystem, last_raw)
            if last_v is not None and type(last_v) is type(target_ver):
                if target_ver > last_v:
                    affected = False

    return affected, fixed_ver


def match_version_against_affected(
    *,
    ecosystem: str,
    package_name: str,
    version: str,
    affected_ranges: list[dict],
) -> tuple[bool, str | None, str]:
    """
    Check if (ecosystem, package_name, version) matches any affected range.

    Returns (is_affected, fixed_version, confidence).
    """
    if not version or version == "unresolved":
        return False, None, "none"

    target_v = _parse_version(ecosystem, version)
    if target_v is None:
        return False, None, "none"

    eco_norm = "pip" if ecosystem.lower() in {"pip", "pypi"} else ecosystem.lower()
    pkg_norm = package_name.strip().lower()

    for entry in affected_ranges:
        if not isinstance(entry, dict):
            continue
        entry_eco = str(entry.get("ecosystem") or "").lower()
        entry_eco_norm = "pip" if entry_eco in {"pip", "pypi"} else entry_eco
        entry_pkg = str(entry.get("package_name") or "").strip().lower()
        # Canonicalize PyPI underscores/dots to hyphens for comparison
        if entry_eco_norm == "pip":
            entry_pkg = re.sub(r"[-_.]+", "-", entry_pkg)
            cmp_pkg = re.sub(r"[-_.]+", "-", pkg_norm)
        else:
            cmp_pkg = pkg_norm

        if entry_eco_norm and entry_eco_norm != eco_norm:
            continue
        if entry_pkg and entry_pkg != cmp_pkg:
            continue

        explicit_versions = entry.get("versions") or []
        if version in explicit_versions:
            # Find any fixed hint from ranges if available
            fixed_hint = _first_fixed_in_ranges(entry.get("ranges") or [])
            return True, fixed_hint, "high"

        for rng in entry.get("ranges") or []:
            events = rng.get("events") or []
            matched, fixed_ver = _version_in_osv_range(eco_norm, target_v, events)
            if matched:
                return True, fixed_ver, "high"

    return False, None, "none"


def _first_fixed_in_ranges(ranges: list[dict]) -> str | None:
    for rng in ranges:
        for ev in rng.get("events") or []:
            if isinstance(ev, dict) and "fixed" in ev:
                return str(ev["fixed"]).strip()
    return None


def severity_from_cvss_score(score: float | None) -> str:
    """Map numeric CVSS base score to qualitative severity."""
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "UNKNOWN"
