"""Dependency normalization, purl construction, and shared parser data structures."""

from dataclasses import dataclass, field
import re
from urllib.parse import quote


ComponentKey = tuple[str, str, str]  # (ecosystem, canonical_name, version)


@dataclass
class ParsedComponent:
    """Normalized component extracted from a manifest or SBOM."""

    ecosystem: str
    package_name: str
    version: str
    purl: str
    direct_flag: bool
    depth: int
    source_file: str
    resolution_status: str = "resolved"  # resolved | unresolved
    license_id: str | None = None
    raw_spec: str = ""
    metadata: dict = field(default_factory=dict)

    @property
    def key(self) -> ComponentKey:
        return (self.ecosystem, self.package_name, self.version)


@dataclass(frozen=True)
class ParsedEdge:
    """Directed dependency relationship inside a scan."""

    parent_key: ComponentKey | None  # None indicates direct dependency of submitted project
    child_key: ComponentKey
    depth: int
    direct_flag: bool
    source_file: str


@dataclass
class ParsedResult:
    """Combined output of parsing one manifest or SBOM document."""

    components: list[ParsedComponent] = field(default_factory=list)
    edges: list[ParsedEdge] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def canonicalize_package_name(ecosystem: str, raw_name: str) -> str:
    """Normalize package name according to ecosystem conventions."""
    cleaned = raw_name.strip()
    eco = ecosystem.lower()
    if eco in {"pip", "pypi"}:
        return re.sub(r"[-_.]+", "-", cleaned).lower()
    if eco in {"npm", "cargo", "crates.io"}:
        return cleaned.lower()
    if eco in {"go", "golang"}:
        return cleaned.lower()
    return cleaned


def build_purl(
    ecosystem: str,
    canonical_name: str,
    version: str,
    *,
    resolved: bool = True,
) -> str:
    """Construct a canonical Package URL (purl)."""
    eco = ecosystem.lower()
    if eco in {"pip", "pypi"}:
        purl_type = "pypi"
    elif eco in {"go", "golang"}:
        purl_type = "golang"
    elif eco in {"cargo", "crates.io"}:
        purl_type = "cargo"
    else:
        purl_type = eco

    if purl_type == "npm" and canonical_name.startswith("@") and "/" in canonical_name:
        namespace, name = canonical_name.split("/", 1)
        path_part = f"{quote(namespace, safe='')}/{quote(name, safe='')}"
    else:
        path_part = quote(canonical_name, safe="/")

    if resolved and version and version != "unresolved":
        return f"pkg:{purl_type}/{path_part}@{quote(version, safe='.-_+')}"
    return f"pkg:{purl_type}/{path_part}"


def ecosystem_from_purl(purl: str) -> tuple[str, str, str] | None:
    """Extract (ecosystem, package_name, version) from a purl string when valid."""
    if not purl or not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in body:
        return None
    purl_type, rest = body.split("/", 1)
    eco = "pip" if purl_type.lower() == "pypi" else purl_type.lower()
    if "@" in rest.split("/")[-1]:
        idx = rest.rfind("@")
        name_part, ver = rest[:idx], rest[idx + 1 :]
    else:
        name_part, ver = rest, ""
    from urllib.parse import unquote

    name = canonicalize_package_name(eco, unquote(name_part))
    return eco, name, unquote(ver)
