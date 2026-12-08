"""Python pip parsers for requirements.txt and pyproject.toml."""

import re
import tomllib

from app.modules.dependencies.normalizer import (
    ParsedComponent,
    ParsedEdge,
    ParsedResult,
    build_purl,
    canonicalize_package_name,
)


REQ_SPEC_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?\s*(.*)$"
)
EXACT_PIN_RE = re.compile(r"^===\s*([^\s,;]+)|^==\s*([^\s,;*=<>!~]+)$")


def _parse_pep508_line(raw_line: str, source_file: str, scope: str = "runtime") -> tuple[ParsedComponent | None, str | None]:
    """Parse one PEP 508 requirement string into a normalized ParsedComponent."""
    no_comment = raw_line.split("#", 1)[0].strip()
    if not no_comment:
        return None, None
    if no_comment.startswith("-"):
        return None, f"Skipped pip directive '{no_comment}' in {source_file}."

    # Separate environment marker (; python_version < ...)
    spec_part = no_comment.split(";", 1)[0].strip()
    if " @ " in spec_part:
        name_raw = spec_part.split(" @ ", 1)[0].strip()
        canonical = canonicalize_package_name("pip", name_raw)
        purl = build_purl("pip", canonical, "unresolved", resolved=False)
        comp = ParsedComponent(
            ecosystem="pip",
            package_name=canonical,
            version="unresolved",
            purl=purl,
            direct_flag=True,
            depth=1,
            source_file=source_file,
            resolution_status="unresolved",
            raw_spec=spec_part[:255],
            metadata={"scope": scope, "reason": "direct_url_dependency"},
        )
        return comp, f"Unresolved direct URL dependency '{canonical}' in {source_file}."

    match = REQ_SPEC_RE.match(spec_part)
    if not match:
        return None, f"Unparseable Python requirement '{spec_part}' in {source_file}."

    raw_name, extras, constraint = match.group(1), match.group(2), match.group(3).strip()
    canonical = canonicalize_package_name("pip", raw_name)

    pin_match = EXACT_PIN_RE.match(constraint)
    if pin_match:
        version = (pin_match.group(1) or pin_match.group(2)).strip()
        resolved = True
        status_str = "resolved"
        warning = None
    else:
        version = "unresolved"
        resolved = False
        status_str = "unresolved"
        warning = (
            f"Python package '{canonical}' ({constraint or 'unpinned'}) has no exact '==' pin; "
            "marked unresolved."
        )

    purl = build_purl("pip", canonical, version, resolved=resolved)
    meta = {"scope": scope}
    if extras:
        meta["extras"] = [e.strip() for e in extras.split(",") if e.strip()]

    comp = ParsedComponent(
        ecosystem="pip",
        package_name=canonical,
        version=version,
        purl=purl,
        direct_flag=True,
        depth=1,
        source_file=source_file,
        resolution_status=status_str,
        raw_spec=spec_part[:255],
        metadata=meta,
    )
    return comp, warning


def parse_requirements_txt(content: bytes, source_file: str) -> ParsedResult:
    """Parse a pip requirements.txt file."""
    result = ParsedResult()
    seen: set[tuple[str, str, str]] = set()
    text = content.decode("utf-8")

    # Join line continuations
    lines: list[str] = []
    buffer = ""
    for line in text.splitlines():
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
        else:
            lines.append(buffer + stripped)
            buffer = ""
    if buffer:
        lines.append(buffer)

    for line in lines:
        comp, warn = _parse_pep508_line(line, source_file)
        if warn:
            result.warnings.append(warn)
        if comp and comp.key not in seen:
            seen.add(comp.key)
            result.components.append(comp)
            result.edges.append(
                ParsedEdge(
                    parent_key=None,
                    child_key=comp.key,
                    depth=1,
                    direct_flag=True,
                    source_file=source_file,
                )
            )
    return result


def parse_pyproject_toml(content: bytes, source_file: str) -> ParsedResult:
    """Parse PEP 621 dependencies from pyproject.toml."""
    result = ParsedResult()
    try:
        data = tomllib.loads(content.decode("utf-8"))
    except tomllib.TOMLDecodeError as exc:
        result.warnings.append(f"Malformed TOML in {source_file}: {exc}")
        return result

    project_tbl = data.get("project", {})
    if not isinstance(project_tbl, dict):
        return result

    seen: set[tuple[str, str, str]] = set()
    specs: list[tuple[str, str]] = []

    for dep in project_tbl.get("dependencies", []) or []:
        if isinstance(dep, str):
            specs.append((dep, "runtime"))

    opt_deps = project_tbl.get("optional-dependencies", {}) or {}
    if isinstance(opt_deps, dict):
        for group_name, deps in opt_deps.items():
            if isinstance(deps, list):
                for dep in deps:
                    if isinstance(dep, str):
                        specs.append((dep, f"optional:{group_name}"))

    for raw_spec, scope in specs:
        comp, warn = _parse_pep508_line(raw_spec, source_file, scope=scope)
        if warn:
            result.warnings.append(warn)
        if comp and comp.key not in seen:
            seen.add(comp.key)
            result.components.append(comp)
            result.edges.append(
                ParsedEdge(
                    parent_key=None,
                    child_key=comp.key,
                    depth=1,
                    direct_flag=True,
                    source_file=source_file,
                )
            )
    return result
