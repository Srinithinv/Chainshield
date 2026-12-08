"""Parsers for Go (go.mod) and Rust (Cargo.lock) dependency manifests."""

import re
import tomllib

from app.modules.dependencies.normalizer import (
    ParsedComponent,
    ParsedEdge,
    ParsedResult,
    build_purl,
    canonicalize_package_name,
)


GO_MODULE_RE = re.compile(r"^\s*module\s+([^\s/]+(?:/[^\s]+)*)")
GO_REQ_LINE_RE = re.compile(r"^\s*([^\s]+)\s+(v[^\s]+)(?:\s*//\s*(.*))?$")


def parse_go_mod(content_bytes: bytes, source_file: str) -> ParsedResult:
    """Parse a Go go.mod file extracting direct and indirect module requirements."""
    text = content_bytes.decode("utf-8", errors="replace")
    result = ParsedResult()
    in_require_block = False
    seen_keys: set[tuple[str, str, str]] = set()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if GO_MODULE_RE.match(line) or line.startswith("go ") or line.startswith("toolchain "):
            continue

        if line.startswith("require ("):
            in_require_block = True
            continue
        if in_require_block:
            if line == ")":
                in_require_block = False
                continue
            candidate = line
        elif line.startswith("require "):
            candidate = line[len("require ") :].strip()
        else:
            continue

        m = GO_REQ_LINE_RE.match(candidate)
        if not m:
            result.warnings.append(f"Unrecognized go.mod requirement '{candidate}' in {source_file}.")
            continue

        mod_path, ver_raw, comment = m.group(1), m.group(2), (m.group(3) or "")
        is_indirect = "indirect" in comment.lower()
        canonical = canonicalize_package_name("go", mod_path)
        ver_clean = ver_raw.strip()
        purl = build_purl("go", canonical, ver_clean, resolved=True)
        comp = ParsedComponent(
            ecosystem="go",
            package_name=canonical,
            version=ver_clean,
            purl=purl,
            direct_flag=not is_indirect,
            depth=2 if is_indirect else 1,
            source_file=source_file,
            resolution_status="resolved",
            raw_spec=f"{mod_path} {ver_clean}"[:255],
            metadata={"indirect": is_indirect},
        )
        if comp.key not in seen_keys:
            seen_keys.add(comp.key)
            result.components.append(comp)
            result.edges.append(
                ParsedEdge(
                    parent_key=None,
                    child_key=comp.key,
                    depth=comp.depth,
                    direct_flag=comp.direct_flag,
                    source_file=source_file,
                )
            )

    return result


def parse_cargo_lock(content_bytes: bytes, source_file: str) -> ParsedResult:
    """Parse a Rust Cargo.lock TOML file with dependency graph edges."""
    result = ParsedResult()
    try:
        doc = tomllib.loads(content_bytes.decode("utf-8"))
    except tomllib.TOMLDecodeError as exc:
        result.warnings.append(f"Failed to parse Cargo.lock '{source_file}': {exc}")
        return result

    packages = doc.get("package") or []
    if not isinstance(packages, list):
        return result

    root_pkgs: list[dict] = []
    crate_pkgs: list[dict] = []
    by_name: dict[str, list[ParsedComponent]] = {}

    for pkg in packages:
        if not isinstance(pkg, dict) or not pkg.get("name") or not pkg.get("version"):
            continue
        if "source" not in pkg:
            root_pkgs.append(pkg)
        else:
            crate_pkgs.append(pkg)

    direct_names: set[str] = set()
    for root in root_pkgs:
        for dep_ref in root.get("dependencies") or []:
            dep_name = str(dep_ref).split()[0].strip().lower()
            if dep_name:
                direct_names.add(dep_name)

    # If no workspace root package is present without `source`, treat all as depth 1
    has_roots = len(root_pkgs) > 0

    for pkg in crate_pkgs:
        raw_name = str(pkg["name"]).strip()
        ver = str(pkg["version"]).strip()
        canonical = canonicalize_package_name("cargo", raw_name)
        is_direct = (canonical in direct_names) if has_roots else True
        depth = 1 if is_direct else 2
        comp = ParsedComponent(
            ecosystem="cargo",
            package_name=canonical,
            version=ver,
            purl=build_purl("cargo", canonical, ver, resolved=True),
            direct_flag=is_direct,
            depth=depth,
            source_file=source_file,
            resolution_status="resolved",
            raw_spec=f"{raw_name}@{ver}"[:255],
            metadata={"source": str(pkg.get("source") or ""), "checksum": str(pkg.get("checksum") or "")[:64]},
        )
        result.components.append(comp)
        by_name.setdefault(canonical, []).append(comp)
        if is_direct:
            result.edges.append(
                ParsedEdge(
                    parent_key=None,
                    child_key=comp.key,
                    depth=1,
                    direct_flag=True,
                    source_file=source_file,
                )
            )

    for pkg in crate_pkgs:
        parent_name = canonicalize_package_name("cargo", str(pkg["name"]))
        parent_ver = str(pkg["version"]).strip()
        parent_key = ("cargo", parent_name, parent_ver)
        for dep_ref in pkg.get("dependencies") or []:
            parts = str(dep_ref).split()
            if not parts:
                continue
            child_name = canonicalize_package_name("cargo", parts[0])
            candidates = by_name.get(child_name) or []
            target = None
            if len(parts) >= 2:
                for c in candidates:
                    if c.version == parts[1]:
                        target = c
                        break
            if not target and candidates:
                target = candidates[0]
            if target:
                result.edges.append(
                    ParsedEdge(
                        parent_key=parent_key,
                        child_key=target.key,
                        depth=2 if target.depth < 2 else target.depth,
                        direct_flag=False,
                        source_file=source_file,
                    )
                )

    return result
