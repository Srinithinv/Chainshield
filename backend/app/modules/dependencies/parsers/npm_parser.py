"""Node.js npm parsers for package.json and package-lock.json (v1, v2, v3)."""

from collections import deque
import json
import re

from app.modules.dependencies.normalizer import (
    ComponentKey,
    ParsedComponent,
    ParsedEdge,
    ParsedResult,
    build_purl,
    canonicalize_package_name,
)


EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def parse_package_json(content: bytes, source_file: str) -> ParsedResult:
    """Parse direct dependencies from package.json without guessing range versions."""
    result = ParsedResult()
    data = json.loads(content.decode("utf-8"))

    seen: set[ComponentKey] = set()
    groups = [
        ("dependencies", "runtime"),
        ("devDependencies", "dev"),
    ]
    for section, scope in groups:
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for raw_name, raw_range in deps.items():
            name = canonicalize_package_name("npm", str(raw_name))
            spec = str(raw_range).strip()
            if EXACT_SEMVER_RE.match(spec):
                version = spec
                resolved = True
                status_str = "resolved"
            else:
                version = "unresolved"
                resolved = False
                status_str = "unresolved"
                result.warnings.append(
                    f"npm package '{name}' ({spec}) is a range without a lockfile; marked unresolved."
                )

            comp = ParsedComponent(
                ecosystem="npm",
                package_name=name,
                version=version,
                purl=build_purl("npm", name, version, resolved=resolved),
                direct_flag=True,
                depth=1,
                source_file=source_file,
                resolution_status=status_str,
                raw_spec=spec[:255],
                metadata={"scope": scope},
            )
            if comp.key not in seen:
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


def _name_from_lock_path(pkg_path: str) -> str:
    """Extract package name from a lockfile v2/v3 'node_modules/...' path."""
    marker = "node_modules/"
    idx = pkg_path.rfind(marker)
    if idx != -1:
        return pkg_path[idx + len(marker) :]
    return pkg_path


def _resolve_lock_entry_path(
    packages_map: dict,
    parent_path: str,
    dep_name: str,
) -> str | None:
    """Resolve npm node_modules hoisting from parent_path upward."""
    cur = parent_path
    while True:
        candidate = f"{cur}/node_modules/{dep_name}" if cur else f"node_modules/{dep_name}"
        if candidate in packages_map:
            return candidate
        if not cur:
            return None
        if "/node_modules/" in cur:
            cur = cur.rsplit("/node_modules/", 1)[0]
        else:
            cur = ""


def _parse_lock_v2_v3(data: dict, source_file: str) -> ParsedResult:
    """Parse package-lock.json lockfileVersion 2 or 3 with BFS depth and cycle safety."""
    result = ParsedResult()
    packages_map = data.get("packages") or {}
    root_entry = packages_map.get("", {})
    direct_deps: dict[str, tuple[str, str]] = {}

    for section, scope in [("dependencies", "runtime"), ("devDependencies", "dev")]:
        sec_map = root_entry.get(section) or {}
        if isinstance(sec_map, dict):
            for name, spec in sec_map.items():
                direct_deps[canonicalize_package_name("npm", name)] = (str(spec), scope)

    # Fallback to top-level dependencies if root entry omitted them
    if not direct_deps:
        for name, spec in (data.get("dependencies") or {}).items():
            if isinstance(spec, dict):
                direct_deps[canonicalize_package_name("npm", name)] = (
                    str(spec.get("version", "")),
                    "dev" if spec.get("dev") else "runtime",
                )

    path_to_comp: dict[str, ParsedComponent] = {}
    for pkg_path, info in packages_map.items():
        if pkg_path == "" or not isinstance(info, dict):
            continue
        raw_name = info.get("name") or _name_from_lock_path(pkg_path)
        name = canonicalize_package_name("npm", str(raw_name))
        version = str(info.get("version") or "").strip()
        resolved = bool(version)
        if not resolved:
            version = "unresolved"
            result.warnings.append(f"Lockfile entry '{pkg_path}' missing version; marked unresolved.")

        is_direct = pkg_path == f"node_modules/{name}" and name in direct_deps
        license_val = info.get("license")
        license_str = license_val if isinstance(license_val, str) else None

        path_to_comp[pkg_path] = ParsedComponent(
            ecosystem="npm",
            package_name=name,
            version=version,
            purl=build_purl("npm", name, version, resolved=resolved),
            direct_flag=is_direct,
            depth=1 if is_direct else 999,
            source_file=source_file,
            resolution_status="resolved" if resolved else "unresolved",
            license_id=license_str,
            raw_spec=direct_deps[name][0][:255] if name in direct_deps else version,
            metadata={
                "dev": bool(info.get("dev", False)),
                "has_install_script": bool(info.get("hasInstallScript", False)),
            },
        )

    # BFS from root direct dependencies to assign accurate depths and edges (cycle-safe)
    queue: deque[tuple[str, int]] = deque()
    seen_edges: set[tuple[ComponentKey | None, ComponentKey]] = set()

    for dep_name in sorted(direct_deps):
        entry_path = _resolve_lock_entry_path(packages_map, "", dep_name)
        if entry_path and entry_path in path_to_comp:
            comp = path_to_comp[entry_path]
            comp.direct_flag = True
            comp.depth = 1
            edge_sig = (None, comp.key)
            if edge_sig not in seen_edges:
                seen_edges.add(edge_sig)
                result.edges.append(
                    ParsedEdge(
                        parent_key=None,
                        child_key=comp.key,
                        depth=1,
                        direct_flag=True,
                        source_file=source_file,
                    )
                )
            queue.append((entry_path, 1))
        else:
            result.warnings.append(
                f"Direct npm dependency '{dep_name}' missing from lockfile packages map."
            )

    visited_paths: set[str] = {p for p, _ in queue}
    while queue:
        parent_path, parent_depth = queue.popleft()
        parent_info = packages_map.get(parent_path, {})
        parent_comp = path_to_comp[parent_path]
        child_deps = parent_info.get("dependencies") or {}
        if not isinstance(child_deps, dict):
            continue
        for child_name in child_deps:
            child_path = _resolve_lock_entry_path(
                packages_map, parent_path, canonicalize_package_name("npm", str(child_name))
            )
            if not child_path:
                child_path = _resolve_lock_entry_path(packages_map, parent_path, str(child_name))
            if not child_path or child_path not in path_to_comp:
                continue
            child_comp = path_to_comp[child_path]
            next_depth = parent_depth + 1
            if next_depth < child_comp.depth:
                child_comp.depth = next_depth
            edge_sig = (parent_comp.key, child_comp.key)
            if edge_sig not in seen_edges:
                seen_edges.add(edge_sig)
                result.edges.append(
                    ParsedEdge(
                        parent_key=parent_comp.key,
                        child_key=child_comp.key,
                        depth=next_depth,
                        direct_flag=False,
                        source_file=source_file,
                    )
                )
            if child_path not in visited_paths:
                visited_paths.add(child_path)
                queue.append((child_path, next_depth))

    # Deduplicate by ComponentKey, preferring lowest depth / direct=True
    by_key: dict[ComponentKey, ParsedComponent] = {}
    for comp in path_to_comp.values():
        if comp.depth == 999:
            comp.depth = 2
        existing = by_key.get(comp.key)
        if not existing:
            by_key[comp.key] = comp
        else:
            existing.direct_flag = existing.direct_flag or comp.direct_flag
            existing.depth = min(existing.depth, comp.depth)

    result.components = list(by_key.values())
    return result


def _parse_lock_v1(data: dict, source_file: str) -> ParsedResult:
    """Parse legacy package-lock.json lockfileVersion 1 recursive dependencies."""
    result = ParsedResult()
    by_key: dict[ComponentKey, ParsedComponent] = {}
    seen_edges: set[tuple[ComponentKey | None, ComponentKey]] = set()

    def walk(deps_dict: dict, parent_key: ComponentKey | None, depth: int, ancestry: set[ComponentKey]) -> None:
        for raw_name, info in deps_dict.items():
            if not isinstance(info, dict):
                continue
            name = canonicalize_package_name("npm", str(raw_name))
            version = str(info.get("version") or "").strip()
            resolved = bool(version)
            if not resolved:
                version = "unresolved"
                result.warnings.append(f"Lockfile v1 entry '{name}' missing version; marked unresolved.")
            comp = ParsedComponent(
                ecosystem="npm",
                package_name=name,
                version=version,
                purl=build_purl("npm", name, version, resolved=resolved),
                direct_flag=(depth == 1),
                depth=depth,
                source_file=source_file,
                resolution_status="resolved" if resolved else "unresolved",
                metadata={
                "dev": bool(info.get("dev", False)),
                "has_install_script": bool(info.get("hasInstallScript", False)),
            },
            )
            existing = by_key.get(comp.key)
            if not existing:
                by_key[comp.key] = comp
            else:
                existing.direct_flag = existing.direct_flag or comp.direct_flag
                existing.depth = min(existing.depth, comp.depth)

            edge_sig = (parent_key, comp.key)
            if edge_sig not in seen_edges:
                seen_edges.add(edge_sig)
                result.edges.append(
                    ParsedEdge(
                        parent_key=parent_key,
                        child_key=comp.key,
                        depth=depth,
                        direct_flag=(depth == 1),
                        source_file=source_file,
                    )
                )

            nested = info.get("dependencies")
            if isinstance(nested, dict) and comp.key not in ancestry:
                walk(nested, comp.key, depth + 1, ancestry | {comp.key})

    top_deps = data.get("dependencies") or {}
    if isinstance(top_deps, dict):
        walk(top_deps, None, 1, set())

    result.components = list(by_key.values())
    return result


def parse_package_lock_json(content: bytes, source_file: str) -> ParsedResult:
    """Parse package-lock.json (v1, v2, or v3)."""
    data = json.loads(content.decode("utf-8"))
    if "packages" in data and isinstance(data["packages"], dict):
        return _parse_lock_v2_v3(data, source_file)
    return _parse_lock_v1(data, source_file)
