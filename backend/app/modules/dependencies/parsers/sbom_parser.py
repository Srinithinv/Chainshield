"""SBOM parsers for CycloneDX JSON and SPDX JSON within the supported subset."""

from collections import deque
import json

from app.modules.dependencies.normalizer import (
    ComponentKey,
    ParsedComponent,
    ParsedEdge,
    ParsedResult,
    build_purl,
    canonicalize_package_name,
    ecosystem_from_purl,
)


def _extract_cdx_license(comp_dict: dict) -> str | None:
    licenses = comp_dict.get("licenses") or []
    if not isinstance(licenses, list) or not licenses:
        return None
    first = licenses[0]
    if isinstance(first, dict):
        if isinstance(first.get("license"), dict):
            return first["license"].get("id") or first["license"].get("name")
        if isinstance(first.get("expression"), str):
            return first["expression"]
    return None


def parse_cyclonedx_json(content: bytes, source_file: str) -> ParsedResult:
    """Parse CycloneDX JSON SBOM components and dependency graph."""
    result = ParsedResult()
    data = json.loads(content.decode("utf-8"))

    root_ref = None
    meta_comp = (data.get("metadata") or {}).get("component")
    if isinstance(meta_comp, dict):
        root_ref = meta_comp.get("bom-ref")

    ref_to_comp: dict[str, ParsedComponent] = {}
    all_comps_by_key: dict[ComponentKey, ParsedComponent] = {}

    for idx, item in enumerate(data.get("components") or []):
        if not isinstance(item, dict):
            continue
        raw_purl = str(item.get("purl") or "").strip()
        parsed_purl = ecosystem_from_purl(raw_purl) if raw_purl else None

        if parsed_purl:
            eco, pkg_name, purl_ver = parsed_purl
            version = str(item.get("version") or purl_ver or "").strip()
        else:
            eco = "unknown"
            pkg_name = str(item.get("name") or f"unknown-{idx}").strip()
            version = str(item.get("version") or "").strip()

        pkg_name = canonicalize_package_name(eco, pkg_name)
        resolved = bool(version) and eco != "unknown"
        if not version:
            version = "unresolved"
            result.warnings.append(
                f"CycloneDX component '{pkg_name}' has no version; marked unresolved."
            )
        if eco == "unknown":
            result.warnings.append(
                f"CycloneDX component '{pkg_name}' lacks a purl/ecosystem; marked unresolved."
            )

        final_purl = raw_purl or build_purl(eco, pkg_name, version, resolved=bool(version != "unresolved"))
        comp = ParsedComponent(
            ecosystem=eco,
            package_name=pkg_name,
            version=version,
            purl=final_purl,
            direct_flag=True,
            depth=1,
            source_file=source_file,
            resolution_status="resolved" if resolved else "unresolved",
            license_id=_extract_cdx_license(item),
            raw_spec=version,
            metadata={"sbom_format": "cyclonedx", "type": item.get("type", "library")},
        )
        bom_ref = str(item.get("bom-ref") or final_purl or f"ref-{idx}")
        ref_to_comp[bom_ref] = comp
        all_comps_by_key[comp.key] = comp

    # Build dependency graph via BFS when dependency edges are provided
    dep_list = data.get("dependencies") or []
    adj: dict[str, list[str]] = {}
    for entry in dep_list:
        if isinstance(entry, dict) and entry.get("ref"):
            adj[str(entry["ref"])] = [str(d) for d in (entry.get("dependsOn") or [])]

    seen_edges: set[tuple[ComponentKey | None, ComponentKey]] = set()
    if adj:
        # Reset defaults before graph traversal
        for comp in ref_to_comp.values():
            comp.direct_flag = False
            comp.depth = 999

        if root_ref and root_ref in adj:
            direct_refs = adj[root_ref]
        else:
            all_children = {child for children in adj.values() for child in children}
            direct_refs = [r for r in ref_to_comp if r not in all_children] or list(ref_to_comp)

        queue: deque[tuple[str, int]] = deque()
        visited: set[str] = set()
        for ref in direct_refs:
            if ref in ref_to_comp:
                c = ref_to_comp[ref]
                c.direct_flag = True
                c.depth = 1
                edge_sig = (None, c.key)
                if edge_sig not in seen_edges:
                    seen_edges.add(edge_sig)
                    result.edges.append(
                        ParsedEdge(
                            parent_key=None,
                            child_key=c.key,
                            depth=1,
                            direct_flag=True,
                            source_file=source_file,
                        )
                    )
                queue.append((ref, 1))
                visited.add(ref)

        while queue:
            parent_ref, depth = queue.popleft()
            parent_comp = ref_to_comp[parent_ref]
            for child_ref in adj.get(parent_ref, []):
                if child_ref not in ref_to_comp:
                    continue
                child_comp = ref_to_comp[child_ref]
                next_depth = depth + 1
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
                if child_ref not in visited:
                    visited.add(child_ref)
                    queue.append((child_ref, next_depth))

        for comp in ref_to_comp.values():
            if comp.depth == 999:
                comp.direct_flag = True
                comp.depth = 1
    else:
        for comp in all_comps_by_key.values():
            result.edges.append(
                ParsedEdge(
                    parent_key=None,
                    child_key=comp.key,
                    depth=1,
                    direct_flag=True,
                    source_file=source_file,
                )
            )

    result.components = list(all_comps_by_key.values())
    return result


def parse_spdx_json(content: bytes, source_file: str) -> ParsedResult:
    """Parse SPDX JSON SBOM packages and DEPENDS_ON/DESCRIBES relationships."""
    result = ParsedResult()
    data = json.loads(content.decode("utf-8"))

    described_ids = set(data.get("documentDescribes") or [])
    for rel in data.get("relationships") or []:
        if isinstance(rel, dict) and rel.get("relationshipType") == "DESCRIBES":
            if rel.get("relatedSpdxElement"):
                described_ids.add(str(rel["relatedSpdxElement"]))

    spdx_to_comp: dict[str, ParsedComponent] = {}
    by_key: dict[ComponentKey, ParsedComponent] = {}

    for pkg in data.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        spdx_id = str(pkg.get("SPDXID") or "")
        # Skip the root document self-package if it represents the project itself
        if spdx_id in described_ids and len(data.get("packages") or []) > 1:
            continue

        raw_purl = ""
        for ref in pkg.get("externalRefs") or []:
            if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                raw_purl = str(ref.get("referenceLocator") or "").strip()
                break

        parsed_purl = ecosystem_from_purl(raw_purl) if raw_purl else None
        if parsed_purl:
            eco, pkg_name, purl_ver = parsed_purl
            version = str(pkg.get("versionInfo") or purl_ver or "").strip()
        else:
            eco = "unknown"
            pkg_name = str(pkg.get("name") or spdx_id).strip()
            version = str(pkg.get("versionInfo") or "").strip()

        pkg_name = canonicalize_package_name(eco, pkg_name)
        resolved = bool(version) and eco != "unknown"
        if not version:
            version = "unresolved"
            result.warnings.append(f"SPDX package '{pkg_name}' missing versionInfo; marked unresolved.")
        if eco == "unknown":
            result.warnings.append(f"SPDX package '{pkg_name}' lacks a purl externalRef; marked unresolved.")

        lic = pkg.get("licenseConcluded") or pkg.get("licenseDeclared")
        if lic in {"NOASSERTION", "NONE", ""}:
            lic = None

        final_purl = raw_purl or build_purl(eco, pkg_name, version, resolved=bool(version != "unresolved"))
        comp = ParsedComponent(
            ecosystem=eco,
            package_name=pkg_name,
            version=version,
            purl=final_purl,
            direct_flag=True,
            depth=1,
            source_file=source_file,
            resolution_status="resolved" if resolved else "unresolved",
            license_id=str(lic) if lic else None,
            raw_spec=version,
            metadata={"sbom_format": "spdx", "spdx_id": spdx_id},
        )
        spdx_to_comp[spdx_id] = comp
        by_key[comp.key] = comp

    adj: dict[str, list[str]] = {}
    for rel in data.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        if rel.get("relationshipType") == "DEPENDS_ON":
            parent_id = str(rel.get("spdxElementId") or "")
            child_id = str(rel.get("relatedSpdxElement") or "")
            if parent_id and child_id:
                adj.setdefault(parent_id, []).append(child_id)

    seen_edges: set[tuple[ComponentKey | None, ComponentKey]] = set()
    has_dep_edges = any(pid in spdx_to_comp or pid in described_ids for pid in adj)
    if has_dep_edges:
        for comp in spdx_to_comp.values():
            comp.direct_flag = False
            comp.depth = 999

        direct_ids: list[str] = []
        for root_id in described_ids:
            direct_ids.extend(adj.get(root_id, []))
        if not direct_ids:
            all_children = {c for children in adj.values() for c in children}
            direct_ids = [sid for sid in spdx_to_comp if sid not in all_children]

        queue: deque[tuple[str, int]] = deque()
        visited: set[str] = set()
        for sid in direct_ids:
            if sid in spdx_to_comp:
                c = spdx_to_comp[sid]
                c.direct_flag = True
                c.depth = 1
                edge_sig = (None, c.key)
                if edge_sig not in seen_edges:
                    seen_edges.add(edge_sig)
                    result.edges.append(
                        ParsedEdge(
                            parent_key=None,
                            child_key=c.key,
                            depth=1,
                            direct_flag=True,
                            source_file=source_file,
                        )
                    )
                queue.append((sid, 1))
                visited.add(sid)

        while queue:
            parent_id, depth = queue.popleft()
            parent_comp = spdx_to_comp[parent_id]
            for child_id in adj.get(parent_id, []):
                if child_id not in spdx_to_comp:
                    continue
                child_comp = spdx_to_comp[child_id]
                next_depth = depth + 1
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
                if child_id not in visited:
                    visited.add(child_id)
                    queue.append((child_id, next_depth))

        for comp in spdx_to_comp.values():
            if comp.depth == 999:
                comp.direct_flag = True
                comp.depth = 1
    else:
        for comp in by_key.values():
            result.edges.append(
                ParsedEdge(
                    parent_key=None,
                    child_key=comp.key,
                    depth=1,
                    direct_flag=True,
                    source_file=source_file,
                )
            )

    result.components = list(by_key.values())
    return result
