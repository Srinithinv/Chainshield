"""ChainShield local CLI scanner for scanning any repository directory offline/online."""

import argparse
import json
from pathlib import Path
import sys
import uuid

from app.modules.dependencies.service import _FORMAT_PARSERS
from app.modules.ingestion.service import (
    ALLOWED_EXTENSIONS,
    IngestedDocument,
    _detect_single_file_format,
)
from app.modules.ml_anomaly.static_inspector import inspect_code_artifacts
from app.modules.risk.scoring import compute_contextual_risk
from app.modules.vulnerabilities.curated_advisories import CURATED_ADVISORIES
from app.modules.vulnerabilities.kev_connector import CURATED_KEV_ENTRIES
from app.modules.vulnerabilities.versioning import match_version_against_affected


SKIP_DIRS = {".venv", "venv", "node_modules", ".git", "dist", "build", "__pycache__", ".pytest_cache"}
MANIFEST_NAMES = {
    "requirements.txt",
    "pyproject.toml",
    "package.json",
    "package-lock.json",
    "go.mod",
    "cargo.lock",
}


def _discover_inputs(target: Path) -> tuple[list[IngestedDocument], tuple[tuple[str, bytes], ...]]:
    docs: list[IngestedDocument] = []
    snippets: list[tuple[str, bytes]] = []

    if target.is_file():
        data = target.read_bytes()
        _in_type, fmt = _detect_single_file_format(target.name, data)
        docs.append(IngestedDocument(source_file=str(target), detected_format=fmt, content_bytes=data))
        if target.suffix.lower() in {".py", ".js", ".ts"}:
            snippets.append((str(target), data))
        return docs, tuple(snippets)

    for path in sorted(target.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts) or not path.is_file():
            continue
        lower = path.name.lower()
        rel = str(path.relative_to(target)).replace("\\", "/")
        if lower in MANIFEST_NAMES or lower.endswith(("-requirements.txt", ".cdx.json", ".spdx.json")):
            if path.suffix.lower() in ALLOWED_EXTENSIONS and path.stat().st_size <= 5 * 1024 * 1024:
                try:
                    data = path.read_bytes()
                    _in_type, fmt = _detect_single_file_format(path.name, data)
                    docs.append(IngestedDocument(source_file=rel, detected_format=fmt, content_bytes=data))
                except Exception:  # noqa: BLE001
                    continue
        elif lower.endswith((".py", ".js", ".ts")) and len(snippets) < 60:
            if path.stat().st_size <= 256 * 1024:
                snippets.append((rel, path.read_bytes()))

    return docs, tuple(snippets)


def run_local_scan(target_path: Path, criticality: str = "medium") -> dict:
    """Scan a local file or folder and return parsed inventory, findings, KEV hits, and AST signals."""
    docs, snippets = _discover_inputs(target_path)
    components = []
    for doc in docs:
        parser = _FORMAT_PARSERS.get(doc.detected_format)
        if not parser:
            continue
        parsed = parser(doc.content_bytes, doc.source_file)
        components.extend(parsed.components)

    findings = []
    upgrade_commands: list[str] = []
    seen_upgrades: set[tuple[str, str, str]] = set()

    for comp in components:
        if comp.resolution_status != "resolved" or comp.version == "unresolved":
            continue
        for adv in CURATED_ADVISORIES:
            matched, fixed_ver, conf = match_version_against_affected(
                ecosystem=comp.ecosystem,
                package_name=comp.package_name,
                version=comp.version,
                affected_ranges=adv["affected_ranges"],
            )
            if not matched:
                continue
            cves = [adv["advisory_id"], *adv["aliases"]]
            kev_hit = next((CURATED_KEV_ENTRIES[c.upper()] for c in cves if c.upper() in CURATED_KEV_ENTRIES), None)
            risk = compute_contextual_risk(
                severity=adv["severity"],
                cvss_score=adv["cvss_score"],
                cwe_ids=adv["cwe_ids"],
                summary=adv["summary"],
                direct_flag=comp.direct_flag,
                depth=comp.depth,
                is_dev=bool(comp.metadata.get("dev")),
                project_criticality=criticality,
                match_confidence=conf,
                fixed_version=fixed_ver,
                is_kev=bool(kev_hit),
                kev_details=kev_hit,
            )
            findings.append(
                {
                    "package": f"{comp.package_name}@{comp.version}",
                    "ecosystem": comp.ecosystem,
                    "advisory_id": adv["advisory_id"],
                    "aliases": adv["aliases"],
                    "severity": adv["severity"],
                    "priority": risk.priority,
                    "risk_score": risk.risk_score,
                    "is_kev": bool(kev_hit),
                    "fixed_version": fixed_ver,
                    "source_file": comp.source_file,
                }
            )
            if fixed_ver and (comp.ecosystem, comp.package_name, fixed_ver) not in seen_upgrades:
                seen_upgrades.add((comp.ecosystem, comp.package_name, fixed_ver))
                if comp.ecosystem == "pip":
                    upgrade_commands.append(f"pip install {comp.package_name}=={fixed_ver}")
                elif comp.ecosystem == "npm":
                    upgrade_commands.append(f"npm install {comp.package_name}@{fixed_ver}")
                elif comp.ecosystem == "go":
                    v_pref = fixed_ver if fixed_ver.startswith("v") else f"v{fixed_ver}"
                    upgrade_commands.append(f"go get {comp.package_name}@{v_pref}")
                elif comp.ecosystem == "cargo":
                    upgrade_commands.append(f"cargo update -p {comp.package_name} --precise {fixed_ver}")

    findings.sort(key=lambda item: -item["risk_score"])
    behavioral = inspect_code_artifacts(docs, snippets)
    return {
        "target": str(target_path),
        "manifests_scanned": [d.source_file for d in docs],
        "component_count": len(components),
        "finding_count": len(findings),
        "kev_count": sum(1 for f in findings if f["is_kev"]),
        "behavioral_signal_count": len(behavioral),
        "findings": findings,
        "behavioral_signals": behavioral,
        "upgrade_commands": upgrade_commands,
        "components": [
            {
                "ecosystem": c.ecosystem,
                "name": c.package_name,
                "version": c.version,
                "purl": c.purl,
                "direct": c.direct_flag,
                "source_file": c.source_file,
            }
            for c in components
        ],
    }


def _export_cyclonedx(scan_res: dict, out_path: Path) -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": Path(scan_res["target"]).name}},
        "components": [
            {
                "type": "library",
                "name": c["name"],
                "version": c["version"],
                "purl": c["purl"],
            }
            for c in scan_res["components"]
        ],
    }
    out_path.write_text(json.dumps(sbom, indent=2), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="chainshield", description="ChainShield local repository scanner")
    sub = parser.add_subparsers(dest="cmd", required=True)
    scan_p = sub.add_parser("scan", help="Scan a manifest file or project directory")
    scan_p.add_argument("target", help="Path to manifest file or project folder")
    scan_p.add_argument("--criticality", choices=["low", "medium", "high", "critical"], default="medium")
    scan_p.add_argument("--json", action="store_true", help="Print JSON output")
    scan_p.add_argument("--export-sbom", help="Optional path to write generated CycloneDX JSON SBOM")

    args = parser.parse_args(argv)
    target = Path(args.target)
    if not target.exists():
        print(f"Error: target '{target}' does not exist.", file=sys.stderr)
        return 2

    res = run_local_scan(target, criticality=args.criticality)
    if args.export_sbom:
        _export_cyclonedx(res, Path(args.export_sbom))

    if args.json:
        print(json.dumps(res, indent=2))
        return 0

    print(f"\nChainShield Local Scan: {res['target']}")
    print(f"  Manifests ({len(res['manifests_scanned'])}): {', '.join(res['manifests_scanned']) or 'None'}")
    print(
        f"  Components: {res['component_count']}  |  Advisories: {res['finding_count']} "
        f"(CISA KEV: {res['kev_count']})  |  Static AST/Hook Signals: {res['behavioral_signal_count']}"
    )
    if res["findings"]:
        print("\n  Prioritized Findings:")
        for f in res["findings"][:15]:
            kev_tag = " [CISA KEV]" if f["is_kev"] else ""
            fix_tag = f" -> fix {f['fixed_version']}" if f["fixed_version"] else ""
            print(f"    - [{f['priority']} {f['risk_score']:5.1f}] {f['package']} | {f['advisory_id']}{kev_tag}{fix_tag}")
    if res["behavioral_signals"]:
        print("\n  Static Code & Install-Hook Signals:")
        for s in res["behavioral_signals"][:10]:
            print(f"    - [{s['severity']}] {s['file']}:{s['line']} ({s['rule_id']}) - {s['detail']}")
    if res["upgrade_commands"]:
        print("\n  Suggested Upgrade Commands:")
        for cmd in res["upgrade_commands"]:
            print(f"    {cmd}")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
