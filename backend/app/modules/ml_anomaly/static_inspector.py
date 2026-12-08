"""Static AST & install-hook behavioral inspector for supply-chain security signals."""

import ast
import json
from pathlib import PurePosixPath
import re


SUSPICIOUS_NPM_SCRIPT_PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "NPM_INSTALL_NETWORK_DOWNLOADER",
        "HIGH",
        "Install hook runs a network downloader (curl/wget/Invoke-WebRequest)",
        re.compile(r"\b(curl|wget|invoke-webrequest|iwr)\b", re.IGNORECASE),
    ),
    (
        "NPM_INSTALL_INLINE_EXEC",
        "MEDIUM",
        "Install lifecycle script executes inline dynamic code or shell interpreter",
        re.compile(r"\b(node\s+-e|bash\s+-c|sh\s+-c|powershell|cmd\s+/c)\b", re.IGNORECASE),
    ),
    (
        "NPM_INSTALL_BASE64_DECODE",
        "HIGH",
        "Install script contains base64 encoding/decoding pipeline",
        re.compile(r"\bbase64\b|fromcharcode", re.IGNORECASE),
    ),
]

CREDENTIAL_PATH_RE = re.compile(
    r"(\.ssh/id_rsa|\.aws/credentials|\.npmrc|\.pypirc|/etc/shadow)",
    re.IGNORECASE,
)

JS_BEHAVIOR_PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    ("JS_CHILD_PROCESS", "HIGH", "Imports or spawns OS shell via child_process", re.compile(r"child_process|\bexecSync\s*\(|\bspawn\s*\(")),
    ("JS_DYNAMIC_EVAL", "HIGH", "Dynamic JavaScript execution via eval() or new Function()", re.compile(r"\beval\s*\(|new\s+Function\s*\(")),
    ("JS_ENV_EXFIL_HINT", "MEDIUM", "References process.env alongside outbound network call", re.compile(r"process\.env")),
]


def _inspect_package_json_scripts(source_file: str, raw_bytes: bytes) -> list[dict]:
    findings: list[dict] = []
    try:
        parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return findings
    if not isinstance(parsed, dict):
        return findings

    scripts = parsed.get("scripts")
    if not isinstance(scripts, dict):
        return findings

    for hook in ("preinstall", "install", "postinstall", "prepare", "preuninstall"):
        cmd = scripts.get(hook)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        matched_any = False
        for rule_id, severity, detail, pat in SUSPICIOUS_NPM_SCRIPT_PATTERNS:
            if pat.search(cmd):
                matched_any = True
                findings.append(
                    {
                        "file": source_file,
                        "rule_id": rule_id,
                        "severity": severity,
                        "category": "npm_lifecycle_hook",
                        "line": 1,
                        "detail": f"Lifecycle hook '{hook}': {detail} ({cmd[:100]})",
                    }
                )
        if not matched_any:
            findings.append(
                {
                    "file": source_file,
                    "rule_id": "NPM_LIFECYCLE_HOOK_PRESENT",
                    "severity": "LOW",
                    "category": "npm_lifecycle_hook",
                    "line": 1,
                    "detail": f"Package defines automatic '{hook}' script: {cmd[:100]}",
                }
            )
    return findings


def _inspect_python_ast(source_file: str, raw_bytes: bytes) -> list[dict]:
    findings: list[dict] = []
    text = raw_bytes.decode("utf-8", errors="replace")
    try:
        tree = ast.parse(text, filename=source_file)
    except SyntaxError:
        return findings

    is_setup = PurePosixPath(source_file.replace("\\", "/")).name.lower() == "setup.py"
    saw_network_import = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in {"urllib", "requests", "httpx", "socket"}:
                    saw_network_import = True
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] in {"urllib", "requests", "httpx", "socket"}:
                saw_network_import = True

        elif isinstance(node, ast.Call):
            fn_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                fn_name = f"{node.func.value.id}.{node.func.attr}"

            if fn_name in {"eval", "exec"}:
                findings.append(
                    {
                        "file": source_file,
                        "rule_id": "PY_DYNAMIC_CODE_EXEC",
                        "severity": "HIGH",
                        "category": "python_ast",
                        "line": getattr(node, "lineno", 1),
                        "detail": f"Dynamic code execution call '{fn_name}()' detected.",
                    }
                )
            elif fn_name == "os.system":
                findings.append(
                    {
                        "file": source_file,
                        "rule_id": "PY_OS_SYSTEM_SHELL",
                        "severity": "HIGH",
                        "category": "python_ast",
                        "line": getattr(node, "lineno", 1),
                        "detail": "Direct shell execution via os.system() detected.",
                    }
                )
            elif fn_name.startswith("subprocess."):
                shell_true = any(
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                )
                if shell_true:
                    findings.append(
                        {
                            "file": source_file,
                            "rule_id": "PY_SUBPROCESS_SHELL_TRUE",
                            "severity": "HIGH",
                            "category": "python_ast",
                            "line": getattr(node, "lineno", 1),
                            "detail": f"'{fn_name}' invoked with shell=True.",
                        }
                    )
            elif fn_name == "base64.b64decode":
                findings.append(
                    {
                        "file": source_file,
                        "rule_id": "PY_BASE64_DECODE",
                        "severity": "MEDIUM",
                        "category": "python_ast",
                        "line": getattr(node, "lineno", 1),
                        "detail": "Base64 payload decoding via base64.b64decode() detected.",
                    }
                )

        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            m = CREDENTIAL_PATH_RE.search(node.value)
            if m:
                findings.append(
                    {
                        "file": source_file,
                        "rule_id": "SENSITIVE_CREDENTIAL_PATH",
                        "severity": "HIGH",
                        "category": "credential_access_hint",
                        "line": getattr(node, "lineno", 1),
                        "detail": f"References sensitive credential/key path '{m.group(1)}'.",
                    }
                )

    if is_setup and saw_network_import:
        findings.append(
            {
                "file": source_file,
                "rule_id": "PY_SETUP_NETWORK_IMPORT",
                "severity": "HIGH",
                "category": "install_hook_risk",
                "line": 1,
                "detail": "setup.py imports networking modules during package installation.",
            }
        )

    return findings


def _inspect_js_text(source_file: str, raw_bytes: bytes) -> list[dict]:
    findings: list[dict] = []
    text = raw_bytes.decode("utf-8", errors="replace")
    has_fetch_or_http = bool(re.search(r"\b(fetch|https?\.request|axios)\b", text))
    for idx, line in enumerate(text.splitlines(), start=1):
        for rule_id, severity, detail, pat in JS_BEHAVIOR_PATTERNS:
            if rule_id == "JS_ENV_EXFIL_HINT" and not has_fetch_or_http:
                continue
            if pat.search(line):
                findings.append(
                    {
                        "file": source_file,
                        "rule_id": rule_id,
                        "severity": severity,
                        "category": "js_static_pattern",
                        "line": idx,
                        "detail": detail,
                    }
                )
        m = CREDENTIAL_PATH_RE.search(line)
        if m:
            findings.append(
                {
                    "file": source_file,
                    "rule_id": "SENSITIVE_CREDENTIAL_PATH",
                    "severity": "HIGH",
                    "category": "credential_access_hint",
                    "line": idx,
                    "detail": f"References sensitive credential/key path '{m.group(1)}'.",
                }
            )
    return findings


def inspect_code_artifacts(
    documents: list,
    code_snippets: tuple[tuple[str, bytes], ...] = (),
) -> list[dict]:
    """Run read-only AST & install-hook behavioral inspection on manifests and source files."""
    signals: list[dict] = []
    for doc in documents:
        fmt = getattr(doc, "detected_format", "")
        src = getattr(doc, "source_file", "")
        content = getattr(doc, "content_bytes", b"")
        if fmt == "npm_package":
            signals.extend(_inspect_package_json_scripts(src, content))

    for src, raw in code_snippets:
        lower = src.lower()
        if lower.endswith(".py"):
            signals.extend(_inspect_python_ast(src, raw))
        elif lower.endswith((".js", ".ts")):
            signals.extend(_inspect_js_text(src, raw))

    # Deduplicate and bound output for predictable storage size
    deduped: list[dict] = []
    seen: set[tuple[str, str, int]] = set()
    for item in signals:
        key = (item["file"], item["rule_id"], int(item["line"]))
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped[:50]
