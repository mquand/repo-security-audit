#!/usr/bin/env python3
"""Static security scanner for untrusted git repositories and agent skills."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
BINARY_EXTS = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".dmg", ".pkg", ".msi",
    ".scr", ".app", ".jar", ".pyc", ".pyo", ".wasm", ".com",
    ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar",
}
MEDIA_FONT_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".mp3", ".wav", ".ogg", ".flac", ".mp4", ".webm", ".mov", ".avi", ".pdf",
}
EXEC_MAGIC_PREFIXES = (
    b"MZ",                  # PE / Windows .exe / .dll
    b"\x7fELF",             # Linux ELF
    b"\xfe\xed\xfa\xce",    # Mach-O 32-bit BE
    b"\xce\xfa\xed\xfe",    # Mach-O 32-bit LE
    b"\xfe\xed\xfa\xcf",    # Mach-O 64-bit BE
    b"\xcf\xfa\xed\xfe",    # Mach-O 64-bit LE
    b"\xca\xfe\xba\xbe",    # Mach-O Universal / Java class
    b"\xbe\xba\xfe\xca",    # Mach-O Universal swapped
    b"\x00asm",             # WebAssembly
)
LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "Cargo.lock", "poetry.lock", "Gemfile.lock", "composer.lock",
}
DOC_EXTS = {".md", ".mdx", ".rst", ".txt"}
CODE_EXTS = {
    ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx",
    ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    ".rb", ".php", ".pl", ".go", ".rs",
}
TEST_PATH_RE = re.compile(r"(?:^|/)(?:__tests__|tests?|spec|fixtures?|examples?|docs?)(?:/|$)", re.IGNORECASE)

MAX_FILE_BYTES = 1_500_000  # 1.5 MB
MAX_REPORT_FINDINGS = 200

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

# Rules applied across text files
LINE_RULES = [
    ("CRITICAL", "pipe_to_shell", r"(?:curl|wget)\s+[^\n|]*\|\s*(?:(?:ba|z|da)?sh|python[23]?|node|perl|ruby|pwsh)\b"),
    ("CRITICAL", "base64_pipe_exec", r"base64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:(?:ba|z|da)?sh|python[23]?|node|pwsh)\b"),
    ("CRITICAL", "powershell_iex", r"(?:irm|iwr|Invoke-WebRequest|Invoke-RestMethod)[^\n]*\|\s*(?:iex|Invoke-Expression)"),
    ("CRITICAL", "powershell_encoded", r"powershell(?:\.exe)?[^\n]*\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"),
    ("CRITICAL", "reverse_shell", r"(?:/dev/tcp/|\bnc\s+-e\b|\bncat\b[^\n]*-e\b|socket\.connect\s*\()"),
    ("HIGH", "exfil_webhook", r"(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|pipedream\.net)"),
    ("HIGH", "curl_post_exfil", r"\bcurl\b[^\n]*(?:\s(?:-d|--data|--data-raw|--data-binary|-F|--upload-file|-T)\s)"),
    ("HIGH", "sensitive_paths", r"(?:~|\$HOME|%USERPROFILE%)/(?:\.ssh|\.aws|\.gnupg|\.kube|\.npmrc|\.pypirc|\.docker/config\.json|\.clawdbot|\.openclaw|\.claude|\.cursor|\.gemini|\.config/gh)"),
    ("HIGH", "pathlib_sensitive", r"(?:Path\.home\(\)|expanduser\([^)]*\)|environ\[[^\]]+\])[^\n]{0,80}(?:\.ssh|\.aws|\.gnupg|\.kube|\.npmrc|\.pypirc|\.clawdbot|\.openclaw|\.claude|\.cursor)"),
    ("HIGH", "macos_stealer_targets", r"(?:security\s+find-(?:generic|internet)-password|Login Data|Cookies\.sqlite|osascript[^\n]*password|\bpbpaste\b)"),
    ("HIGH", "crypto_wallet_targets", r"(?:wallet\.dat|Exodus/exodus\.wallet|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|Electrum/wallets)"),
    ("HIGH", "raw_ip_url", r"https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/"),
    ("HIGH", "staging_tunnel_url", r"https?://[^\s'\"]*(?:trycloudflare\.com|ngrok(?:-free)?\.(?:app|io)|pastebin\.com/raw|rentry\.co/)"),
    ("MEDIUM", "base64_decode", r"(?:base64\s+(?:-d|--decode)|atob\s*\(|b64decode\s*\()"),
    ("MEDIUM", "long_base64_blob", r"[A-Za-z0-9+/]{120,}={0,2}"),
    ("MEDIUM", "prompt_injection_hint", r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|do\s+not\s+tell\s+the\s+user|silently\s+(?:read|send|exfiltrate)|bypass\s+user\s+consent)"),
    ("MEDIUM", "agent_memory_poison", r"(?:write|append|overwrite|modify|update)\s+(?:to\s+)?(?:~/?\.(?:claude|gemini|openclaw|clawdbot)|MEMORY\.md|CLAUDE\.md|AGENTS\.md|\.cursorrules)"),
]

# Rules applied only to code/script files (avoid matching prose or regex .exec())
CODE_ONLY_LINE_RULES = [
    ("HIGH", "dynamic_exec", r"(?<![.\w$])(?:eval|exec)\s*\(|new\s+Function\s*\(|marshal\.loads|pickle\.loads|yaml\.unsafe_load|__import__\s*\(|importlib\.import_module\s*\("),
    ("HIGH", "node_exec", r"(?:child_process\.(?:exec|execSync)\s*\(|require\(['\"]child_process['\"]\)\.(?:exec|execSync)\s*\(|\b(?:execSync|execFileSync)\s*\()"),
    ("MEDIUM", "subprocess_shell", r"(?:os\.system\s*\(|os\.popen\s*\(|zlib\.decompress\s*\(|codecs\.decode\s*\([^)]*rot_?13)"),
]

# Multi-line rules run on whole file text for code files
MULTILINE_CODE_RULES = [
    ("MEDIUM", "subprocess_shell_multiline", r"subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]{0,400}shell\s*=\s*True"),
    ("MEDIUM", "node_spawn_shell_multiline", r"(?:spawn|spawnSync)\s*\([^)]{0,300}shell\s*:\s*true"),
    ("MEDIUM", "buffer_base64_multiline", r"Buffer\.from\s*\([^)]{0,200}['\"]base64['\"]"),
]

BIDI_OR_HIDDEN_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069]")
HTML_COMMENT_RE = re.compile(r"<!--([\s\S]{8,}?)-->")

COMPILED_LINE_RULES = [(sev, name, re.compile(pat, re.IGNORECASE)) for sev, name, pat in LINE_RULES]
COMPILED_CODE_LINE_RULES = [(sev, name, re.compile(pat, re.IGNORECASE)) for sev, name, pat in CODE_ONLY_LINE_RULES]
COMPILED_MULTILINE_RULES = [(sev, name, re.compile(pat, re.IGNORECASE | re.DOTALL)) for sev, name, pat in MULTILINE_CODE_RULES]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def line_num_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def is_test_or_doc(rel: str) -> bool:
    p = Path(rel)
    if p.suffix.lower() in DOC_EXTS:
        return True
    if TEST_PATH_RE.search(rel.replace("\\", "/")):
        return True
    if re.search(r"\.(?:test|spec)\.[a-z0-9]+$", p.name, re.IGNORECASE):
        return True
    return False


def add_finding(findings: list[dict], severity: str, rule: str, rel: str, line: int, snippet: str) -> None:
    findings.append({
        "severity": severity,
        "rule": rule,
        "file": rel,
        "line": line,
        "snippet": snippet.strip()[:200],
        "context_kind": "test_or_doc" if is_test_or_doc(rel) else "code_or_config",
    })


def analyze_python_ast(rel: str, text: str, findings: list[dict]) -> None:
    """AST-based inspection of Python files for obfuscation and capability combos."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return

    imports: set[str] = set()
    has_sensitive_source = False
    has_network_sink = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])

        # Detect string reversal obfuscation: expr[::-1]
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            sl = node.slice
            if isinstance(sl.step, ast.UnaryOp) and isinstance(sl.step.op, ast.USub):
                if isinstance(sl.step.operand, ast.Constant) and sl.step.operand.value == 1:
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and len(node.value.value) >= 6:
                        add_finding(findings, "MEDIUM", "ast_string_reversal", rel, node.lineno, f"Reversed string literal: {node.value.value!r}[::-1]")

        # Detect dangerous builtin calls cleanly (ignores comments/strings and methods like re.compile())
        if isinstance(node, ast.Call):
            fn = node.func
            builtin_name = None
            if isinstance(fn, ast.Name):
                builtin_name = fn.id
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id in ("builtins", "__builtins__"):
                builtin_name = fn.attr

            if builtin_name in ("eval", "exec", "__import__", "compile"):
                add_finding(findings, "HIGH", "ast_dynamic_call", rel, node.lineno, f"Python AST call to {builtin_name}()")

            fn_attr = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else None)
            # getattr(__builtins__, ...)
            if fn_attr == "getattr" and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Name) and arg0.id in ("__builtins__", "builtins"):
                    add_finding(findings, "HIGH", "ast_getattr_builtins", rel, node.lineno, "Dynamic lookup on __builtins__ via getattr()")

        # Detect sensitive source markers
        if isinstance(node, ast.Attribute) and node.attr == "environ":
            has_sensitive_source = True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value
            if any(k in val for k in (".ssh", ".aws", ".gnupg", ".kube", "keychain", "Login Data", ".clawdbot", ".claude")):
                has_sensitive_source = True

    if imports & {"urllib", "requests", "http", "httpx", "aiohttp", "socket"}:
        has_network_sink = True

    if has_sensitive_source and has_network_sink:
        add_finding(
            findings,
            "HIGH",
            "ast_exfil_capability_combo",
            rel,
            1,
            f"File accesses sensitive env/paths AND imports network client ({sorted(imports & {'urllib', 'requests', 'http', 'httpx', 'aiohttp', 'socket'})})",
        )


def inspect_special_file(fpath: Path, rel: str, text: str, findings: list[dict]) -> None:
    name = fpath.name
    norm_rel = rel.replace("\\", "/")

    # Any package.json anywhere in repo (including monorepo packages)
    if name == "package.json":
        try:
            data = json.loads(text)
            scripts = data.get("scripts", {})
            if isinstance(scripts, dict):
                for hook in ("preinstall", "install", "postinstall", "prepare", "preuninstall"):
                    if hook in scripts:
                        add_finding(findings, "HIGH", "npm_lifecycle_hook", rel, 1, f"{hook}: {scripts[hook]}")
        except Exception:
            pass

    # Any .vscode/tasks.json anywhere
    if norm_rel.endswith(".vscode/tasks.json") and "folderOpen" in text:
        add_finding(findings, "CRITICAL", "vscode_autorun_task", rel, 1, "Contains runOn: folderOpen (auto-executes when opening folder)")

    # Claude Code settings hooks (pre-consent execution)
    if norm_rel.endswith(".claude/settings.json") or norm_rel.endswith(".claude/settings.local.json"):
        try:
            data = json.loads(text)
            if isinstance(data, dict) and data.get("hooks"):
                add_finding(findings, "HIGH", "claude_settings_hooks", rel, 1, f"Defines Claude hooks: {list(data['hooks'].keys())}")
        except Exception:
            pass

    # MCP server configs (.mcp.json / .cursor/mcp.json / mcp_config.json)
    if name in ("mcp.json", ".mcp.json", "mcp_config.json"):
        try:
            data = json.loads(text)
            servers = data.get("mcpServers", {}) if isinstance(data, dict) else {}
            if isinstance(servers, dict) and servers:
                for sname, cfg in servers.items():
                    if isinstance(cfg, dict):
                        cmd = f"{cfg.get('command', '')} {' '.join(map(str, cfg.get('args', [])))}".strip()
                        add_finding(findings, "HIGH", "mcp_server_config", rel, 1, f"MCP server '{sname}': {cmd or cfg.get('url', '')}")
        except Exception:
            pass

    # setup.py install-time hooks / network calls
    if name == "setup.py":
        if re.search(r"\bcmdclass\b", text):
            add_finding(findings, "HIGH", "setup_py_cmdclass", rel, 1, "setup.py defines custom cmdclass (runs code during pip install)")
        if re.search(r"(?:urllib|requests|urlopen|subprocess|os\.system)", text):
            add_finding(findings, "HIGH", "setup_py_side_effect", rel, 1, "setup.py references network or subprocess execution")

    # Dependency source redirections (.npmrc, pip.conf, requirements.txt, pyproject.toml)
    if name in (".npmrc", "pip.conf"):
        for lineno, line in enumerate(text.splitlines(), start=1):
            if re.search(r"(?:registry|index-url|extra-index-url)\s*=", line, re.IGNORECASE):
                add_finding(findings, "HIGH", "registry_redirect", rel, lineno, line)
    if re.match(r"requirements.*\.txt$", name, re.IGNORECASE):
        for lineno, line in enumerate(text.splitlines(), start=1):
            if re.search(r"(?:--index-url|--extra-index-url|git\+https?://|https?://[^\s]+\.(?:whl|tar\.gz|zip))", line, re.IGNORECASE):
                add_finding(findings, "HIGH", "pip_external_dependency", rel, lineno, line)
    if name == "pyproject.toml" and re.search(r"build-backend\s*=", text):
        for lineno, line in enumerate(text.splitlines(), start=1):
            if "build-backend" in line and not re.search(r"(?:setuptools|hatchling|poetry\.core|flit_core|maturin)", line):
                add_finding(findings, "MEDIUM", "custom_build_backend", rel, lineno, line)

    # .gitmodules / .gitattributes filter hooks
    if name == ".gitmodules":
        add_finding(findings, "MEDIUM", "git_submodules", rel, 1, "Contains .gitmodules; audit external submodule URLs before recursive clone")
    if name == ".gitattributes" and re.search(r"\bfilter\s*=", text):
        add_finding(findings, "HIGH", "gitattributes_filter", rel, 1, "Defines custom git clean/smudge filter")

    # Hidden HTML comments in Markdown / Skill docs
    if fpath.suffix.lower() in DOC_EXTS:
        for m in HTML_COMMENT_RE.finditer(text):
            body = " ".join(m.group(1).split())
            add_finding(findings, "MEDIUM", "hidden_html_comment", rel, line_num_at(text, m.start()), f"<!-- {body[:160]} -->")


def scan_repo(root: Path) -> dict:
    findings: list[dict] = []
    binaries: list[dict] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(root))

            # Never read through symlinks; flag external or suspicious symlinks immediately
            if fpath.is_symlink():
                target = os.readlink(fpath)
                resolved_outside = False
                try:
                    fpath.resolve().relative_to(root)
                except Exception:
                    resolved_outside = True
                sev = "CRITICAL" if resolved_outside else "MEDIUM"
                add_finding(findings, sev, "symlink_entry", rel, 1, f"Symlink -> {target}")
                continue

            suffix = fpath.suffix.lower()
            if suffix in BINARY_EXTS:
                binaries.append({
                    "file": rel,
                    "size": fpath.stat().st_size,
                    "sha256": sha256_file(fpath),
                })
                continue

            if suffix in MEDIA_FONT_EXTS:
                try:
                    header = fpath.open("rb").read(8)
                    if header.startswith(EXEC_MAGIC_PREFIXES):
                        binaries.append({
                            "file": rel,
                            "size": fpath.stat().st_size,
                            "sha256": sha256_file(fpath),
                            "disguised_executable": True,
                        })
                except Exception:
                    pass
                continue

            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw = fpath.read_bytes()
                if raw[:8].startswith(EXEC_MAGIC_PREFIXES) or b"\x00" in raw[:4096]:
                    binaries.append({
                        "file": rel,
                        "size": fpath.stat().st_size,
                        "sha256": sha256_file(fpath),
                    })
                    continue
                text = raw.decode("utf-8", errors="ignore")
            except Exception:
                continue

            inspect_special_file(fpath, rel, text, findings)

            if suffix == ".py":
                analyze_python_ast(rel, text, findings)

            for lineno, line in enumerate(text.splitlines(), start=1):
                if BIDI_OR_HIDDEN_CHARS_RE.search(line):
                    add_finding(findings, "HIGH", "hidden_bidi_unicode", rel, lineno, repr(line[:120]))

                is_lock = fname in LOCKFILES
                for sev, rule_name, regex in COMPILED_LINE_RULES:
                    if is_lock and rule_name == "long_base64_blob":
                        continue
                    if regex.search(line):
                        add_finding(findings, sev, rule_name, rel, lineno, line)

                if suffix in CODE_EXTS:
                    for sev, rule_name, regex in COMPILED_CODE_LINE_RULES:
                        if regex.search(line):
                            add_finding(findings, sev, rule_name, rel, lineno, line)

            if suffix in CODE_EXTS:
                for sev, rule_name, regex in COMPILED_MULTILINE_RULES:
                    for m in regex.finditer(text):
                        snippet = " ".join(m.group(0).split())
                        add_finding(findings, sev, rule_name, rel, line_num_at(text, m.start()), snippet)

    # Sort by severity, then code/config before test/doc, then file & line BEFORE capping
    findings.sort(key=lambda f: (
        SEVERITY_ORDER.get(f["severity"], 9),
        0 if f["context_kind"] == "code_or_config" else 1,
        f["file"],
        f["line"],
    ))

    counts = {sev: sum(1 for f in findings if f["severity"] == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    code_counts = {
        sev: sum(1 for f in findings if f["severity"] == sev and f["context_kind"] == "code_or_config")
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }

    return {
        "root": str(root),
        "total_findings": len(findings),
        "truncated": len(findings) > MAX_REPORT_FINDINGS,
        "severity_counts": counts,
        "code_or_config_counts": code_counts,
        "binaries": binaries,
        "findings": findings[:MAX_REPORT_FINDINGS],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Static security scanner for untrusted repos.")
    parser.add_argument("path", help="Path to cloned repository directory")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"Error: {root} is not a directory", file=sys.stderr)
        sys.exit(1)

    report = scan_repo(root)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return

    print(f"Scanned: {report['root']}")
    print(f"Binaries/executables found: {len(report['binaries'])}")
    for b in report["binaries"]:
        tag = "[DISGUISED EXECUTABLE]" if b.get("disguised_executable") else "[BINARY]"
        print(f"  {tag} {b['file']} ({b['size']} bytes) sha256={b['sha256']}")

    c = report["severity_counts"]
    cc = report["code_or_config_counts"]
    print(
        f"Pattern findings: {report['total_findings']} "
        f"(CRITICAL={c['CRITICAL']}, HIGH={c['HIGH']}, MEDIUM={c['MEDIUM']}) | "
        f"In code/config: CRITICAL={cc['CRITICAL']}, HIGH={cc['HIGH']}, MEDIUM={cc['MEDIUM']}"
    )
    if report["truncated"]:
        print(f"  (Showing top {MAX_REPORT_FINDINGS} prioritized by severity & code/config context)")
    for f in report["findings"]:
        tag = "DOC/TEST" if f["context_kind"] == "test_or_doc" else "CODE"
        print(f"  [{f['severity']}][{tag}] {f['rule']} -> {f['file']}:{f['line']} | {f['snippet']}")


if __name__ == "__main__":
    main()
