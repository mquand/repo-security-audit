# repo-security-audit

An Agent Skill and static/AST security scanner for auditing unfamiliar GitHub repositories, MCP servers, and AI Agent Skills **before** cloning into your workspace, installing dependencies, or running them.

Designed around documented supply-chain and agent-ecosystem attack vectors (ClawHub/ClawHavoc `SKILL.md` stagers, *Contagious Interview* `.vscode/tasks.json` & post-install droppers, MCP tool poisoning, and infostealers).

## What It Checks

- **ClawHub / shell stagers**: `curl`/`wget` piped to `sh`/`python3`/`node`, `base64 -d | sh`, PowerShell `irm | iex` / `-enc`, `curl -d` outbound data exfiltration, reverse shells (`/dev/tcp/`, `nc -e`).
- **Infostealer & wallet targets**: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.npmrc`, `~/.pypirc`, `~/.claude`, `~/.cursor`, `~/.clawdbot`, `~/.openclaw`, macOS Keychain / `osascript` password prompts / `pbpaste`, browser cookie/login DBs, and crypto wallets.
- **Python AST & obfuscation**: Built-in Python `ast` analysis for `eval`, `exec`, `compile`, `__import__`, `getattr(__builtins__, ...)`, reversed strings (`[::-1]`), `zlib`/`rot13`/`pickle`/`marshal`, and **capability combos** (files accessing `os.environ` or sensitive paths while importing network clients).
- **Pre-consent execution & supply-chain redirects**: Nested `package.json` lifecycle scripts (`preinstall`, `postinstall`, `prepare`, `preuninstall`), `setup.py` `cmdclass`/network hooks, `.vscode/tasks.json` (`runOn: folderOpen`), `.claude/settings.json` hooks, `.mcp.json` server commands, `.npmrc`/`pip.conf`/`requirements*.txt` registry redirects, `.gitmodules`, and `.gitattributes` filters.
- **Symlink escapes**: Detects symlinks pointing outside the repo without reading through them.
- **Context poisoning & Trojan Source**: Hidden HTML comments in Markdown, invisible/bidirectional Unicode characters, agent memory poisoning (`MEMORY.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`), and consent-bypass directives.
- **Embedded & disguised binaries**: `.exe`, `.dll`, `.so`, `.dylib`, `.wasm`, archives, and magic-byte disguised executables (`.png`/`.ttf` with MZ/ELF/Mach-O headers) with SHA-256 hashes for VirusTotal lookup (`.ps1`/`.bat`/`.cmd`/`.sh` scripts are scanned as code).

## Installation as an Agent Skill

Clone into your global skills directory:

```bash
# Antigravity
git clone https://github.com/mquand/repo-security-audit.git ~/.gemini/config/skills/repo-security-audit

# Cross-agent (~/.agents/skills) or Claude Code (~/.claude/skills)
git clone https://github.com/mquand/repo-security-audit.git ~/.agents/skills/repo-security-audit
```

## Standalone CLI Usage

Always clone untrusted repositories into an isolated temp directory with hooks, submodules, and LFS smudge disabled:

```bash
TMP_DIR=$(mktemp -d /tmp/repo-audit-XXXXXX)
GIT_LFS_SKIP_SMUDGE=1 git clone --depth=1 --no-recurse-submodules -c core.hooksPath=/dev/null https://github.com/owner/untrusted-repo.git "$TMP_DIR"
python3 scan_repo.py "$TMP_DIR"
rm -rf "$TMP_DIR"
```

Pass `--json` for machine-readable output:

```bash
python3 scan_repo.py "$TMP_DIR" --json
```
