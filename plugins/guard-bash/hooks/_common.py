"""Shared code for the Guardrails Kit hooks. Standard library only (Python 3.9+). Read by the hook scripts beside it.

A hook gets one JSON object on stdin from Claude Code and answers on stdout. Every guard FAILS CLOSED: if anything goes
wrong inside a guard, the tool call is denied with a message saying so, never silently allowed.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

POLICY_NAME = "guardrails.json"
DEFAULT_POLICY: dict[str, Any] = {
    "bash": {
        "deny": [
            [r"--no-preserve-root", "rm --no-preserve-root"],
            [r"\bgit\s+push\b[^\n;&|]*(\s--force(?!-with-lease)\b|\s-f\b|\s\+\S)", "git force push (use --force-with-lease after review)"],
            [r"\bgit\s+reset\s+--hard\b", "git reset --hard discards work"],
            [r"\bgit\s+clean\s+-[a-zA-Z]*[fdx]", "git clean deletes untracked files"],
            [r"\bgit\s+checkout\s+(--\s+)?\.(\s|$)", "git checkout . discards changes"],
            [r"\bgit\s+restore\s+(--staged\s+)?\.(\s|$)", "git restore . discards changes"],
            [r"\bgit\s+(commit|push|merge|rebase)\b[^\n;&|]*--no-verify\b", "--no-verify skips the project's checks"],
            [r"\bgit\s+branch\s+-D\b", "git branch -D deletes unmerged work"],
            [r"\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", "piping a download into a shell"],
            [r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?python", "piping a download into python"],
            [r"\bchmod\s+(-R\s+)?0?777\b", "chmod 777"],
            [r"\bmkfs(\.\w+)?\b|\bdd\s+[^\n]*\bof=/dev/", "writing a raw disk"],
            [r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;", "fork bomb"],
            [r"\b(shutdown|reboot|halt|poweroff)\b(\s|$)", "shutting the machine down"],
            [r"\bRemove-Item\b[^\n]*-Recurse[^\n]*\s([A-Za-z]:\\?|\\|~|\$HOME|\*)(\s|$)", "recursive Remove-Item of a root"],
            [r"\b(del|erase)\s+/[sS]\b[^\n]*\s/[qQ]\b|\bformat\s+[A-Za-z]:", "Windows mass delete or format"],
            [r"(?i)\b(DROP\s+(DATABASE|SCHEMA|TABLE)|TRUNCATE\s+TABLE)\b", "destructive SQL"],
            [r"(^|[\s;&|])(>|>>|tee\s+)\s*[^\s]*\.env(\.[\w.-]+)?(\s|$)", "writing a .env file from the shell"],
        ],
        "ask": [
            [r"\bgit\s+push\b", "git push publishes commits"],
            [r"\b(npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b", "publishing a package"],
            [r"\b(cat|type|Get-Content|less|more|head|tail)\b[^\n]*(\.env\b|id_rsa|id_ed25519|\.pem\b|\.key\b|credentials)", "reading a secrets file into the conversation"],
            [r"\b(pip|npm|pnpm|yarn)\s+(install|add|i)\b", "installing a dependency"],
            [r"\bdocker\s+(system\s+prune|volume\s+rm|rm\s+-f)", "removing docker data"],
        ],
    },
    "protected_paths": [".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*", ".git/*",
                        "*/.git/*", "*/secrets/*", "secrets/*", ".claude/settings.json",
                        ".claude/settings.local.json", ".claude/guardrails.json", ".claude/hooks/*"],
    "secret_patterns": [
        [r"AKIA[0-9A-Z]{16}", "AWS access key id"],
        [r"\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}", "GitHub token"],
        [r"\bsk-ant-[A-Za-z0-9_\-]{20,}", "Anthropic API key"],
        [r"\bsk-(proj-)?[A-Za-z0-9_\-]{32,}", "OpenAI-style secret key"],
        [r"\bxox[abprs]-[A-Za-z0-9\-]{10,}", "Slack token"],
        [r"\b[rs]k_live_[A-Za-z0-9]{16,}", "Stripe live key"],
        [r"\bAIza[0-9A-Za-z_\-]{35}\b", "Google API key"],
        [r"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----", "private key block"],
        [r"(?i)\b(api[_-]?key|secret|access[_-]?token|auth[_-]?token|password|passwd)\b\s*[:=]\s*['\"][^'\"\s]{12,}['\"]",
         "hard-coded credential"],
    ],
    "allow_secret_files": ["*.example", "*.sample", "*.md"],
    "evidence": {"ledger": ".claude/evidence/ledger.jsonl", "store_output": False},
}


def project_dir(event: dict[str, Any]) -> Path:
    return Path(os.environ.get("CLAUDE_PROJECT_DIR") or event.get("cwd") or os.getcwd())


def load_policy(root: Path) -> dict[str, Any]:
    """The project's .claude/guardrails.json replaces whole sections of the default; a broken file fails closed."""
    p = root / ".claude" / POLICY_NAME
    if not p.exists():
        return DEFAULT_POLICY
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("guardrails.json is not an object")
    merged = dict(DEFAULT_POLICY)
    for k, v in data.items():
        if k not in DEFAULT_POLICY:
            raise ValueError(f"unknown section in guardrails.json: {k}")
        merged[k] = v
    return merged


def read_event() -> dict[str, Any]:
    raw = sys.stdin.buffer.read()
    ev = json.loads(raw.decode("utf-8") or "{}")
    if not isinstance(ev, dict):
        raise ValueError("hook input is not an object")
    return ev


def decide(decision: str, reason: str) -> None:
    """PreToolUse answer: allow (say nothing), ask or deny with a reason Claude sees."""
    if decision == "allow":
        sys.exit(0)
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                             "permissionDecisionReason": f"[guardrails] {reason}"}}))
    sys.exit(0)


def fail_closed(name: str, exc: BaseException) -> None:
    decide("deny", f"{name} could not check this call ({type(exc).__name__}); denied to stay safe. "
                   "Fix .claude/guardrails.json or the hook, then retry.")


def rel_path(path: str, root: Path) -> str:
    p = Path(path)
    try:
        p = p.resolve()
        r = p.relative_to(root.resolve())
        return r.as_posix()
    except (ValueError, OSError):
        return p.as_posix()


def matches_any(path: str, globs: list[str]) -> str | None:
    name = path.rsplit("/", 1)[-1]
    for g in globs:
        if fnmatch.fnmatch(path, g) or fnmatch.fnmatch(name, g) or fnmatch.fnmatch("/" + path, "*/" + g):
            return g
    return None


def find_secret(text: str, patterns: list[list[str]]) -> str | None:
    for rx, label in patterns:
        if re.search(rx, text):
            return label
    return None


def redact(text: str, patterns: list[list[str]]) -> str:
    for rx, _ in patterns:
        text = re.sub(rx, "[redacted]", text)
    return text
