#!/usr/bin/env python3
"""PreToolUse hook for Bash (and PowerShell): deny destructive commands, ask before risky ones.

Rules come from .claude/guardrails.json ("bash": {"deny": [[regex, reason]], "ask": [...]}) or the built-in defaults.
Recursive forced deletes are checked by parsing the command, not by a regex alone: `rm -rf /`, `rm -r -f ~`,
`rm -fr *`, `rm -rf .`, `rm -rf ..` and the same through `sudo` are denied anywhere in a chained command.
"""

from __future__ import annotations

import re
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as c  # noqa: E402

SEGMENT = re.compile(r"&&|\|\||;|\||\n|`|\$\(")
ROOTS = {"/", "/*", "~", "~/", "~/*", "*", ".", "./", "./*", "..", "../", "$HOME", "${HOME}", "$HOME/", "/.", "\\"}


def dangerous_rm(command: str) -> str | None:
    for seg in SEGMENT.split(command):
        try:
            words = shlex.split(seg, posix=True)
        except ValueError:
            words = seg.split()
        while words and words[0] in ("sudo", "doas", "command", "builtin", "nice", "env", "exec"):
            words = words[1:]
        if not words or Path(words[0]).name != "rm":
            continue
        flags = "".join(w.lstrip("-") for w in words[1:] if w.startswith("-") and not w.startswith("--"))
        longs = {w for w in words[1:] if w.startswith("--")}
        recursive = "r" in flags.lower() or "--recursive" in longs
        force = "f" in flags or "--force" in longs
        targets = [w for w in words[1:] if not w.startswith("-")]
        if recursive and force and any(t.rstrip() in ROOTS or re.fullmatch(r"[A-Za-z]:[\\/]?\*?", t) for t in targets):
            return f"recursive forced delete of {', '.join(t for t in targets if t in ROOTS) or 'a root'}"
    return None


def check(command: str, policy: dict) -> tuple[str, str]:
    why = dangerous_rm(command)
    if why:
        return "deny", why
    for rx, reason in policy["bash"]["deny"]:
        if re.search(rx, command):
            return "deny", reason
    for rx, reason in policy["bash"]["ask"]:
        if re.search(rx, command):
            return "ask", reason
    return "allow", ""


def main() -> None:
    try:
        ev = c.read_event()
        if ev.get("tool_name") not in ("Bash", "PowerShell"):
            c.decide("allow", "")
        command = (ev.get("tool_input") or {}).get("command")
        if not isinstance(command, str):
            raise ValueError("no command")
        policy = c.load_policy(c.project_dir(ev))
        decision, reason = check(command, policy)
    except SystemExit:
        raise
    except BaseException as exc:  # noqa: BLE001 - fail closed
        c.fail_closed("guard_bash", exc)
        return
    if decision == "deny":
        c.decide("deny", f"blocked: {reason}. If this is really intended, the user can run it themselves.")
    elif decision == "ask":
        c.decide("ask", f"check first: {reason}")
    c.decide("allow", "")


if __name__ == "__main__":
    main()
