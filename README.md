# guard-bash: a free safety hook for Claude Code

`guard-bash` is a **PreToolUse hook** that stops Claude Code from running destructive shell commands, and asks you first
before risky ones. It uses only the Python standard library (3.9+). It is designed to block when it
cannot check a command, but version 1.0.1 has a known gap: see the limitation below.

| Denied (blocked) | Asked first |
|---|---|
| `rm -rf /`, `~`, `*`, `.`, `..` (also with `sudo` and inside `&&` chains) | `git push` |
| `git push --force` (use `--force-with-lease`), `git reset --hard`, `git clean -fdx`, `git checkout .` | `pip` / `npm` / `yarn install` |
| `curl ... \| sh`, `wget ... \| python` | `npm publish`, `twine upload`, `cargo publish` |
| `--no-verify` on commit, push, merge or rebase | reading `.env`, keys or credentials files |
| `DROP TABLE`, `TRUNCATE TABLE`, `mkfs`, `dd of=/dev/...`, fork bombs, `shutdown` | `docker system prune` |
| PowerShell `Remove-Item -Recurse -Force C:\` in that order, `format C:` | |

## Install as a plugin (recommended)

```
/plugin marketplace add MAZ-HQ/guard-bash
/plugin install guard-bash@maz-guardrails
```

Version 1.0.1. Requires Claude Code 2.1.295 or later. The hook tries `python3`, then `python`, and uses
`"onFailure": "block"`: if Python is missing or the hook cannot start or times out, the command is blocked.

**Known limitations (updated 24 Dec 2026):** if the hook crashes after reading its input, the `python`
fallback can receive empty input and let that call through unchecked. An independent review found the first
attempt at a fix not ready for release. The PowerShell delete check covers only the order shown above: other orders, quoted
paths and `ri` are not caught. The hook does not stop shell commands from changing its own files or settings. Treat it as an
extra safety layer, not your only one. On Windows, Claude Code must be running hooks through Git Bash; check it once by asking
Claude to run `echo git reset --hard` (it only prints text) and seeing it refused.

## Install manually

1. Copy `plugins/guard-bash/hooks/` to `<project>/.claude/hooks/`.
2. Merge `examples/settings.example.json` into `<project>/.claude/settings.json`.

## Customise

Create `<project>/.claude/guardrails.json` with a `"bash"` section:

```json
{ "bash": { "deny": [["regex", "reason"]], "ask": [["regex", "reason"]] } }
```

The section you provide replaces the built-in one. A broken file denies every command until you fix it.

## Test

```
python -m unittest discover -s tests
```

## Limits

Hooks reduce risk. They are not a sandbox. A determined command can be written in a way no pattern matches. Keep backups
and version control, and review what your tools do.

## Want more than shell commands?

The full **Guardrails Kit for Claude Code** ($12, one-time) adds:

- `guard_files`, which blocks writes to `.env`, keys and protected paths, and blocks new text that contains secrets;
- a hash-chained log of shell commands, with a verifier that detects changes to earlier entries (not to the last one);
- three skills: release gate, secret-safe integrations, evidence-preserving test runs;
- 16 tests.

It is sold by MAZ HQ on [itch.io](https://maz-hq.itch.io/guardrails-kit-claude-code) and
[Whop](https://whop.com/maz-hq/guardrails-kit-claude-code/). This repository stays free and complete on its own.

---

Not affiliated with or endorsed by Anthropic. "Claude" and "Claude Code" are Anthropic's names, used here only to
describe compatibility.
