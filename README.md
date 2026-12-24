# guard-bash: a free safety hook for Claude Code

> **SUSPENDED on 24 December 2026. Do not install.** Confirmed security defects affect every published version, including
> 1.0.1, and no fix is planned at present.
>
> **If you use it:** remove it (`/plugin uninstall guard-bash@maz-guardrails`, or delete its entry from `.claude/settings.json`)
> and do not rely on it to stop dangerous commands. A guard that crashes can let a command through unchecked, most forms of a
> PowerShell drive delete are not caught, and shell commands can change the hook's own files.
>
> **If you use the paid Guardrails Kit:** if a command you ran ever contained a private key, delete
> `.claude/evidence/ledger.jsonl` in that project and replace that key.
>
> The code stays here for reference only.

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

## Known limitations

If the hook crashes after reading its input, the `python`
fallback can receive empty input and let that call through unchecked. An independent review found the first
attempt at a fix not ready for release. The PowerShell delete check covers only the order shown above: other orders, quoted
paths and `ri` are not caught. The hook does not stop shell commands from changing its own files or settings. Treat it as an
extra safety layer, not your only one.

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

