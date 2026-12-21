# guard-bash

A PreToolUse hook for Claude Code that denies destructive shell commands (`rm -rf` of roots, force push,
`git reset --hard`, `curl | sh`, `--no-verify`, `DROP TABLE` and more) and asks you before `git push`, package installs and
publishing. It runs locally, makes no network requests, stores nothing and uses only the Python 3.9+ standard library.

Install:

```
/plugin marketplace add MAZ-HQ/guard-bash
/plugin install guard-bash@maz-guardrails
```

If the hook cannot check a command, or Python is missing, the command is blocked. Add your own rules in
`<project>/.claude/guardrails.json`. Hooks reduce risk; they are not a sandbox. Full instructions are in the README at
the root of this repository.
