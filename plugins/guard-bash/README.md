# guard-bash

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
