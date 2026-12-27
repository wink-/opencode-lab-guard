# opencode-lab-guard

OpenCode V2 server plugin that enforces a **best-effort policy guard** for unattended agents: unsafe shell commands, protected writes, reads of secret files, and edits outside allowed roots are denied or asked before they run. It is a defense-in-depth policy layer, **not** an OS sandbox.

Tested against OpenCode 2.6.7 V2 plugin contracts (`ctx.permission.hook("evaluate")`).

## What it does

- Registers one permission `evaluate` hook. OpenCode calls it for `allow` and `ask` decisions after its own configured rules; an explicit configured `deny` is final and never reaches the hook.
- Matching rules change the event to `deny` (default) or `ask` with a short reason naming only the rule id — never the command, path or secret.
- Invalid options **fail closed**: every allow/ask event becomes a deny until the configuration is fixed, and the server log names the option keys (not values).
- Optional JSONL audit log records timestamp, action, rule id, effect, agent and whether applied/dry-run; no commands, paths or secrets.

## Policy (defaults)

- **Shell** (regexes at command position, tolerant of `env`, `VAR=...`, `nohup`/`time`/`exec`/`nice`): `sudo`/`doas`; package installs/upgrades/removals (`apt`/`apt-get`/`dnf`/`yum`/`brew`/`snap`/`pacman` flags); `rm -rf`/`rm -fr`; `git reset --hard`; `git clean -f*`; `shutdown`/`reboot`/`poweroff`/`halt`; `mkfs`/`dd ... of=`; `curl`/`wget` piped or process-substituted into a shell, or piped into `python`, `node`, `perl`, `ruby` or `php` that has no fixed program after it (`-m`, `-c`, `-e` or a script file pass; `php -r` and `node -p` are denied as well); `systemctl`; `opencode service restart|stop`; commands touching `servers.json`/`opencode.db`.
- **Edit/write/patch paths**: protected patterns default to system dirs (`/etc`, `/usr`, `/var`, `/boot`) and live OpenCode dirs (`~/.config/opencode`, `~/.local/state/opencode`, `~/.local/share/opencode`); when `allowedWriteRoots` is non-empty, edits outside those roots match `edit-outside-roots`.
- **Read paths**: defaults deny `.env`, `.env.*` (`.env.example` is allowlisted), `**/servers.json`, `**/.ssh/**`; add any host-specific patterns (for example `**/watchtower/**`) through `deniedReadPatterns`.
- **Shell secret paths** (`shell-secret-path`): any shell command that names `.env` or `.env.*` (`.env.example` stays readable), `.ssh`, `servers.json` or `opencode.db`, at any depth (`cat backend/.env.production`, `source ./.env`). Commands that cannot show a file's content (`ls`, `stat`, `test`, `[`, the path tools, `git check-ignore`, `git ls-files`) may name a `.env` as their operand. Denied on purpose as well, because the rule cannot tell a copy's destination from its source: `cp .env.example .env`, `docker run --env-file .env`, `diff .env.example .env`.
- **Shell protected writes** (`shell-protected-write`): a redirect straight into a protected root (`> /etc/...`); `tee`, `rm`, `mv`, `chmod`, `chown` or `truncate` with a protected root among its operands; `cp`, `install` or `ln` whose destination is a protected root (the last operand, or `-t`/`--target-directory`); a hard link (`ln` without `-s`), which would put a protected file somewhere writable. Sources do not count: `cp /etc/os-release /tmp/` passes. The roots are the system directories and OpenCode's own, spelled with `~`, `$HOME` or `${HOME}`; unlike the edit globs the shell rule leaves `/var/tmp/` alone as scratch.

Windows drive paths (`C:\...`) normalize alongside POSIX paths; the shell regexes remain POSIX-shell oriented.

Limits are documented: shell matching is heuristic and cannot parse arbitrary quoting, `eval`, sourced scripts or obfuscation; the shell path rules read spelling only, so `cd /etc && ... > file`, `~/.config/../.config/opencode/...` and paths built from variables are not matched. Use OpenCode's own `permissions` rules and OS-level boundaries for stronger guarantees.

## Configuration

```jsonc
{
  "plugins": [
    {
      "package": "./plugins/lab-guard",
      "options": {
        "mode": "deny",
        "dryRun": false,
        "exemptAgents": ["explore"],
        "allowedWriteRoots": ["/path/to/lab", "/tmp/work"],
        "auditLog": "/path/to/audit/lab-guard.jsonl"
      }
    }
  ]
}
```

| Option | Meaning |
| --- | --- |
| `mode` | `deny` (default) or `ask` when a rule matches. |
| `dryRun` | Log the intended decision but leave the event unchanged (default `false`). |
| `exemptAgents` | Agent ids never guarded by this plugin. |
| `allowedWriteRoots` | If non-empty, `edit` targets outside these absolute/`~` roots are matched (protected patterns still apply first). |
| `protectedWritePatterns`, `denyReadPatterns` | Arrays of path globs; supplying either replaces its defaults. |
| `deniedShellRegexes` | Array of regex strings; supplying it replaces the default shell rules. Known defaults keep their rule ids; others get `shell-custom-N`. Matching is case-sensitive. |
| `auditLog` | Optional JSONL path; failures are logged and never block the decision. |
| `log` | Optional logger function (tests/reuse); defaults to server stderr. |

## Install and verify

1. Copy `index.ts` and `logic.ts` into a plugin directory outside auto-discovery, e.g. `~/.config/opencode/local-plugins/lab-guard/` (do not put it under auto-discovered `plugins/` while also adding a config entry: that loads the same id twice).
2. Add the plugin entry `{"package": "./local-plugins/lab-guard", "options": {...}}` to global `opencode.json(c)` and reload. Confirm `GET /api/plugin?location[directory]=<dir>` lists `opencode.lab-guard` active.
3. Exercise a rule: with default policy, a `shell` action whose resource is `sudo reboot` is denied with `Blocked by lab-guard: shell command matches rule "shell-sudo"`; a normal command passes. Check the server log for `[lab-guard] decision ...`.

No secrets, network calls, prompts, processes or package installs are used by the plugin.

## Development

```bash
bun test          # 51 unit tests (pure logic + hook wiring with mocks; no server or credentials)
bash eval/evaluate.sh
bash scripts/lab.sh   # tests + isolated OpenCode 2.6.7 load check when opencode is installed
```

Source: `index.ts` (Plugin.define entry and permission hook), `logic.ts` (options, globs, path normalization, shell rules, decisions, audit writer), `index.test.ts`, `logic.test.ts`.
