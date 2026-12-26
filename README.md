# opencode-lab-guard

OpenCode V2 server plugin that enforces a **best-effort policy guard** for unattended agents: unsafe shell commands, protected writes, reads of secret files, and edits outside allowed roots are denied or asked before they run. It is a defense-in-depth policy layer, **not** an OS sandbox.

Tested against OpenCode 2.6.7 V2 plugin contracts (`ctx.permission.hook("evaluate")`).

## What it does

- Registers one permission `evaluate` hook. OpenCode calls it for `allow` and `ask` decisions after its own configured rules; an explicit configured `deny` is final and never reaches the hook.
- Matching rules change the event to `deny` (default) or `ask` with a short reason naming only the rule id — never the command, path or secret.
- Invalid options **fail closed**: every allow/ask event becomes a deny until the configuration is fixed, and the server log names the option keys (not values).
- Optional JSONL audit log records timestamp, action, rule id, effect, agent and whether applied/dry-run; no commands, paths or secrets.

## Policy (defaults)

- **Shell** (regexes at command position, tolerant of `env`, `VAR=...`, `nohup`/`time`/`exec`/`nice`): `sudo`/`doas`; package installs/upgrades/removals (`apt`/`apt-get`/`dnf`/`yum`/`brew`/`snap`/`pacman` flags); `rm -rf`/`rm -fr`; `git reset --hard`; `git clean -f*`; `shutdown`/`reboot`/`poweroff`/`halt`; `mkfs`/`dd ... of=`; `curl`/`wget` piped or process-substituted into a shell; `systemctl`; `opencode service restart|stop`; commands touching `servers.json`/`opencode.db`.
- **Edit/write/patch paths**: protected patterns default to system dirs (`/etc`, `/usr`, `/var`, `/boot`) and live OpenCode dirs (`~/.config/opencode`, `~/.local/state/opencode`, `~/.local/share/opencode`); when `allowedWriteRoots` is non-empty, edits outside those roots match `edit-outside-roots`.
- **Read paths**: defaults deny `.env`, `.env.*` (`.env.example` is allowlisted), `**/oracle-watchtower/**`, `**/servers.json`, `**/.ssh/**`.

Limits are documented: shell matching is heuristic and cannot parse arbitrary quoting, `eval`, sourced scripts or obfuscation. Use OpenCode's own `permissions` rules and OS-level boundaries for stronger guarantees.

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

1. Copy `index.ts` and `logic.ts` into a plugin directory outside auto-discovery, e.g. `~/.config/opencode/oracle-plugins/lab-guard/` (do not put it under auto-discovered `plugins/` while also adding a config entry: that loads the same id twice).
2. Add the plugin entry `{"package": "./oracle-plugins/lab-guard", "options": {...}}` to global `opencode.json(c)` and reload. Confirm `GET /api/plugin?location[directory]=<dir>` lists `opencode.lab-guard` active.
3. Exercise a rule: with default policy, a `shell` action whose resource is `sudo reboot` is denied with `Blocked by lab-guard: shell command matches rule "shell-sudo"`; a normal command passes. Check the server log for `[lab-guard] decision ...`.

No secrets, network calls, prompts, processes or package installs are used by the plugin.

## Development

```bash
bun test          # 44 unit tests (pure logic + hook wiring with mocks; no server or credentials)
bash eval/evaluate.sh
bash scripts/lab.sh   # tests + isolated OpenCode 2.6.7 load check when opencode is installed
```

Source: `index.ts` (Plugin.define entry and permission hook), `logic.ts` (options, globs, path normalization, shell rules, decisions, audit writer), `index.test.ts`, `logic.test.ts`.
