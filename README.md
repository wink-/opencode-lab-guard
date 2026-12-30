# opencode-lab-guard

OpenCode V2 server plugin that enforces a **best-effort policy guard** for unattended agents: unsafe shell commands, protected writes, reads of secret files, and edits outside allowed roots are denied or asked before they run. It is a defense-in-depth policy layer, **not** an OS sandbox.

Tested against OpenCode 2.6.7 V2 plugin contracts (`ctx.permission.hook("evaluate")`).

## What it does

- Registers one permission `evaluate` hook. OpenCode calls it for `allow` and `ask` decisions after its own configured rules; an explicit configured `deny` is final and never reaches the hook.
- Matching rules change the event to `deny` (default) or `ask` with a short reason naming only the rule id — never the command, path or secret. The first matching rule names the reason.
- Invalid options **fail closed**: every allow/ask event becomes a deny until the configuration is fixed, and the server log names the option keys (not values).
- Optional JSONL audit log records timestamp, action, rule id, effect, agent and whether applied/dry-run; no commands, paths or secrets.

## Policy (defaults)

The first matching rule decides and names the reason. Shell rules are tried in rule-table order, listed below; every resource of one event is checked, and the first hit is reported.

- **Shell** (regexes at command position, tolerant of `env`, `VAR=...`, `nohup`/`time`/`exec`/`nice`), in rule-table order:
  1. `curl`/`wget` piped or process-substituted into a shell, or piped into `python`, `node`, `perl`, `ruby` or `php` that has no fixed program after it (`-m`, `-c`, `-e` or a script file pass; `php -r` and `node -p` are denied as well). Being first, `curl … | sudo bash` is `shell-pipe-to-shell`, not `shell-sudo`.
  2. `sudo`/`doas`/`su`. `sudo VAR=... cmd` is skipped here so `cmd`'s own rule can match (`sudo reboot` is `shell-sudo`, `sudo FOO=1 dnf groupinstall x` is `shell-system-package`).
  3. Package installs/upgrades/removals (`apt`/`apt-get`/`dnf`/`yum`/`brew`/`snap`/`pacman` flags).
  4. `rm -rf`/`rm -fr`, then `git reset --hard`, then `git clean -f*` (`rm -rf /etc/x` is `shell-rm-rf`, not a protected write).
  5. `shutdown`/`reboot`/`poweroff`/`halt` (before the path rules: `cat ~/.ssh/id_rsa && reboot` is `shell-power`).
  6. `mkfs` with or without a `.fstype` suffix, and `dd` with `of=` or a `>` redirect anywhere before the next separator (`dd if=x of=/dev/sdb`, `dd if=x >/dev/sdb`; a `2>/dev/null` counts too).
  7. `systemctl`; `opencode service restart|stop`; any command naming `servers.json`/`opencode.db` (`shell-opencode-state`, before the secret-path rule).
  8. The shell secret-path and protected-write rules below.
- **Edit/write/patch paths**: protected patterns default to everything below the system dirs (`/etc`, `/usr`, `/var`, `/boot`) and the live OpenCode dirs (`~/.config/opencode`, `~/.local/state/opencode`, `~/.local/share/opencode`); a directory entry itself is not matched, only what is inside it. When `allowedWriteRoots` is non-empty, edits outside those roots match `edit-outside-roots` (protected patterns apply first).
- **Read paths**: defaults deny `.env`, `.env.*` (a file named exactly `.env.example` is allowlisted), `**/servers.json` and everything inside a `.ssh` directory (`**/.ssh/**`; the `.ssh` directory entry itself is not matched — add `**/.ssh` for that). To deny more, set `deniedReadPatterns` to the defaults you want to keep plus your own (for example `**/watchtower/**`): the list replaces the defaults, so `["**/watchtower/**"]` on its own makes `.env` readable.
- **Shell secret paths** (`shell-secret-path`): any shell command that names `.env` or `.env.*` (`.env.example` stays readable), `.ssh`, `servers.json` or `opencode.db`, at any depth and whatever precedes the name (`cat backend/.env.production`, `source ./.env`, `cat "$DIR/.env.local"`). Exempt: a `.env` file — `.env` or any `.env.*` — as the operand right after a command that cannot show a file's content (`ls`, `stat`, `test`, `[`, `realpath`, `basename`, `dirname`, `git check-ignore`, `git ls-files`) and its simple flags: `ls -la .env.production`, `test -f .env.local`, `git ls-files .env` and `ls .env.example` pass. The exemption is that one operand only, ends where the command's output is piped (`ls .env | xargs cat` is denied), and covers `.env` files only (`ls ~/.ssh` is denied). Denied on purpose as well, because the rule cannot tell a copy's destination from its source: `cp .env.example .env`, `docker run --env-file .env`, `diff .env.example .env`.
- **Shell protected writes** (`shell-protected-write`): a redirect straight into a protected root (`> /etc/...`); `tee`, `rm`, `mv`, `chmod`, `chown` or `truncate` with a protected root among its operands; `cp`, `install` or `ln` whose destination is a protected root (the last operand, or `-t`/`--target-directory`); a hard link (`ln` without `-s`), which would put a protected file somewhere writable. Sources do not count: `cp /etc/os-release /tmp/` passes. The roots are the system directories and OpenCode's own, spelled with `~`, `$HOME` or `${HOME}`; unlike the edit globs the shell rule leaves `/var/tmp/` alone as scratch.

Windows drive paths (`C:\...`) normalize alongside POSIX paths; the shell regexes remain POSIX-shell oriented.

Limits are documented: shell matching is heuristic and cannot parse arbitrary quoting, `eval`, sourced scripts or obfuscation, and the shell path rules read spelling only. The protected-write rule does not resolve `cd /etc && ... > file`, `~/.config/../.config/opencode/...` or a protected directory reached through a variable (`> "$ROOT/etc/passwd"`, `cp x "$DEST"`). The secret-path rule matches the file name whatever precedes it — `cat "$DIR/.env"` is denied — but not a path held entirely in a variable (`cat "$FILE"`), nor a listing of `.env` redirected to a file and read back in a later command. Use OpenCode's own `permissions` rules and OS-level boundaries for stronger guarantees.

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
| `protectedWritePatterns`, `denyReadPatterns` | Arrays of path globs; supplying either replaces its defaults (repeat any default you want to keep). |
| `deniedShellRegexes` | Array of regex strings; supplying it replaces the default shell rules, which are then tried in array order. Known defaults keep their rule ids; others get `shell-custom-N`. Matching is case-sensitive. |
| `auditLog` | Optional JSONL path; failures are logged and never block the decision. |
| `log` | Optional logger function (tests/reuse); defaults to server stderr. |

## Install and verify

1. Copy `index.ts` and `logic.ts` into a plugin directory outside auto-discovery, e.g. `~/.config/opencode/local-plugins/lab-guard/` (do not put it under auto-discovered `plugins/` while also adding a config entry: that loads the same id twice).
2. Add the plugin entry `{"package": "./local-plugins/lab-guard", "options": {...}}` to global `opencode.json(c)` and reload. Confirm `GET /api/plugin?location[directory]=<dir>` lists `opencode.lab-guard` active.
3. Exercise a rule: with default policy, a `shell` action whose resource is `sudo reboot` is denied with `Blocked by lab-guard: shell command matches rule "shell-sudo"`; a normal command passes. Check the server log for `[lab-guard] decision ...`.

No secrets, network calls, prompts, processes or package installs are used by the plugin.

## Development

```bash
bun test          # 62 unit tests (pure logic + hook wiring with mocks; no server or credentials)
bash eval/evaluate.sh
bash scripts/lab.sh   # tests + isolated OpenCode 2.6.7 load check when opencode is installed
```

Source: `index.ts` (Plugin.define entry and permission hook), `logic.ts` (options, globs, path normalization, shell rules, decisions, audit writer), `index.test.ts`, `logic.test.ts`.
