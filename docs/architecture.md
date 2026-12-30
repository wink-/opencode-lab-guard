---
type: System
title: "opencode-lab-guard architecture"
description: "Components, permission hook flow, policy rules, fail-closed behavior and boundaries of the lab guard plugin."
tags: [architecture, opencode, plugin, safety]
status: draft
---

# Overview

`opencode-lab-guard` is an OpenCode V2 server plugin (`Plugin.define({ id: "opencode.lab-guard" })`). Setup validates options and registers one `ctx.permission.hook("evaluate", handler)` per location. OpenCode calls it after configured rules for allow/ask decisions; the hook evaluates shell/edit/read resources and sets `effect`/`message` for matching rules.

## Components

| Component | Responsibility | Location |
| --- | --- | --- |
| Plugin entry | Validates options, registers evaluate hook, fail-closed hook on invalid options, reports active state | `index.ts` |
| Options | Strict validation, defaults, `~`/`$HOME` expansion, glob/regex compilation | `logic.ts` |
| Path model | `globToRegExp`, `normalizePath`, protected/read patterns, allowed roots | `logic.ts` |
| Shell rules | Command-position regexes tolerant of assignments, `env`, wrappers; rule ids stable | `logic.ts` |
| Decision engine | First matching rule wins; never overrides existing deny or exempt agents; dry-run; rule-id-only messages | `logic.ts` |
| Audit | JSONL entry writer (`ts`, `action`, `rule`, `effect`, `agent`, `dryRun`, `applied`); write failures logged | `logic.ts` |
| Tests | 62 tests: policy logic + hook wiring with mocked OpenCode context | `logic.test.ts`, `index.test.ts` |

## Flow

1. Plugin setup validates `ctx.options`. Invalid options install a fail-closed hook that denies every allow/ask event; logs list only option keys/errors.
2. On a permission evaluation event (`sessionID`, `agent?`, `action`, `resources[]`, `effect`, `metadata?`, `source?`), an existing `deny` or an exempt agent passes through untouched.
3. For `shell`, each command resource is tested against the ordered regexes; first match wins in rule-table order (pipe-to-shell before sudo, so `curl … | sudo bash` is `shell-pipe-to-shell`; sudo skips `sudo VAR=...` so package rules can match; power, `rm -rf` and the OpenCode-state rule come before the two path rules). Before the secret-path rule is tested, a forward pre-pass blanks a `.env` or `.env.*` named as the operand of a look-only command (`ls`, `stat`, `test`, `[`, the path tools, git's name listings) — unless that command's output is piped on, as in `ls .env | xargs cat`. The pass consumes each operand's tail up to the next separator, so testing stays linear.
4. For `edit`, normalized paths are tested against protected globs first, then optionally `allowedWriteRoots`.
5. For `read`, normalized paths are tested against `denyReadPatterns` (a file named exactly `.env.example` is allowlisted; `**/.ssh/**` covers what is inside `.ssh`, not the directory entry).
6. A match yields `mode` (`deny` default, or `ask`), sets a reason-only message (`Blocked by lab-guard: <kind> matches rule "<id>"`), logs a decision line and optionally appends audit JSONL. `dryRun` logs but leaves the event unchanged.

## Boundaries

- Best-effort policy, not an OS sandbox: shell heuristics deliberately do not match quoted/eval/sourced/script-file commands (documented limits). The two shell path rules read spelling only: the protected-write rule misses `cd <root> && ... > file`, `..` spellings of OpenCode's directories and a protected directory reached through a variable, and leaves `/var/tmp/` alone as scratch; the secret-path rule matches the file name whatever precedes it (`cat "$DIR/.env"` is denied) but misses a path held entirely in a variable and a listing redirected to a file for a later command. The read/edit globs bind the read/edit tool actions, and a pattern ending in `/**` does not match the directory entry itself.
- No secrets/commands/paths are logged; audit entries carry rule id only.
- No network, credentials, prompts or subprocesses.
