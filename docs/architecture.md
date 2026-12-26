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
| Tests | 50 tests: policy logic + hook wiring with mocked OpenCode context | `logic.test.ts`, `index.test.ts` |

## Flow

1. Plugin setup validates `ctx.options`. Invalid options install a fail-closed hook that denies every allow/ask event; logs list only option keys/errors.
2. On a permission evaluation event (`sessionID`, `agent?`, `action`, `resources[]`, `effect`, `metadata?`, `source?`), an existing `deny` or an exempt agent passes through untouched.
3. For `shell`, each command resource is tested against the ordered regexes; first match wins (pipe-to-shell checked before sudo; sudo skips `sudo VAR=...` so package rules can match). Before the secret-path rule is tested, a forward pre-pass blanks a `.env` named as the operand of a command that cannot show a file's content, so testing stays linear.
4. For `edit`, normalized paths are tested against protected globs first, then optionally `allowedWriteRoots`.
5. For `read`, normalized paths are tested against `denyReadPatterns` (`.env.example` allowlisted).
6. A match yields `mode` (`deny` default, or `ask`), sets a reason-only message (`Blocked by lab-guard: <kind> matches rule "<id>"`), logs a decision line and optionally appends audit JSONL. `dryRun` logs but leaves the event unchanged.

## Boundaries

- Best-effort policy, not an OS sandbox: shell heuristics deliberately do not match quoted/eval/sourced/script-file commands (documented limits); the two shell path rules read spelling only (they miss `cd <root> && ... > file`, `..` spellings of OpenCode's directories and paths built from variables) and leave `/var/tmp/` alone as scratch, while the read/edit globs bind the read/edit tool actions.
- No secrets/commands/paths are logged; audit entries carry rule id only.
- No network, credentials, prompts or subprocesses.
