---
type: Project
title: "opencode-lab-guard"
description: "OpenCode V2 server plugin: a best-effort policy guard that denies or asks before unsafe commands, paths and reads for unattended agents"
tags: [project, opencode, plugin, safety]
x-lab-owner: "Oracle"
x-lab-stage: evaluated
x-lab-target: "opencode-plugin"
x-lab-victory: "An OpenCode V2 permission-hook plugin that applies validated, reason-only policy rules to shell commands, writes and reads, fails closed on invalid options, supports dry-run and audit logging, and passes unit tests plus isolated-server load verification"
x-lab-created: "2026-12-26T14:53:56Z"
x-lab-updated: "2026-12-30T03:49:03Z"
---

# opencode-lab-guard

Best-effort policy guard for unattended OpenCode agents.

## Purpose

Protect the host and live OpenCode configuration when agents (including free/nightly agents) run unattended: block or ask on dangerous shell commands, protected writes, secret reads and writes outside allowed roots before a tool executes.

## Scope

- One `ctx.permission.hook("evaluate")` policy hook with strict options validation and fail-closed behavior.
- Default shell rules, protected write globs, read-secret globs, allowed write roots, agent exemptions, dry-run, optional JSONL audit log.
- Unit tests and docs; no prompts, credentials, network access or system installs.

## Victory criteria

- `bun test` (62 tests) and `eval/evaluate.sh` pass; plugin loads in OpenCode 2.6.7 isolated server and registers its hook.
- Matching events are denied/asked with rule-id-only messages; existing configured `deny`, exemptions and dry-run behave correctly; invalid options deny allow/ask events; audit log contains no command/path/secret.
- Documented as a best-effort guard, not an OS sandbox.

## Non-goals

- OS-level isolation, arbitrary shell parsing, network sandboxing, or replacing OpenCode's own permission configuration.
- Enforcing policy inside already-running tool calls or subprocesses.

## Evaluation plan

- Objective: `bash scripts/test.sh` (`bun test`, 62 tests), `bash eval/evaluate.sh` (tests + OKF validation when lab CLI present), isolated OpenCode 2.6.7 server load check.
- Judgment: `eval/criteria.md`.
- Promotion target: `opencode-plugin`; manual install in a host's OpenCode config, requires approval.

## Stage history

- 2026-12-26: Chartered and built with permission-hook policy, tests and docs; stage `lab`.
- 2026-12-26: Independent review hardening, isolated 2.6.7 load evidence, and `lab eval` pass; stage `evaluated`.
- 2026-12-30: Docs/behaviour audit against an independent scenario suite; lister exemption ends at a pipe; 62 tests, eval re-run; stage `evaluated`.
