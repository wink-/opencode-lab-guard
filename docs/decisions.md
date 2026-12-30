---
type: Decision
title: "Permission hook and fail-closed policy for lab guard"
description: "Why the guard uses the permission evaluate hook, fail-closed options, reason-only messages and best-effort shell rules."
tags: [decision, safety, opencode]
status: draft
---

# Decision: permission-hook policy with fail-closed options

## Context

Unattended agents (nightly free-agent runs, workers) need protection against destructive commands, writes to live config, and secret reads. OpenCode 2.6.7 V2 exposes `ctx.permission.hook("evaluate")`, which can change allow/ask decisions and carries the action/resources; configured `deny` rules stay final.

## Decision

- Use one `permission.hook("evaluate")` instead of wrapping tools, so decisions apply uniformly to shell, edit/read paths and custom actions.
- Validate options strictly and fail closed: malformed/unknown options deny allow/ask events rather than running with guessed settings.
- Use rule ids and kind-only messages; never log or return command text, paths or matched secret values.
- Default to deny for matches; support `ask`, `dryRun`, `exemptAgents`, explicit allowed write roots and an optional JSONL audit log.
- Maintain ordered regex rules with stable ids; check pipe-to-shell before sudo; make `sudo VAR=... command` fall through to package rules. Precedence is the rule-table order, and the README lists the rules in that order, because a download fed into a shell under `sudo` is more useful to report as pipe-to-shell than as sudo.
- Deny every shell command that names a secret path, and exempt only what cannot print it: a `.env` or `.env.*` operand right after a look-only command (`ls`, `stat`, `test`, `[`, the path tools, git's name listings), because listers reveal names, not contents. The exemption ends where that command's output is piped on (`ls .env | xargs cat` hands the name to a printer), covers `.env` files only, and blanks that one operand only. The skip pass consumes the operand's tail so the rule stays linear on long commands.
- Pattern and regex arrays replace their defaults rather than extending them, so an effective policy is exactly what the configuration says; to deny more, a user repeats the defaults they want to keep.
- Document clearly that shell matching is best-effort and not a sandbox.

## Consequences

- Hook runs on every allowed/asked action and is cheap (compiled regex/globs, no network).
- Users can override defaults with their own regex/glob arrays; custom rules are case-sensitive and get `shell-custom-N` ids.
- Quoted/eval/sourced commands and arbitrary obfuscation are out of scope; stronger boundaries must come from OpenCode config or the OS.
