# Documentation Update Log

## 2026-12-30
* **Update**: Docs/behaviour audit against an independent 228-scenario suite: the README now states that the secret-path lister exemption covers `.env.*` as well as `.env`, is `.env`-only (`ls ~/.ssh` is denied) and blanks that one operand; that pattern/regex arrays replace their defaults; the `dd` redirect forms; that `**/.ssh/**` does not match the `.ssh` directory entry; the variable-built path limits of the two shell path rules; and rule precedence as rule-table order, with the shell rules listed in that order.
* **Fix**: A look-only command whose output is piped on (`ls .env | xargs cat`) no longer keeps the exemption; the skip pass consumes the operand's tail so long commands still decide in linear time. Decision records of the 228 reference scenarios are unchanged. 62 tests.

## 2026-12-26
* **Creation**: Built opencode-lab-guard with permission-hook policy, fail-closed options, shell/path/read rules, audit logging, 41 tests and docs.
* **Update**: Hardened review fixes: linear-time shell regexes (no backtracking stall), pipe-to-shell paths/env/interpreters/su, rm flags after operand, shell secret/protected path rules, rooted pattern validation, isolated-load script, 44 tests.
* **Update**: Recheck follow-up: `.env` protected at any depth with a linear pre-pass for look-only commands; the protected-write shell rule counts destinations for `cp`/`install`/`ln`, any operand for `mv`, and treats `/var/tmp` as scratch; pipe-to-shell allows a fixed script after an interpreter; `rm -R` read again; 50 tests.
* **Update**: Added Windows drive-path normalization and pattern expansion (home/protected patterns match `C:/...` paths too) with a regression test; 51 tests.
