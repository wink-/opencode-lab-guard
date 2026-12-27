# Documentation Update Log

## 2026-12-26
* **Creation**: Built opencode-lab-guard with permission-hook policy, fail-closed options, shell/path/read rules, audit logging, 41 tests and docs.
* **Update**: Hardened review fixes: linear-time shell regexes (no backtracking stall), pipe-to-shell paths/env/interpreters/su, rm flags after operand, shell secret/protected path rules, rooted pattern validation, isolated-load script, 44 tests.
* **Update**: Recheck follow-up: `.env` protected at any depth with a linear pre-pass for look-only commands; the protected-write shell rule counts destinations for `cp`/`install`/`ln`, any operand for `mv`, and treats `/var/tmp` as scratch; pipe-to-shell allows a fixed script after an interpreter; `rm -R` read again; 50 tests.
* **Update**: Added Windows drive-path normalization and pattern expansion (home/protected patterns match `C:/...` paths too) with a regression test; 51 tests.
