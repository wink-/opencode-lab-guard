# Documentation Update Log

## 2026-12-26
* **Creation**: Built opencode-lab-guard with permission-hook policy, fail-closed options, shell/path/read rules, audit logging, 41 tests and docs.
* **Update**: Hardened review fixes: linear-time shell regexes (no backtracking stall), pipe-to-shell paths/env/interpreters/su, rm flags after operand, shell secret/protected path rules, rooted pattern validation, isolated-load script, 44 tests.
