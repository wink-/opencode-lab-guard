# Evaluation Criteria — opencode-lab-guard

## Objective gate

Passing `eval/evaluate.sh` (exit 0) is required for promotion. Record the
result under `eval/results/` and in the registry via `lab eval`.

## Judgment rubric

Score each applicable criterion from 0 (poor) to 2 (strong). Record the verdict
and rationale on the promotion PR or in `docs/`.

| Criterion | Weight | Score (0-2) | Notes |
| --- | --- | --- | --- |
| Clarity of purpose and scope | 1 | 2 | Clear plugin boundary, documented non-goals and limits. |
| Correctness and reliability | 2 | 2 | Unit/wiring suites, independent review fixes and isolated 2.6.7 load pass. |
| Usability / design quality | 1 | 2 | Validated options, tools and concise status/error messages. |
| Maintainability and docs | 1 | 2 | OKF docs, decision records and change log kept current. |
| Deployment and rollback readiness | 2 | 2 | Config-only manual install; remove entry/restore config rolls back; manifest documents state. |

## Verdict

- [x] Pass — ready to promote
- [ ] Needs work — return to `lab`

Reviewer: Oracle (independent code review + release audit)
Date: 2026-12-26
Evidence links: `eval/results/`, `docs/log.md`

## Re-check — 2026-12-30 (documentation/behaviour audit)

README statements were checked against decisions with focused tests: the secret-path
lister exemption (`.env` and `.env.*`, one operand, `.env`-only, ending at a pipe),
replace-not-add semantics of the pattern/regex arrays, `dd` redirect forms, `**/.ssh/**`
not matching the directory entry, variable-built path limits and rule-table precedence.
One behaviour fix came out of it (`ls .env | xargs cat` is now denied); the 228
reference-scenario decisions are otherwise unchanged. Scores above are unchanged.
Evidence: `eval/results/20261230T034903Z.log`, `eval/results/20261230T034903Z-isolated-load.log`, `docs/log.md`.
