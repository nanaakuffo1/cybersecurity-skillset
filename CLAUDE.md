# CLAUDE.md

Instructions for AI agents and human contributors working in this repository.

## How AI is used here

AI is part of the workflow, with human accountability.

- AI prepares: research, drafts, mappings, scripts, tests, and adversarial review.
- I decide: scope, risk judgment, priorities, approvals, merges, and final accountability.
- AI does not approve its own work. Material changes go through review before merge.

## Guardrails

1. Defensive security work only.
2. Synthetic or sanitized data only. No real tenant, account, user, employer, or client data.
3. Read-only audit first. Write actions must be explicit, opt-in, and approved.
4. No secrets, keys, tokens, tenant IDs, or real account IDs in code, config, fixtures, or commits.
5. No production changes or cloud spend without explicit approval.
6. Do not invent certifications, experience, control status, or evidence. Mark uncertainty plainly.
7. Separate evidence, inference, and recommendation.

## Working rules

- Small changes, one purpose each.
- Tests use synthetic fixtures and pass before merge.
- Review is mandatory for changes that touch a live system, add a write action, handle credentials, or change a workflow or gate.
- Evidence output belongs outside the repository unless it is a clearly labeled synthetic sample.
