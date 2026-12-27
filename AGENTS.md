# Agent instructions

## Toolchain

This project is written in Anomaly's Blood language (`v0.0.23`).

- Inner loop: `blood test`
- Finish gate: `blood check && blood lint && blood test && blood build bdev.main -o bdev-tm`
- Bare `blood build` fails at the workspace root in Blood `0.0.23`; always specify `bdev.main -o bdev-tm`.
- Read the Blood compiler skill (`blood guide`, `blood guide std`, `blood guide packages`) before editing `.blood` files.

## Branching and review policy

- All changes after the initial baseline go through pull requests targeting `main` or their active stack base.
- Never merge a pull request without explicit user authorization.
- Keep pull requests small, independently reviewable, and green on standard GitHub Actions runners.

## Safety boundaries

- Never commit secrets, credentials, `.env` files, raw browser sessions, database captures, private host addresses, or private operational notes.
- Every state-mutating operation must default to a disposable copy, verify target identity before writing, and preserve the source checkpoint and working tree on failure.
- Never silently overwrite human edits or evict unknown database connections.

## Verification workflow

This repository uses project-local verification skills under `.cursor/skills/`:

- End-to-end verification skill: `.cursor/skills/verify-blood-time-machine/SKILL.md` and its feature map index `.cursor/skills/verify-blood-time-machine/features/README.md` (with executable helpers under `.cursor/skills/verify-blood-time-machine/helpers/`).
- Formal verification skill: `.cursor/skills/verify-formal-blood-time-machine/SKILL.md` (with executable runner `.cursor/skills/verify-formal-blood-time-machine/helpers/run_formal_verify.py` covering `checkpoint_sm.blood`, `fork_verify_sm.blood`, `workspace_mutation_sm.blood`, and `MutationPrecondition.verify` in `domain.blood`).

Upkeep rules:

1. Any PR that adds, changes, or removes a user-facing feature must update `.cursor/skills/verify-blood-time-machine/SKILL.md`, `.cursor/skills/verify-blood-time-machine/features/README.md`, and the affected feature files and helpers in the same PR.
2. Any PR that touches formally verified state-machine code (`pkg/core/src/checkpoint_sm.blood`, `fork_verify_sm.blood`, `workspace_mutation_sm.blood`, or `MutationPrecondition` in `domain.blood`) must rerun `.cursor/skills/verify-formal-blood-time-machine/helpers/run_formal_verify.py` and update `.cursor/skills/verify-formal-blood-time-machine/SKILL.md` (including its sync commit) before the PR is ready.
3. Never weaken a test, invariant, or feature check to make a PR pass.
4. Keep changes in small, independently reviewed PRs with green CI on standard GitHub Actions runners.
