# CLI unsupported-command non-mutation refusals

Every remaining planned operational command (`restore`, `undo`, `fork`, `diff`, `verify`, `capture`, `history`, `apply`, `ui`, and `mcp`) refuses execution explicitly with exit code `2`, a `NOT_IMPLEMENTED` diagnostic in text or `blood-suite/v1` JSON mode, and zero mutations to the workspace, isolated environment, or repository.

## Sub-features

- `planned-command-refusal-text` refuses all 10 remaining planned commands with exit code `2`, empty stdout, and a stderr line naming the command and `NOT_IMPLEMENTED`.
- `planned-command-refusal-json` refuses all 10 remaining planned commands across `<cmd> --json`, `--json <cmd>`, `--format json <cmd>`, and `--format=json <cmd>` with exit code `2`, empty stderr, and a schema-valid `blood-suite/v1` JSON envelope (`command: "<cmd>"`, `status: "blocked"`, `ok: false`, `errors[0].code: "NOT_IMPLEMENTED"`, `errors[0].retryable: false`).
- `non-mutation-guarantee` keeps every file path, permission mode, file byte, and symlink target hash in `<run-dir>/workspace`, `<run-dir>/env`, and the repository working tree identical before and after each single invocation.

## How to get to it (user POV)

- Run `bdev-tm <command>` where `<command>` is any of `restore`, `undo`, `fork`, `diff`, `verify`, `capture`, `history`, `apply`, `ui`, or `mcp`.
- Run `bdev-tm <command> --json`, `bdev-tm --json <command>`, `bdev-tm --format json <command>`, or `bdev-tm --format=json <command>` for structured machine-readable refusals.

## Driving it with verify_cli.py

Preconditions:

- Launch completed in a fresh `$RUN_DIR` and `$EVIDENCE_DIR` is strictly disjoint and outside the repository.
- Doctor passed for `$RUN_DIR` at the current Git revision (`--mode doctor` exited `0`).
- Disposable workspace sentinels (`sentinel.txt` and `nested/keep.txt`) in `<run-dir>/workspace` are intact.

- **Single command text refusal.** Invoke an unimplemented operational command in text mode. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-unsupported-commands --case restore-text --expect-exit 2 --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- restore`. Exit code is `2`, stdout is empty, stderr contains `NOT_IMPLEMENTED` and `'restore'`, and before/after SHA-256 fingerprints match.
- **Single command JSON refusal.** Invoke an unimplemented operational command in JSON mode. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-unsupported-commands --case restore-json --expect-exit 2 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- restore --json`. Exit code is `2`, stderr is empty, and stdout validates against `contracts/v1/bdev-contract.schema.json` with `command: "restore"`, `status: "blocked"`, `ok: false`, `errors[0].code: "NOT_IMPLEMENTED"`, and `errors[0].retryable: false`.
- **All 10 planned commands with per-invocation fingerprinting.** Drive every remaining unimplemented operational command (`restore`, `undo`, `fork`, `diff`, `verify`, `capture`, `history`, `apply`, `ui`, `mcp`) across text mode and all four JSON flag forms (`<cmd> --json`, `--json <cmd>`, `--format json <cmd>`, `--format=json <cmd>`): `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode drive --feature cli-unsupported-commands --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"`. All 50 cases exit `2`, all 40 JSON envelopes pass schema validation, and every single invocation records matching before/after SHA-256 fingerprints across workspace, env, and repository working tree.
- **Full feature proof.** Inspect `<evidence-dir>/features/cli-unsupported-commands.json` after driving. All 10 commands appear with text and all four JSON proof records, zero mutations, and passing hygiene checks, and `<evidence-dir>/summary.md` reports `PASS` once all five feature groups and cleanup complete.

## Gotchas

- Refusals set `status: "blocked"` (not `"error"`) and `errors[0].code: "NOT_IMPLEMENTED"` while returning exit code `2`.
- Proving `restore` alone does not prove the other nine unimplemented operational commands. All 10 planned commands must be driven and evidenced.
- Combining a planned command with an unknown option (for example `bdev-tm restore --unknown-flag`) fails argument parsing first (`INVALID_ARGUMENT`, `status: "error"`) rather than returning `NOT_IMPLEMENTED`.
- Checking only directory listings or byte sizes at the end of a run misses equal-length edits or temporary writes created and removed between commands. Always verify per-invocation SHA-256 path, permission, and content fingerprints.
