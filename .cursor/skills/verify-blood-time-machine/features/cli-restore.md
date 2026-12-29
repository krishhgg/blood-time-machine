# CLI restore checkpoint workflow

The `bdev-tm restore` command resolves a published checkpoint by exact `cp_...` ID or scenario name (`resolve_latest`), restores configured SQLite, uploads, job queue, and Playwright browser domains into an isolated disposable fork directory without mutating live sources, supports `--current-code` (default, leaving live working-tree edits untouched), `--original-code`, and hardened `--revision <rev>` code modes, verifies schema fingerprints, browser records, and read-only data probes, writes `0600` secret-free `bindings.json`, and persists a central fork registry record under `<state-root>/forks/registry/<fork_id>.json`.

## Sub-features

- `restore-argument-validation` rejects missing targets (`restore`, `restore --json`), conflicting code-mode flags (`--current-code --original-code`, `--original-code --revision ...`), and flag-like `--revision -...` values with exit code `2` and `INVALID_ARGUMENT`, and refuses `--allow-migrations` immediately with exit code `2` and `NOT_IMPLEMENTED` (`status: "blocked"`, referencing Phase `5A-1c`) before touching state or creating any directory.
- `restore-target-and-dest-refusals` refuses missing scenarios or missing `cp_...` IDs (`NOT_FOUND`, exit `2`) and refuses `--dest` paths inside the Git repository, overlapping configured sources, or overlapping `state_root` internals / `forks/registry` (`PRECONDITION_FAILED`, exit `2`) with zero writes or residue.
- `restore-code-modes-and-bindings` executes real multi-domain restores across `--current-code` (`basis: "live_source"`, preserving live human edits and live sources), `--original-code` with exact `cp_...` ID and custom `--dest` (`basis: "checkpoint"`, restoring exact saved workspace state into `<dest>/workspace/` while persisting the central registry under `<state-root>/forks/registry/<fork_id>.json`), hardened `--revision <rev>` (`basis: "declared_revision"`, resisting `refs/replace` spoofing and source `core.sparseCheckout=true`), human text mode, live SQLite schema drift refusal (`SCHEMA_DRIFT`, exit `2` with zero leftover fork dir), and `--original-code` recovery after live schema drift, verifying `0600` secret-free `bindings.json`, canonical `fk_`/`cp_`/`sc_`/`wt_` correlation IDs, browser validation, data probes, and unchanged live sources.

## How to get to it (user POV)

- Run `bdev-tm restore <checkpoint_or_scenario>` inside a directory containing `./btm.project.json` (or pass `--config <path>` and `--state-root <path>`).
- Select code mode with `--current-code` (default), `--original-code`, or `--revision <rev>`.
- Pass `--dest <path>` to place the disposable fork outside `<state-root>/forks/<fork_id>/` while still recording it in `<state-root>/forks/registry/<fork_id>.json`.
- Pass `--json`, `--format json`, or `--format=json` to receive a schema-valid `blood-suite/v1` JSON envelope containing `correlation_ids.fork_id`, `bindings`, `schema_verification`, `probe_results`, and `browser_validation`.

## Driving it with verify_cli.py

Preconditions:

- Launch completed in a fresh `$RUN_DIR` and `$EVIDENCE_DIR` is strictly disjoint and outside the repository.
- Doctor passed for `$RUN_DIR` at the current Git revision (`--mode doctor` exited `0`).
- Disposable workspace sentinels (`sentinel.txt` and `nested/keep.txt`) in `<run-dir>/workspace` are intact.

- **Argument refusal.** Invoke `restore` without a target in JSON mode. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-restore --case restore-missing-target --expect-exit 2 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- restore --json`. Exit code is `2`, stderr is empty, and stdout validates against `contracts/v1/bdev-contract.schema.json` with `command: "restore"`, `status: "error"`, `ok: false`, and `errors[0].code: "INVALID_ARGUMENT"`.
- **Allow-migrations refusal.** Invoke `restore` with `--allow-migrations` in JSON mode. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-restore --case restore-allow-migrations --expect-exit 2 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- restore checkout-flow --allow-migrations --json`. Exit code is `2`, stderr is empty, stdout validates with `status: "blocked"` and `errors[0].code: "NOT_IMPLEMENTED"`, and before/after SHA-256 fingerprints match.
- **Full multi-domain restore suite.** Drive `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode drive --feature cli-restore --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"`. The driver seeds a disposable 5-domain fixture inside `<run-dir>/restore-fixtures`, saves two versions, mutates live files and data, plants `refs/replace` and `core.sparseCheckout=true` on the source repo, runs all 17 cases across argument validation, `--allow-migrations`, missing-target and `--dest` confinement refusals, `--current-code`, `--original-code` with `--dest`, `--revision`, text output, and live SQLite schema-drift refusal (`SCHEMA_DRIFT`), and verifies `0600` secret-free `bindings.json`, central registry records, zero raw browser secrets, and unchanged live sources and repository working tree.
- **Full feature proof.** Inspect `<evidence-dir>/features/cli-restore.json` after driving. All 17 cases pass (13 JSON envelopes schema-validated), zero raw secrets appear in evidence or fork files, and `<evidence-dir>/summary.md` reports `PASS` once all six feature groups and cleanup complete.

## Gotchas

- `--allow-migrations` fails closed with `NOT_IMPLEMENTED` (`status: "blocked"`, exit `2`) before reading config or creating any directory; SQLite migration replay lands in Phase `5A-1c`.
- Under `--current-code`, if the live SQLite schema or configured `migration_version` differs from the saved checkpoint, `restore` fails closed with `SCHEMA_DRIFT` (exit `2`) and cleans up any staged state so zero fork directory remains. Use `--original-code` or `--revision <rev>` to reopen the checkpoint against matching code.
- `--dest` must not be a symlink, an existing non-empty directory, or overlap the Git repository, any configured source path, any active fork, or `state_root` internals (except a fresh path directly beneath `<state-root>/forks/` disjoint from `<state-root>/forks/registry`).
- Every restore persists a central registry entry under `<state-root>/forks/registry/<fork_id>.json` even when `--dest <custom_path>` is used, and writes `<dest>/bindings.json` with POSIX mode `0600` containing only disposable local paths and IDs (never raw secrets).
- Interrupted or `SIGKILL`-killed restores leave an uncommitted restore journal that startup reconciliation automatically cleans up on the next `bdev-tm restore` or `bdev-tm save` without disturbing live sources or previously committed `Active` forks; corrupt or foreign journals halt with `RECONCILE_NEEDS_INSPECTION` (exit `1`).
