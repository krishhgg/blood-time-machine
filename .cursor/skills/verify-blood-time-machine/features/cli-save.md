# CLI save checkpoint workflow

The `bdev-tm save` command captures a coordinated checkpoint across the project Git workspace and configured SQLite, uploads, job queue, and Playwright browser domains, pins the Git commit under `refs/blood-tm/<checkpoint_id>`, redacts sensitive browser storage entries with explicit exclusions, and publishes the checkpoint atomically in either human text or `blood-suite/v1` JSON mode without mutating user source files.

## Sub-features

- `save-argument-validation` rejects missing scenario names (`save`, `save --json`) and reserved checkpoint prefixes (`save cp_reserved01`, `save cp_reserved01 --json`) with exit code `2` and `INVALID_ARGUMENT`.
- `save-config-and-security-refusals` enforces strict config discovery (`./btm.project.json` or `--config <path>` with zero parent-directory walking), rejects inline secret fields (`SECRET_IN_CONFIG`, exit `2`) without echoing raw secret values, and refuses unimplemented `postgres`, `redis`, and `project_hook` config sections (`NOT_IMPLEMENTED`, `status: "blocked"`, exit `2`).
- `save-multi-domain-checkpoint` captures Workspace, SQLite, Uploads, JobQueue, and Browser into an isolated `--state-root` across `--json`, `--format json`, `--format=json`, text mode, and explicit `--config` / `--route` options, returning canonical `cp_`/`sc_`/`wt_` correlation IDs, monotonic `scenario_version` and `generation`, browser redaction exclusions, pinned `refs/blood-tm/<checkpoint_id>`, zero leftover staging or journal files, and byte-for-byte unchanged source files.
- `save-untracked-policy` refuses unapproved untracked workspace files by default (`PRECONDITION_FAILED`, exit `2`) and allows explicitly listed relative paths via `--allow-untracked <relpath>` (`exit 0`).

## How to get to it (user POV)

- Run `bdev-tm save <scenario_name>` inside a directory containing `./btm.project.json`.
- Pass `--config <path>` to target a project configuration file explicitly, `--state-root <path>` to select checkpoint storage outside the Git repository, `--route <route>` to override the expected route, and repeatable `--allow-untracked <relpath>` flags to allow specific untracked files.
- Pass `--json`, `--format json`, or `--format=json` to receive a schema-valid `blood-suite/v1` JSON envelope on stdout.

## Driving it with verify_cli.py

Preconditions:

- Launch completed in a fresh `$RUN_DIR` and `$EVIDENCE_DIR` is strictly disjoint and outside the repository.
- Doctor passed for `$RUN_DIR` at the current Git revision (`--mode doctor` exited `0`).
- Disposable workspace sentinels (`sentinel.txt` and `nested/keep.txt`) in `<run-dir>/workspace` are intact.

- **Argument refusal.** Invoke `save` without a scenario name in JSON mode. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-save --case save-missing-scenario --expect-exit 2 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- save --json`. Exit code is `2`, stderr is empty, and stdout validates against `contracts/v1/bdev-contract.schema.json` with `command: "save"`, `status: "error"`, `ok: false`, and `errors[0].code: "INVALID_ARGUMENT"`.
- **Missing config refusal.** Invoke `save` in `<run-dir>/workspace` where no `btm.project.json` exists. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-save --case save-missing-config --expect-exit 2 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- save checkout-flow --json`. Exit code is `2`, stderr is empty, stdout reports `CONFIG_NOT_FOUND`, and before/after SHA-256 fingerprints match.
- **Full multi-domain save suite.** Drive `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode drive --feature cli-save --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"`. The driver seeds a disposable 5-domain fixture inside `<run-dir>/save-fixtures` (Git repository, SQLite database, uploads directory, job queue namespace, and Playwright browser storage file), runs all 18 cases across argument validation, config/security/adapter refusals, v1/v2/v3 multi-domain saves, explicit `--config`, and untracked-file refusal vs `--allow-untracked`, and verifies canonical IDs, Git ref pins, secret redaction, zero leftover staging/journals, and unchanged source files and repository working tree.
- **Full feature proof.** Inspect `<evidence-dir>/features/cli-save.json` after driving. All 18 cases pass (13 JSON envelopes schema-validated), zero raw secrets appear in evidence or state files, and `<evidence-dir>/summary.md` reports `PASS` once all six feature groups and cleanup complete.

## Gotchas

- `bdev-tm save` never walks parent directories for `btm.project.json`. Running from a nested subdirectory of a configured repository returns `CONFIG_NOT_FOUND` unless `--config <path>` is passed explicitly.
- Untracked files inside the repository (including an uncommitted `btm.project.json`) are refused by default (`PRECONDITION_FAILED`). Commit project files, add them to `.gitignore`, pass `--allow-untracked <relpath>`, or keep the config outside the repository via `--config`.
- Configuring `postgres`, `redis`, or `project_hook` fails closed with `NOT_IMPLEMENTED` (`status: "blocked"`, exit `2`) and creates no checkpoint state until those adapters are wired.
- `--state-root` must stay outside the Git repository and all configured source paths; `verify_cli.py` places save fixtures, state root, and `BTM_LOCK_DIR` inside `<run-dir>` so `<run-dir>/workspace`, `<run-dir>/env`, and the repository working tree remain unchanged.
- When `browser.redact_sensitive_storage` is `true` (the default), `browser.storage_state_path` must stay disjoint from the Git working tree, `uploads.path`, `job_queue.path`, and `sqlite.path` (`PRECONDITION_FAILED`, exit `2`) so non-browser capture domains cannot bundle unredacted browser secrets.
- `workspace.repo_root` must point to the actual Git worktree top-level directory (`PRECONDITION_FAILED`, exit `2` before creating `state_root`).
- `btm.project.json` rejects explicit `null` values (omit optional sections instead), inline credentials (including URI and protocol-relative userinfo, `password = ...`, query-string `?token=`/`&secret=`/`&sessionId=`/`&x-api-key=`/`&jwt=`/`&sid=`/`&user_password=`/`&password[]=`, path-embedded `/access_token=`, URI fragment `#access_token=`, and single- or double-percent-encoded keys), and credentials inside `--route` or `expected_route`.
- Exit-code contract: configuration, argument, and precondition refusals (`INVALID_ARGUMENT`, `CONFIG_NOT_FOUND`, `INVALID_CONFIG`, `SECRET_IN_CONFIG`, `PRECONDITION_FAILED`, `NOT_IMPLEMENTED`) exit `2`; startup reconciliation holds (`RECONCILE_NEEDS_INSPECTION`, for example corrupt/foreign/tampered engine journals or unrecoverable lock/state corruption) fail closed with exit `1` (`status: "error"`) so operators inspect state before retrying.
