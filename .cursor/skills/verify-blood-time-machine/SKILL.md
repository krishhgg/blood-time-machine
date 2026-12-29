---
name: verify-blood-time-machine
description: "End-to-end verification skill for the Blood Time Machine (bdev-tm) CLI. Use when verifying bdev-tm version, help, save checkpoint capture, restore disposable forks and bindings, blood-suite/v1 JSON contract output, malformed-argument diagnostics, or non-mutating command refusals against a real compiled binary, and whenever a PR adds, changes, or removes a user-facing CLI feature."
---

# Verify Blood Time Machine

This skill drives the real compiled `bdev-tm` CLI binary inside an isolated temporary directory and captures sanitized proof outside the cleanup scope. Read [features/README.md](features/README.md) before driving features, and run every step from the repository root with Blood `0.0.23` (`export PATH="$HOME/.blood/bin:$PATH"`), Clang 16+, and Python 3.9+.

Do not share a `--run-dir` or `--evidence-dir` across runs, and do not build or invoke `./bdev-tm` at the repository root during verification. Both `--run-dir` and `--evidence-dir` must be non-symlink paths outside the repository working tree, strictly disjoint from each other, and fresh (missing or empty) on launch so cleanup removes only scratch state claimed by this run without clobbering developer files or prior proof.

## Launch

`bdev-tm` is a short-lived CLI with no background server. Launch atomically claims a fresh `--run-dir` (refusing any non-empty directory, even one with an existing marker, and refusing symlinks via `O_NOFOLLOW` and `O_CREAT | O_EXCL`), binds `.btm-verify-run.json` to a unique `run_id` and exact `(st_dev, st_ino)` directory identity, atomically claims a fresh `--evidence-dir` with `.btm-verify-evidence.json`, seeds workspace sentinels, builds the binary with `blood build bdev.main -o <run-dir>/bin/bdev-tm`, verifies full working-tree SHA-256 content/mode/symlink-target-hash invariance (plus any repo-root `./bdev-tm` binary), and writes sanitized `launch.json`. If `blood build` fails, standalone Launch cleans up its claimed partial `<run-dir>` and writes sanitized failure evidence before exiting non-zero.

Pick a unique run directory and a disjoint evidence directory outside the repository:

```sh
export PATH="$HOME/.blood/bin:$PATH"
RUN_ID="btm-$(date -u +%Y%m%dT%H%M%SZ)-$$"
RUN_DIR="/tmp/${RUN_ID}-run"
EVIDENCE_DIR="/tmp/${RUN_ID}-evidence"

.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode launch \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR"
```

Launch is ready when the command prints `OK [launch:<run_id>]: built <run-dir>/bin/bdev-tm ...; repo root untouched`, exits `0`, and creates `<evidence-dir>/launch.json`. To tear down after launch or after any failed step, run the Cleanup command below.

## Doctor

Doctor is a strictly read-only check that answers whether the built instance in `$RUN_DIR` is worth driving. It opens `$RUN_DIR` with `O_NOFOLLOW`, verifies `(st_dev, st_ino)` and `run_id` ownership against `.btm-verify-run.json` and `.btm-verify-evidence.json`, confirms the recorded Git revision matches current `HEAD`, confirms `<run-dir>/bin/bdev-tm` exists, is not a symlink, is executable, and matches its launch SHA-256, checks that all isolated workspace and environment directories exist, runs `<run-dir>/bin/bdev-tm --version --json` inside `<run-dir>/workspace` with isolated `HOME`, `TMPDIR`, and `XDG_*` variables, validates the JSON envelope against `contracts/v1/bdev-contract.schema.json`, checks expected `0.1.0-alpha.1` and Blood `0.0.23` values, verifies zero mutations by SHA-256 fingerprinting, and writes `<evidence-dir>/doctor.json`.

```sh
.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode doctor \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR"
```

Run Doctor before the first Drive step and again whenever any invocation behaves unexpectedly. If Doctor fails because `HEAD` moved or the binary drifted, clean up `$RUN_DIR` and re-run Launch with a fresh `--evidence-dir`.

## Drive

Drive executes the real compiled binary in `<run-dir>/bin/bdev-tm` and contract parity validators against all 171 mapped cases across the six feature groups in [features/README.md](features/README.md) (148 CLI cases + 23 contract linkage parity cases; 109 positive JSON envelopes strictly schema-validated with duplicate-key, non-standard JSON constant, and explicit-`null` rejection). Each invocation runs with `cwd` set to `<run-dir>/workspace` (or the isolated `<run-dir>/save-fixtures` / `<run-dir>/restore-fixtures` project for `cli-save` / `cli-restore`, keeping `<run-dir>/workspace`, `<run-dir>/env`, and the repository working tree untouched) and clean isolated `HOME`, `TMPDIR`, `TMP`, `TEMP`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, and `XDG_CACHE_HOME` inside `<run-dir>/env/`. Before and after every invocation (including after subprocess timeouts), the driver computes SHA-256 fingerprints of every file path, permission mode, raw byte payload, and symlink target hash in `<run-dir>/workspace`, `<run-dir>/env/`, and the repository working tree (excluding only `.git/`, `.blood/`, `__pycache__/`, `node_modules/`, `.pnpm-store/`, top-level `target/`, `build/`, `dist/`, `out/`, `*.k2`, and `*.pyc`, while covering all tracked, modified, and untracked files plus repo-root `./bdev-tm`).

Drive all six mapped feature groups in both human text and `--json` / `--format json` modes plus contract linkage parity:

```sh
.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode drive \
  --feature all \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR"
```

To drive a single feature file from [features/README.md](features/README.md), pass one of `cli-version-help-json`, `cli-malformed-arguments`, `cli-unsupported-commands`, `cli-save`, `cli-restore`, or `contract-linkage-parity` to `--feature`:

```sh
.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode drive \
  --feature cli-version-help-json \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR"
```

To drive one literal CLI invocation from a feature recipe with `HEAD` verification, isolation, fingerprinting, and sanitized proof capture, use `--mode exec` with a single-component `--case` matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and explicit `--expect-exit` (plus `--expect-json` for contract-checked JSON output):

```sh
.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode exec \
  --feature cli-version-help-json \
  --case version-json-check \
  --expect-exit 0 \
  --expect-json \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR" \
  -- --version --json
```

To run the full lifecycle (Launch, Doctor, Drive all 171 cases across all six feature groups, and automatic `try/finally` Cleanup on both success and failure) in one command:

```sh
.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode all \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR"
```

## Evidence

Proof artifacts are written only inside owned `$EVIDENCE_DIR` via `dir_fd` + `O_NOFOLLOW` atomic writes, outside `$RUN_DIR` and outside the Git working tree. Never commit verification evidence into Git.

Every run binds all artifacts to the same `(run_id, git_revision, binary_sha256)` tuple:

- `launch.json`: `run_id`, Git revision, Blood toolchain version, logical binary path (`<run-dir>/bin/bdev-tm`), binary SHA-256, and working-tree invariance digest.
- `doctor.json`: read-only readiness probe, expected version check, schema validation result, and before/after fingerprints.
- `features/<feature-id>.json`: one entry per CLI invocation recording `case_id`, `feature_id`, `sub_feature`, `run_id`, `git_revision`, logical `binary_path`, `binary_sha256`, exact `argv`, separate `stdout` and `stderr`, raw byte lengths, `exit_code`, `timed_out`, independent schema validation outcome against `contracts/v1/bdev-contract.schema.json`, and before/after SHA-256 content fingerprints.
- `exec/<case-id>.json`: per-command proof produced by `--mode exec` (with `expected_exit_code`, `exit_code`, `timed_out`, schema check, and fingerprints).
- `cleanup.json`: confirmation that `<run-dir>` was removed and `<evidence-dir>` survived.
- `summary.json` and `summary.md`: aggregate pass/fail counts, schema counts, non-mutation counts, stale/mismatched report checks, pre-write hygiene block counts, and hygiene audit. `overall_passed` is `true` only when Launch, Doctor, all six feature groups, all exec records, Cleanup, and hygiene pass for the same `(run_id, git_revision, binary_sha256)` with zero stale/mismatched reports and zero run-bound `hygiene-block.json` entries.

Proof standards:

- Drive the real compiled binary through real CLI arguments, not unit-test doubles or internal functions.
- Capture both the command (`argv`) and the observable result (separate `stdout`, `stderr`, `exit_code`, schema validation, and before/after SHA-256 content fingerprints).
- Verify side effects directly on disk rather than trusting command labels or refusal text.
- Sanitize and scan every individual raw string leaf (including embedded browser-storage JSON and credential-style arguments) AND the complete serialized artifact in memory with `scripts/check_hygiene.py` rules before writing a single byte to disk. If an artifact contains a raw leak or forbidden filename, the pre-write gate blocks persistence of the raw bytes, appends a run-bound entry to `hygiene-block.json` (which forces `overall_passed: false` through cleanup), and writes only a minimal redacted failure record.

## Cleanup

Cleanup deletes `$RUN_DIR` (the compiled binary, disposable workspace, and isolated environment directories) and leaves `$EVIDENCE_DIR` intact. Before deleting `$RUN_DIR`, the helper validates `.btm-verify-evidence.json` and `.btm-verify-run.json` without following symlinks and confirms both share the exact same `run_id` and `(st_dev, st_ino)` directory identity. If `$RUN_DIR` does not exist, cleanup succeeds idempotently only when a matching passing `cleanup.json` for that `run_id` already exists in `$EVIDENCE_DIR`.

Run manual cleanup after step-by-step verification or after any failed attempt:

```sh
.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode cleanup \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR"
```

Confirm after cleanup that `$RUN_DIR` is gone, proof files still exist under `$EVIDENCE_DIR`, and the repository working tree is clean:

```sh
test ! -e "$RUN_DIR"
test -f "$EVIDENCE_DIR/summary.md" && test -f "$EVIDENCE_DIR/cleanup.json"
git status --short
```

When invoked with `--mode all`, `verify_cli.py` wraps Launch, Doctor, and Drive in `try/finally` and deletes `$RUN_DIR` only if that invocation actually claimed it. Standalone `--mode launch` also cleans up its claimed partial `$RUN_DIR` on build failure. Run `test_cleanup_on_failure.py` (under Helpers) whenever changing cleanup, hygiene, or isolation logic.

## Helpers

All verification helpers live under `.cursor/skills/verify-blood-time-machine/helpers/`, use Python 3.9+ standard library only, disable bytecode writes (`sys.dont_write_bytecode = True`), and are executable (`chmod +x`).

1. `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py`

   Primary isolated verification driver supporting `--mode launch|doctor|drive|exec|cleanup|all`:

   ```sh
   # Step-by-step lifecycle
   .cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode launch --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"
   .cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode doctor --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"
   .cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode drive --feature all --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"
   .cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode cleanup --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"

   # Single-command isolated invocation with explicit expected exit code
   .cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-unsupported-commands --case undo-json --expect-exit 2 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- undo --json

   # Full lifecycle with automatic try/finally cleanup (optional --sentinel-file <path>, --timeout-sec <sec>)
   .cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode all --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"

   # Deterministic failure-path cleanup check (exits 1, cleans up $RUN_DIR, preserves $EVIDENCE_DIR)
   .cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode all --simulate-drive-failure --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"
   ```

2. `.cursor/skills/verify-blood-time-machine/helpers/test_cleanup_on_failure.py`

   Executable self-test (also wired into `.github/workflows/ci.yml`) proving workspace and dirty/untracked git working-tree fingerprinting, normal and simulated-failure cleanup, standalone launch-failure cleanup, atomic ownership, run/evidence pairing and symlink guards, `--case` escape refusal, pre-write leaf/credential/browser-storage hygiene blocking, run-bound `hygiene-block.json` summary failure through cleanup, stale-report/cleanup/HEAD-drift binding, and timeout fingerprint preservation:

   ```sh
   .cursor/skills/verify-blood-time-machine/helpers/test_cleanup_on_failure.py
   ```

To keep this skill and its feature map aligned as new commands land, run `/maintain-verification-skill` and update [features/README.md](features/README.md) and the affected feature files in the same PR as any user-facing CLI change.
