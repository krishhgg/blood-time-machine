---
name: verify-blood-time-machine
description: "End-to-end verification skill for the Blood Time Machine (bdev-tm) CLI. Use when verifying bdev-tm version, help, blood-suite/v1 JSON contract output, malformed-argument diagnostics, or non-mutating command refusals against a real compiled binary, and whenever a PR adds, changes, or removes a user-facing CLI feature."
---

# Verify Blood Time Machine

This skill drives the real compiled `bdev-tm` CLI binary inside an isolated temporary directory and captures sanitized proof outside the cleanup scope. Read [features/README.md](features/README.md) before driving features, and run every step from the repository root with Blood `0.0.23` (`export PATH="$HOME/.blood/bin:$PATH"`), Clang 16+, and Python 3.9+.

Do not share a `--run-dir` across concurrent verification runs, and do not build or invoke `./bdev-tm` at the repository root during verification. Both `--run-dir` and `--evidence-dir` must live outside the repository working tree and remain strictly disjoint so cleanup removes scratch state without deleting proof artifacts or touching developer files.

## Launch

`bdev-tm` is a short-lived CLI with no background server. Launch creates an owned disposable run directory (`<run-dir>/bin`, `<run-dir>/workspace`, `<run-dir>/env/*`), seeds workspace sentinel files, builds the real binary with `blood build bdev.main -o <run-dir>/bin/bdev-tm`, verifies that the repository working tree and any pre-existing `./bdev-tm` binary at the repository root remain untouched, records the `.btm-verify-run.json` ownership marker, and writes sanitized launch metadata to `<evidence-dir>/launch.json`.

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

Launch is ready when the command prints `OK [launch]: built <run-dir>/bin/bdev-tm ...; repo root untouched`, exits `0`, and creates `<evidence-dir>/launch.json`. To tear down after launch or after any failed step, run the Cleanup command below.

## Doctor

Doctor is a strictly read-only check that answers whether the built instance in `$RUN_DIR` is worth driving. It checks the `.btm-verify-run.json` ownership marker, confirms the binary's recorded Git revision matches current `HEAD`, confirms `<run-dir>/bin/bdev-tm` exists, is executable, and matches its launch SHA-256, checks that all isolated workspace and environment directories exist, runs `<run-dir>/bin/bdev-tm --version --json` inside `<run-dir>/workspace` with isolated `HOME`, `TMPDIR`, and `XDG_*` variables, validates the JSON envelope against `contracts/v1/bdev-contract.schema.json`, checks that expected `0.1.0-alpha.1` and Blood `0.0.23` values match, verifies zero filesystem mutations by SHA-256 fingerprinting, and writes `<evidence-dir>/doctor.json`.

```sh
.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode doctor \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR"
```

Run Doctor before the first Drive step and again whenever any invocation behaves unexpectedly. If Doctor fails because `HEAD` moved or the binary drifted, clean up `$RUN_DIR` and re-run Launch.

## Drive

Drive executes the real compiled binary in `<run-dir>/bin/bdev-tm` against every mapped feature group in [features/README.md](features/README.md). Each invocation runs with `cwd` set to `<run-dir>/workspace` and clean isolated `HOME`, `TMPDIR`, `TMP`, `TEMP`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, and `XDG_CACHE_HOME` inside `<run-dir>/env/`. Before and after every single invocation, the driver computes SHA-256 fingerprints covering every file path, permission mode, and raw byte payload in `<run-dir>/workspace` and `<run-dir>/env/`, plus the repository `git status` and any repo-root `./bdev-tm` binary.

Drive all three mapped CLI feature groups in both human text and `--json` / `--format json` modes:

```sh
.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode drive \
  --feature all \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR"
```

To drive a single feature file from [features/README.md](features/README.md), pass one of `cli-version-help-json`, `cli-malformed-arguments`, or `cli-unsupported-commands` to `--feature`:

```sh
.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode drive \
  --feature cli-version-help-json \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR"
```

To drive one literal CLI invocation from a feature recipe with the same isolation, fingerprinting, and sanitized proof capture, use `--mode exec` (pass `--expect-json` when stdout must validate against `contracts/v1/bdev-contract.schema.json`):

```sh
.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode exec \
  --feature cli-version-help-json \
  --case version-json-check \
  --expect-json \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR" \
  -- --version --json
```

To run the full lifecycle (Launch, Doctor, Drive all features, and automatic `try/finally` Cleanup on both success and failure) in one command:

```sh
.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py \
  --mode all \
  --run-dir "$RUN_DIR" \
  --evidence-dir "$EVIDENCE_DIR"
```

## Evidence

Proof artifacts are written only to `$EVIDENCE_DIR`, outside `$RUN_DIR` and outside the Git working tree. Never commit verification evidence into Git.

Every run records:

- `launch.json`: Git revision, Blood toolchain version, logical binary path (`<run-dir>/bin/bdev-tm`), binary SHA-256, and repository invariance check.
- `doctor.json`: read-only readiness probe, expected version check, schema validation result, and before/after fingerprints.
- `features/<feature-id>.json`: one entry per CLI invocation recording `case_id`, `feature_id`, `sub_feature`, `git_revision`, logical `binary_path`, `binary_sha256`, exact `argv`, separate `stdout` and `stderr`, raw byte lengths, `exit_code`, independent schema validation outcome against `contracts/v1/bdev-contract.schema.json`, and before/after SHA-256 content fingerprints for workspace, isolated env, and repo guard.
- `ad-hoc/<case-id>.json`: per-command proof produced by `--mode exec`.
- `cleanup.json`: confirmation that `<run-dir>` was removed and `<evidence-dir>` survived.
- `summary.json` and `summary.md`: aggregate pass/fail counts, schema validation counts, non-mutation counts, and hygiene scan outcome.

Proof standards:

- Drive the real compiled binary through real CLI arguments, not unit-test doubles or internal functions.
- Capture both the command (`argv`) and the observable result (separate `stdout`, `stderr`, `exit_code`, schema validation, and before/after SHA-256 content fingerprints).
- Verify side effects directly on disk rather than trusting command labels or refusal text.
- Sanitize all local filesystem paths to logical labels (`<run-dir>`, `<evidence-dir>`, `<repo-root>`, `<home>`) and scan every file in `$EVIDENCE_DIR` with `scripts/check_hygiene.py` rules so evidence contains zero private paths or secrets.

## Cleanup

Cleanup deletes `$RUN_DIR` (the compiled binary, disposable workspace, and isolated environment directories) and leaves `$EVIDENCE_DIR` intact. Before deleting `$RUN_DIR`, the helper verifies that `$RUN_DIR/.btm-verify-run.json` exists and matches the run ownership marker, refusing to delete unowned directories.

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

When invoked with `--mode all`, `verify_cli.py` wraps Launch, Doctor, and Drive in `try/finally` so Cleanup runs automatically on both success and failure. Run `test_cleanup_on_failure.py` (under Helpers) whenever changing cleanup or isolation logic to re-prove failure-path cleanup, ownership checks, boundary refusals, and fingerprint sensitivity.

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

   # Single-command isolated invocation
   .cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-unsupported-commands --case save-json --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- save --json

   # Full lifecycle with automatic try/finally cleanup (optional --sentinel-file <path>)
   .cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode all --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"

   # Deterministic failure-path cleanup check (exits 1, cleans up $RUN_DIR, preserves $EVIDENCE_DIR)
   .cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode all --simulate-drive-failure --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"
   ```

2. `.cursor/skills/verify-blood-time-machine/helpers/test_cleanup_on_failure.py`

   Self-test proving equal-length byte and permission fingerprint sensitivity, normal cleanup, simulated-failure cleanup (`try/finally`), evidence survival and hygiene, disjoint and out-of-repo boundary refusals, ownership-marker refusal, and repository/sentinel invariance:

   ```sh
   .cursor/skills/verify-blood-time-machine/helpers/test_cleanup_on_failure.py
   ```

To keep this skill and its feature map aligned as new commands land, run `/maintain-verification-skill` and update [features/README.md](features/README.md) and the affected feature files in the same PR as any user-facing CLI change.
