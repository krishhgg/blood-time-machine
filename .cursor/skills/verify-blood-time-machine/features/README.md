# Blood Time Machine verification map

This directory is the maintained source for verifying user-facing behavior of the Blood Time Machine (`bdev-tm`) CLI. Read this index before driving `bdev-tm`, then follow the matching feature file for each behavior under test.

## Baseline preconditions

- Put Blood `0.0.23` on `PATH` (`export PATH="$HOME/.blood/bin:$PATH"`), with Clang 16+ and Python 3.9+ available.
- Choose a fresh, non-symlink `--run-dir` and a strictly disjoint fresh `--evidence-dir`, both outside the repository working tree (for example `/tmp/btm-run-<id>` and `/tmp/btm-evidence-<id>`).
- Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode launch --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"` to claim both directories atomically, build `<run-dir>/bin/bdev-tm`, and seed workspace sentinels.
- Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode doctor --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"` and require exit `0`, matching `(st_dev, st_ino)` ownership, matching Git `HEAD`, matching binary SHA-256, `0.1.0-alpha.1` / Blood `0.0.23` contract output, and zero mutations.
- Never drive a pre-existing `./bdev-tm` binary at the repository root or reuse a populated `--run-dir` or `--evidence-dir` across runs.

## Driving conventions

- Start every feature recipe from a healthy Doctor check in the owned `$RUN_DIR`.
- Run all CLI invocations through `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py` (`--mode drive` for full feature groups across all 171 cases, or `--mode exec --case <id> --expect-exit <N>` for individual commands) so every invocation runs with isolated `cwd`, `HOME`, `TMPDIR`, and `XDG_*` paths.
- Treat every argument list as literal, including flag ordering (`--json` before and after commands), `--format json` and `--format=json`, and control-character inputs.
- Exercise both human text mode and JSON mode (`--json`, `--format json`, `--format=json`) for every feature.
- Validate every JSON stdout payload independently against `contracts/v1/bdev-contract.schema.json` using strict RFC 8259 parsing (`loads_strict_json`, rejecting duplicate keys and `NaN`/`Infinity`/`-Infinity`) and explicit-`null` rejection (109 positive schema-validated envelopes across the six feature groups).
- Verify per-invocation SHA-256 content, permission, and symlink-target-hash fingerprints across `<run-dir>/workspace`, `<run-dir>/env`, and the repository working tree before and after each command.
- Run `--mode cleanup` after verification (or after any failed run). Cleanup verifies ownership, removes `$RUN_DIR`, preserves `$EVIDENCE_DIR`, and finalizes `summary.json` and `summary.md`.

## Proof and skip reporting

- Record `run_id`, `git_revision`, logical `binary_path` (`<run-dir>/bin/bdev-tm`), `binary_sha256`, exact `argv`, separate `stdout` and `stderr`, `exit_code`, `timed_out`, independent schema validation result, and before/after SHA-256 fingerprints for every driven command.
- Sanitize and scan every artifact in memory with `scripts/check_hygiene.py` rules before writing to disk so raw secrets, private paths, and forbidden filenames never touch disk.
- Bind every artifact to the same `(run_id, git_revision, binary_sha256)` tuple; `overall_passed` requires Launch, Doctor, all six feature groups, Cleanup, and hygiene to pass with zero stale or mismatched reports.
- Record the `feature_id` and `sub_feature` with every proof entry.
- Report any unreachable path with the attempted command and the unmet precondition, and record missing preconditions in that feature's `Gotchas`.
- Never report a skipped command or flag variant as verified through a different entry point.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior. It then uses exactly four H2 sections in this order.

1. `Sub-features` lists short IDs with one line for each behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with verify_cli.py` starts with `Preconditions:` and uses labeled bullets that pair each user action with an exact command and observable result.
4. `Gotchas` lists traps that can waste or invalidate a verification run.

Keep internal implementation details out of this map. Name only user entry points, literal CLI commands and flags, required state, contract fields, and observable proof.

## Features

- [CLI version, help, and JSON contracts](./cli-version-help-json.md) covers `--version`, `-V`, `version`, `--help`, `-h`, `help`, topic help (`save` and `restore`), text and JSON modes, stream separation, and schema validation (23 cases).
- [CLI malformed arguments and control-character diagnostics](./cli-malformed-arguments.md) covers unknown flags and commands, missing or conflicting values, control-character and ANSI escape sanitization, and JSON error envelopes (45 cases).
- [CLI unsupported-command non-mutation refusals](./cli-unsupported-commands.md) covers explicit `NOT_IMPLEMENTED` refusals and per-invocation non-mutation checks for all 9 remaining planned operational commands across text and all JSON flag forms (45 cases).
- [CLI save checkpoint workflow](./cli-save.md) covers argument validation, strict config discovery without parent-directory walking, inline-secret and unsupported-adapter refusals, real 5-domain checkpoint saves (Workspace, SQLite, Uploads, JobQueue, Browser) with Git commit pinning and browser secret redaction, and untracked-file policy enforcement (18 cases).
- [CLI restore checkpoint workflow](./cli-restore.md) covers argument validation, `--allow-migrations` immediate `NOT_IMPLEMENTED` refusal, target/dest confinement refusals, real 5-domain disposable restores across `--current-code`, `--original-code` with `--dest`, and hardened `--revision` (`refs/replace` + sparse-checkout resistance), `0600` secret-free `bindings.json`, central fork registry persistence, schema drift refusal (`SCHEMA_DRIFT`), data probes, and browser validation (17 cases).
- [Contract linkage and wire-grammar parity](./contract-linkage-parity.md) covers standalone zero-sibling envelopes, the reciprocal cross-project linkage fixture (`blood-devtools` `1.0.0-rc1` at `c41acd2` + `blood-localhost/v1`), canonical Time Machine prefix authority, W3C `trace_id` adoption and `tr_` retirement, and duplicate-key, non-standard JSON constant, and explicit-`null` parity across all golden fixtures and the shared boundary corpus (23 cases).
