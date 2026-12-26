# Blood Time Machine verification map

This directory is the maintained source for verifying user-facing behavior of the Blood Time Machine (`bdev-tm`) CLI. Read this index before driving `bdev-tm`, then follow the matching feature file for each behavior under test.

## Baseline preconditions

- Put Blood `0.0.23` on `PATH` (`export PATH="$HOME/.blood/bin:$PATH"`), with Clang 16+ and Python 3.9+ available.
- Choose a unique disposable `--run-dir` and a strictly disjoint `--evidence-dir`, both outside the repository working tree (for example `/tmp/btm-run-<id>` and `/tmp/btm-evidence-<id>`).
- Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode launch --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"` to build `<run-dir>/bin/bdev-tm` and seed the disposable workspace sentinels.
- Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode doctor --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"` and require exit `0`, matching Git revision, matching binary SHA-256, `0.1.0-alpha.1` / Blood `0.0.23` contract output, and zero mutations.
- Never drive a pre-existing `./bdev-tm` binary at the repository root or share a `--run-dir` between concurrent runs.

## Driving conventions

- Start every feature recipe from a healthy Doctor check in the owned `$RUN_DIR`.
- Run all CLI invocations through `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py` (`--mode drive` for full feature groups or `--mode exec` for individual commands) so every invocation runs with isolated `cwd`, `HOME`, `TMPDIR`, and `XDG_*` paths.
- Treat every argument list as literal, including flag ordering (`--json` before and after commands), `--format json` / `--format=json`, and control-character inputs.
- Exercise both human text mode and JSON mode (`--json` / `--format json`) for every feature.
- Validate every JSON stdout payload independently against `contracts/v1/bdev-contract.schema.json`.
- Verify per-invocation SHA-256 content fingerprints (paths, permissions, and file bytes) across `<run-dir>/workspace`, `<run-dir>/env`, and the repository guard before and after each command.
- Run `--mode cleanup` after verification (or after any failed run). Cleanup removes `$RUN_DIR` and preserves `$EVIDENCE_DIR`.

## Proof and skip reporting

- Record the exact `argv`, separate `stdout` and `stderr`, `exit_code`, independent schema validation result, before/after SHA-256 fingerprints, Git revision, logical binary path (`<run-dir>/bin/bdev-tm`), and binary SHA-256 for every driven command.
- Keep all evidence sanitized (no local home directories, private addresses, or credentials) and verified by `scripts/check_hygiene.py` rules.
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

- [CLI version, help, and JSON contracts](./cli-version-help-json.md) covers `--version`, `-V`, `version`, `--help`, `-h`, `help`, topic help, text and JSON modes, stream separation, and schema validation.
- [CLI malformed arguments and control-character diagnostics](./cli-malformed-arguments.md) covers unknown flags and commands, missing or conflicting values, control-character and ANSI escape sanitization, and JSON error envelopes.
- [CLI unsupported-command non-mutation refusals](./cli-unsupported-commands.md) covers explicit `NOT_IMPLEMENTED` refusals and per-invocation non-mutation checks for all 11 planned operational commands.
