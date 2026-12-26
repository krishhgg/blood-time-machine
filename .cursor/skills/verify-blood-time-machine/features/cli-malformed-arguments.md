# CLI malformed arguments and control-character diagnostics

Argument validation rejects unknown flags, unknown commands, missing or invalid option values, conflicting flags, and control-character or ANSI escape inputs with exit code `2`, clean escaped diagnostics, strict stream separation, and zero filesystem changes.

## Sub-features

- `unknown-flags-and-commands` rejects unrecognized options (`--unknown-flag`, `-x`, `save --unknown-flag`), unknown commands (`unknown-cmd`), unknown help topics (`help nonexistent`), and unexpected trailing arguments (`version extra`) with `INVALID_ARGUMENT` and exit code `2`.
- `missing-and-invalid-values` rejects missing `--format` values (`--format`, `--format --json`), empty or unsupported format values (`--format=xml`, `--format=`), and conflicting flag pairs (`--json --format text`, `--version --help`, `--version save`) with `INVALID_ARGUMENT` and exit code `2`.
- `control-char-sanitization` escapes `\n`, `\t`, `\r`, ANSI ESC (`\x1b`), and DEL (`\x7f`) bytes in malformed arguments so text stderr never leaks raw control or ANSI bytes and JSON stdout stays valid against `contracts/v1/bdev-contract.schema.json`.
- `json-stream-isolation` writes JSON `INVALID_ARGUMENT` error envelopes (`status: "error"`, `ok: false`) exclusively to stdout with empty stderr, and writes text diagnostics exclusively to stderr with empty stdout.

## How to get to it (user POV)

- Run `bdev-tm` with an unknown flag or unknown command, with or without `--json` or `--format json`.
- Run `bdev-tm --format` without a value, `bdev-tm --format=xml`, `bdev-tm --json --format text`, `bdev-tm --version --help`, or `bdev-tm --version save`.
- Pass an argument containing `\n`, `\t`, `\r`, `\x1b[31m`, or `\x7f` in either text mode or `--json` mode.

## Driving it with verify_cli.py

Preconditions:

- Launch completed in a fresh `$RUN_DIR` and `$EVIDENCE_DIR` is strictly disjoint and outside the repository.
- Doctor passed for `$RUN_DIR` at the current Git revision (`--mode doctor` exited `0`).
- Disposable workspace sentinels in `<run-dir>/workspace` are intact.

- **Unknown flag in text mode.** Pass an unsupported option. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-malformed-arguments --case unknown-flag-text --expect-exit 2 --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- --unknown-flag`. Exit code is `2`, stdout is empty, stderr contains `INVALID_ARGUMENT` and `Run 'bdev-tm --help' for usage.`, and fingerprints remain unchanged.
- **Unknown flag in JSON mode.** Pass an unsupported option with `--json`. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-malformed-arguments --case unknown-flag-json --expect-exit 2 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- --unknown-flag --json`. Exit code is `2`, stderr is empty, and stdout validates against `contracts/v1/bdev-contract.schema.json` with `status: "error"`, `ok: false`, and `errors[0].code: "INVALID_ARGUMENT"`.
- **Missing and conflicting values.** Pass missing `--format` values and conflicting format flags. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-malformed-arguments --case missing-format-json --expect-exit 2 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- --format --json` and `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-malformed-arguments --case conflict-format-json --expect-exit 2 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- --json --format text`. Both exit `2` with empty stderr and schema-valid JSON `INVALID_ARGUMENT` envelopes on stdout.
- **Control characters and ANSI escapes.** Pass raw `\n`, `\t`, `\r`, `\x1b[31m`, and `\x7f` arguments in both text and `--json` modes through the feature driver: `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode drive --feature cli-malformed-arguments --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"`. Text mode exits `2` with empty stdout, exactly two stderr lines, zero raw `\x1b`, `\r`, `\t`, or `\x7f` bytes, and escaped tokens (`\n`, `\t`, `\r`, `\x1b`, `\x7f`). JSON mode exits `2` with empty stderr and schema-valid `INVALID_ARGUMENT` envelopes whose `errors[0].message` contains zero raw control bytes.
- **Full feature proof.** Inspect `<evidence-dir>/features/cli-malformed-arguments.json` after `--mode drive --feature cli-malformed-arguments`. All 45 cases pass (27 JSON envelopes schema-validated) with zero mutations and clean hygiene checks, and `<evidence-dir>/summary.md` reports `PASS` once all three feature groups and cleanup complete.

## Gotchas

- `--json --format text` emits its `INVALID_ARGUMENT` diagnostic as JSON on stdout (not text on stderr) because `--json` was requested.
- Passing `--format --json` treats `--json` as a separate flag rather than the value of `--format`, reports the missing value error, and still honors `--json` for envelope formatting.
- Reading stderr with universal-newline text mode can mask `\r` bytes; `verify_cli.py` captures raw bytes before decoding to verify no raw `\x1b`, `\r`, `\t`, or `\x7f` bytes leak.
- Exit code `2` alone does not distinguish malformed input (`status: "error"`, `INVALID_ARGUMENT`) from planned-command refusal (`status: "blocked"`, `NOT_IMPLEMENTED`). Always check both `status` and `errors[0].code`.
