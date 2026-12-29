# CLI version, help, and JSON contracts

Version and help commands let a user inspect the installed `bdev-tm` binary version, Blood toolchain version, contract version, and command list in either human-readable text or schema-valid `blood-suite/v1` JSON without modifying files.

## Sub-features

- `version-text` prints the binary name, CLI version (`0.1.0-alpha.1`), contract (`blood-suite/v1 1.0.0`), and Blood toolchain (`0.0.23`) on stdout with empty stderr and exit code `0`.
- `version-json` emits a schema-valid `blood-suite/v1` `version` JSON envelope (`status: "ok"`, `ok: true`) on stdout across `--json`, `--format json`, and `--format=json` flag orders with empty stderr and exit code `0`.
- `help-text` prints usage, all 13 commands, and output options on stdout for bare invocation, general help, and per-command topic help with empty stderr and exit code `0`.
- `help-json` emits a schema-valid `blood-suite/v1` `help` JSON envelope (`status: "ok"`, `ok: true`) listing all 13 commands and their `implemented` flags on stdout with empty stderr and exit code `0`.

## How to get to it (user POV)

- Run `bdev-tm --version`, `bdev-tm -V`, or `bdev-tm version` for text version output.
- Combine any version invocation with `--json`, `--format json`, or `--format=json` in any position for JSON version output.
- Run `bdev-tm` with no arguments, `bdev-tm --help`, `bdev-tm -h`, `bdev-tm help`, `bdev-tm help <command>`, or `bdev-tm <command> --help` for text help output.
- Combine any help invocation with `--json`, `--format json`, or `--format=json` for JSON help output.

## Driving it with verify_cli.py

Preconditions:

- Launch completed in a fresh `$RUN_DIR` and `$EVIDENCE_DIR` is strictly disjoint and outside the repository.
- Doctor passed for `$RUN_DIR` at the current Git revision (`--mode doctor` exited `0`).
- Disposable workspace sentinels in `<run-dir>/workspace` are intact.

- **Version text.** Query human-readable version output. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-version-help-json --case version-text --expect-exit 0 --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- --version` (and repeat with `-V` and `version`). Exit code is `0`, stderr is empty, stdout includes `bdev-tm 0.1.0-alpha.1 (contract blood-suite/v1 1.0.0, blood 0.0.23)`, and before/after SHA-256 fingerprints match.
- **Version JSON.** Query machine-readable version output. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-version-help-json --case version-json --expect-exit 0 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- --version --json` (and repeat with `--json --version`, `version --json`, `-V --format json`, and `--format=json version`). Exit code is `0`, stderr is empty, stdout validates against `contracts/v1/bdev-contract.schema.json` with `command: "version"`, `status: "ok"`, `ok: true`, and `data` matching `bdev-tm`, `0.1.0-alpha.1`, and `0.0.23`.
- **Help text.** Inspect general and topic usage in text mode. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-version-help-json --case help-text --expect-exit 0 --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- --help`, `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-version-help-json --case help-topic-save --expect-exit 0 --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- save --help`, and `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-version-help-json --case help-topic-restore --expect-exit 0 --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- restore --help`. Exit code is `0`, stderr is empty, general help lists all 13 commands and `--json`, and topic help prints `Command: save` or `Command: restore`.
- **Help JSON.** Inspect usage in JSON mode. Run `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode exec --feature cli-version-help-json --case help-json --expect-exit 0 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- help --json`. Exit code is `0`, stderr is empty, stdout validates against `contracts/v1/bdev-contract.schema.json` with `command: "help"`, `status: "ok"`, `ok: true`, `version`, `help`, `save`, and `restore` marked `implemented: true`, and all 9 remaining operational commands marked `implemented: false`.
- **Full feature proof.** Run the full mapped suite for this feature group: `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode drive --feature cli-version-help-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"`. All 23 cases pass (12 JSON envelopes schema-validated), `<evidence-dir>/features/cli-version-help-json.json` records `"passed": true` with every invocation and fingerprint, and `<evidence-dir>/summary.md` reports `PASS` once all six feature groups and cleanup complete.

## Gotchas

- Running `bdev-tm` with no arguments prints general help and exits `0` rather than returning an error.
- Topic help (`bdev-tm save --help` or `bdev-tm help save`) prints topic-specific text in human mode, whereas JSON mode emits the full `help` command catalog.
- Checking `json.loads` alone is insufficient proof. Every JSON response must pass duplicate-key-rejecting parsing (`validate_contracts.loads_strict_json`), explicit-`null` checks, and `contracts/v1/bdev-contract.schema.json` validation, and standalone responses emit `correlation_ids: {}` with zero sibling IDs.
- Never invoke `./bdev-tm` at the repository root. Always run against `<run-dir>/bin/bdev-tm` through `verify_cli.py`.
