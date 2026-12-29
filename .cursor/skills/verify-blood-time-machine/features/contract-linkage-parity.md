# Contract linkage and wire-grammar parity

Blood Time Machine JSON envelopes work standalone with empty `correlation_ids` while enforcing strict wire identifier grammars, canonical Time Machine prefix authority, W3C `trace_id` adoption (retiring pre-alpha `tr_`), duplicate-key rejection, explicit-`null` rejection, and cross-project reciprocal linkage with Blood DevTools (`1.0.0-rc1`) and Blood Localhost (`blood-localhost/v1`).

## Sub-features

- `standalone-zero-sibling-ids` verifies that real `bdev-tm` JSON responses (`--version --json`, `help --json`, `restore --json`, `--unknown-flag --json`) emit empty `correlation_ids: {}` with zero sibling IDs and pass strict duplicate-rejecting schema validation.
- `reciprocal-linkage-fixture` verifies the reciprocal valid fixture (`contracts/v1/fixtures/valid/reciprocal_cross_project_linkage.json`), optional `project_id`-only envelope (`valid/optional_project_id_only.json`), and opaque ID boundary fixture (`valid/opaque_id_boundaries.json`, lengths 1 and 128 plus case preservation).
- `canonical-tm-prefix-authority` verifies rejection of sibling non-canonical prefixes (`ckpt_pre_submit_01`, upstream Localhost `chk_01j9x7m0a1b2c3d4e5f6`, `scen_checkout_01`, `fork_candidate_01`, `verif_replay_01`) when passed as authoritative Time Machine IDs without silent rewriting.
- `w3c-trace-and-tr-retirement` verifies acceptance of 32-character lowercase hexadecimal W3C `trace_id` values and rejection of retired pre-alpha `tr_*` prefixes and all-zero `00000000000000000000000000000000`.
- `duplicate-key-and-explicit-null-parity` verifies rejection of duplicate JSON keys (both invalid-then-valid and valid-then-invalid key orders), rejection of non-standard JSON constants (`NaN`, `Infinity`, `-Infinity`), rejection of explicit `null` on correlation IDs, `verdict`, and trust-policy booleans (`invalid_field`), and full parity across all golden fixtures and the shared `contracts/v1/fixtures/boundary_cases.json` corpus.

## How to get to it (user POV)

- Run `bdev-tm --version --json`, `bdev-tm help --json`, `bdev-tm restore --json`, or `bdev-tm --unknown-flag --json` standalone without sibling services or sibling IDs.
- Validate any JSON envelope on stdin with `python3 scripts/validate_contracts.py --validate-envelope-stdin < <fixture.json>`.
- Run the full fixture and shared boundary corpus validator with `python3 scripts/validate_contracts.py`.

## Driving it with verify_cli.py

Preconditions:

- Launch completed in a fresh `$RUN_DIR` and `$EVIDENCE_DIR` is strictly disjoint and outside the repository.
- Doctor passed for `$RUN_DIR` at the current Git revision (`--mode doctor` exited `0`).
- Disposable workspace sentinels (`sentinel.txt` and `nested/keep.txt`) in `<run-dir>/workspace` are intact.

- **Standalone zero-sibling envelopes.** Drive real `bdev-tm` JSON commands through `verify_cli.py --mode exec --feature contract-linkage-parity --case standalone-version --expect-exit 0 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- --version --json` (and repeat for `help --json`, `restore --json` with `--expect-exit 2`, and `--unknown-flag --json` with `--expect-exit 2`). Every response passes strict duplicate-rejecting schema validation with `correlation_ids: {}` and unchanged SHA-256 fingerprints.
- **Reciprocal linkage and opaque ID boundaries.** Drive `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode drive --feature contract-linkage-parity --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"` and inspect the `reciprocal-linkage-fixture` cases in `<evidence-dir>/features/contract-linkage-parity.json`. `valid/reciprocal_cross_project_linkage.json`, `valid/optional_project_id_only.json`, and `valid/opaque_id_boundaries.json` exit `0` through `validate_contracts.py --validate-envelope-stdin` and pass strict schema validation with pinned provisional sibling refs (`blood-devtools` `1.0.0-rc1` and `blood-localhost` `blood-localhost/v1`).
- **Canonical Time Machine prefix authority.** Inspect the `canonical-tm-prefix-authority` cases in `<evidence-dir>/features/contract-linkage-parity.json`. Every non-canonical sibling sample (`ckpt_pre_submit_01`, `chk_01j9x7m0a1b2c3d4e5f6`, `scen_checkout_01`, `fork_candidate_01`, `verif_replay_01`) exits `1` from `validate_contracts.py --validate-envelope-stdin` and fails strict schema validation.
- **W3C trace adoption and `tr_` retirement.** Inspect the `w3c-trace-and-tr-retirement` cases in `<evidence-dir>/features/contract-linkage-parity.json`. Valid 32-char lowercase hex `trace_id` passes (`exit 0`), while `invalid/trace_id_retired_tr_prefix.json` and `invalid/trace_id_all_zero.json` exit `1`.
- **Duplicate-key, non-finite constant, explicit-`null`, and full shared corpus parity.** Inspect the `duplicate-key-and-explicit-null-parity` cases in `<evidence-dir>/features/contract-linkage-parity.json`. Both duplicate-key orderings (`invalid` then `valid` and `valid` then `invalid`), `invalid/explicit_null_checkpoint_id.json`, `invalid/explicit_null_verdict.json`, and `invalid/non_standard_json_{nan,infinity,neg_infinity}.json` exit `1`, while `python3 scripts/validate_contracts.py` exits `0` across all 81 fixtures and 290 shared boundary cases (including DevTools `c41acd2` `EventLink`, `CheckInvariantPayload`, multibyte Unicode character limits, SHA-256 digests, and verdict mapping).
- **Full feature proof.** After `--mode drive --feature contract-linkage-parity`, all 23 cases pass (8 positive envelopes schema-validated, 14 negative contract rejections confirmed, 1 full fixture + shared corpus parity run) with zero mutations and clean hygiene checks, and `<evidence-dir>/summary.md` reports `PASS` once all five feature groups and cleanup complete.

## Gotchas

- Standard `json.loads` silently drops earlier duplicate JSON keys and accepts non-standard `NaN`, `Infinity`, and `-Infinity` constants. Both `scripts/validate_contracts.py` and `verify_cli.py` use `validate_contracts.loads_strict_json` so duplicate keys and non-standard constants fail closed regardless of key order or nesting.
- Explicit `null` on an optional correlation ID, `verdict`, `RunScope` ID, `SiblingProviderRef.provisional`, or `CarrierTrustPolicy` boolean is invalid (`invalid_field`), whereas omitting an optional key is valid.
- Blood DevTools adopted canonical `sc_`/`cp_`/`fk_`/`vr_` prefixes in `c41acd2224af84a28bf53719d65d971dbeaad7a2` (still `provisional: true` pending GA freeze). Legacy sibling prefixes (`scen_`, `ckpt_`, `fork_`, `verif_`) and Localhost `service-snapshot-ready.json`'s `chk_01j9x7m0a1b2c3d4e5f6` remain rejected as `invalid_id` without rewriting.
- `CarrierConflict` requires at least two distinct observed `value` strings in both Blood and Python even though JSON Schema Draft 2020-12 checks only `minItems: 2`, and `DevToolsCheckInvariantPayload` `row_unchanged` passed checks require both `before_observed` and `after_observed` to be `true` with non-differing SHA-256 digests.
