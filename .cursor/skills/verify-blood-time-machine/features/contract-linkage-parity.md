# Contract linkage and wire-grammar parity

Blood Time Machine JSON envelopes work standalone with empty `correlation_ids` while enforcing strict wire identifier grammars, canonical Time Machine prefix authority, W3C `trace_id` adoption (retiring pre-alpha `tr_`), duplicate-key rejection, explicit-`null` rejection, and cross-project reciprocal linkage with Blood DevTools (`1.0.0-rc1`) and Blood Localhost (`blood-localhost/v1`).

## Sub-features

- `standalone-zero-sibling-ids` verifies that real `bdev-tm` JSON responses (`--version --json`, `help --json`, `save --json`, `--unknown-flag --json`) emit empty `correlation_ids: {}` with zero sibling IDs and pass strict duplicate-rejecting schema validation.
- `reciprocal-linkage-fixture` verifies the reciprocal valid fixture (`contracts/v1/fixtures/valid/reciprocal_cross_project_linkage.json`), optional `project_id`-only envelope (`valid/optional_project_id_only.json`), and opaque ID boundary fixture (`valid/opaque_id_boundaries.json`, lengths 1 and 128 plus case preservation).
- `canonical-tm-prefix-authority` verifies rejection of sibling non-canonical prefixes (`ckpt_pre_submit_01`, upstream Localhost `chk_01j9x7m0a1b2c3d4e5f6`, `scen_checkout_01`, `fork_candidate_01`, `verif_replay_01`) when passed as authoritative Time Machine IDs without silent rewriting.
- `w3c-trace-and-tr-retirement` verifies acceptance of 32-character lowercase hexadecimal W3C `trace_id` values and rejection of retired pre-alpha `tr_*` prefixes and all-zero `00000000000000000000000000000000`.
- `duplicate-key-and-explicit-null-parity` verifies rejection of duplicate JSON keys (both invalid-then-valid and valid-then-invalid key orders), rejection of explicit `null` on correlation IDs and `verdict`, and full parity across all golden fixtures and the shared `contracts/v1/fixtures/boundary_cases.json` corpus.

## How to get to it (user POV)

- Run `bdev-tm --version --json`, `bdev-tm help --json`, `bdev-tm save --json`, or `bdev-tm --unknown-flag --json` standalone without sibling services or sibling IDs.
- Validate any JSON envelope on stdin with `python3 scripts/validate_contracts.py --validate-envelope-stdin < <fixture.json>`.
- Run the full fixture and shared boundary corpus validator with `python3 scripts/validate_contracts.py`.

## Driving it with verify_cli.py

Preconditions:

- Launch completed in a fresh `$RUN_DIR` and `$EVIDENCE_DIR` is strictly disjoint and outside the repository.
- Doctor passed for `$RUN_DIR` at the current Git revision (`--mode doctor` exited `0`).
- Disposable workspace sentinels (`sentinel.txt` and `nested/keep.txt`) in `<run-dir>/workspace` are intact.

- **Standalone zero-sibling envelopes.** Drive real `bdev-tm` JSON commands through `verify_cli.py --mode exec --feature contract-linkage-parity --case standalone-version --expect-exit 0 --expect-json --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR" -- --version --json` (and repeat for `help --json`, `save --json` with `--expect-exit 2`, and `--unknown-flag --json` with `--expect-exit 2`). Every response passes strict duplicate-rejecting schema validation with `correlation_ids: {}` and unchanged SHA-256 fingerprints.
- **Reciprocal linkage and opaque ID boundaries.** Drive `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py --mode drive --feature contract-linkage-parity --run-dir "$RUN_DIR" --evidence-dir "$EVIDENCE_DIR"` and inspect the `reciprocal-linkage-fixture` cases in `<evidence-dir>/features/contract-linkage-parity.json`. `valid/reciprocal_cross_project_linkage.json`, `valid/optional_project_id_only.json`, and `valid/opaque_id_boundaries.json` exit `0` through `validate_contracts.py --validate-envelope-stdin` and pass strict schema validation with pinned provisional sibling refs (`blood-devtools` `1.0.0-rc1` and `blood-localhost` `blood-localhost/v1`).
- **Canonical Time Machine prefix authority.** Inspect the `canonical-tm-prefix-authority` cases in `<evidence-dir>/features/contract-linkage-parity.json`. Every non-canonical sibling sample (`ckpt_pre_submit_01`, `chk_01j9x7m0a1b2c3d4e5f6`, `scen_checkout_01`, `fork_candidate_01`, `verif_replay_01`) exits `1` from `validate_contracts.py --validate-envelope-stdin` and fails strict schema validation.
- **W3C trace adoption and `tr_` retirement.** Inspect the `w3c-trace-and-tr-retirement` cases in `<evidence-dir>/features/contract-linkage-parity.json`. Valid 32-char lowercase hex `trace_id` passes (`exit 0`), while `invalid/trace_id_retired_tr_prefix.json` and `invalid/trace_id_all_zero.json` exit `1`.
- **Duplicate-key, explicit-`null`, and full shared corpus parity.** Inspect the `duplicate-key-and-explicit-null-parity` cases in `<evidence-dir>/features/contract-linkage-parity.json`. Both duplicate-key orderings (`invalid` then `valid` and `valid` then `invalid`), `invalid/explicit_null_checkpoint_id.json`, and `invalid/explicit_null_verdict.json` exit `1`, while `python3 scripts/validate_contracts.py` exits `0` across all 68 fixtures and 248 shared boundary cases.
- **Full feature proof.** After `--mode drive --feature contract-linkage-parity`, all 20 cases pass (8 positive envelopes schema-validated, 11 negative contract rejections confirmed, 1 full fixture + shared corpus parity run) with zero mutations and clean hygiene checks, and `<evidence-dir>/summary.md` reports `PASS` once all four feature groups and cleanup complete.

## Gotchas

- Standard `json.loads` silently drops earlier duplicate JSON keys. Both `scripts/validate_contracts.py` and `verify_cli.py` use `validate_contracts.loads_strict_json` so duplicate keys fail closed regardless of key order.
- Explicit `null` on an optional correlation ID, `verdict`, or `RunScope` ID is invalid (`invalid_field`), whereas omitting the optional key is valid.
- Upstream sibling sample fixtures (`integrated-time-machine.json` using `scen_`/`ckpt_`/`fork_`/`verif_` and `service-snapshot-ready.json` using `chk_01j9x7m0a1b2c3d4e5f6`) are intentionally rejected when passed as authoritative Time Machine IDs until sibling repos adopt canonical `sc_`/`cp_`/`fk_`/`vr_`/`cand_` prefixes.
- `CarrierConflict` requires at least two distinct observed `value` strings in both Blood and Python even though JSON Schema Draft 2020-12 checks only `minItems: 2`.
