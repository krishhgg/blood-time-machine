# Cross-project linkage contract

This document defines the wire identifier grammars, sibling provenance pins, HTTP correlation carrier mappings, conflict recording rules, run-scope separation, strict JSON decoding rules, and trust boundaries shared across Blood Time Machine (`blood-suite/v1`, `schema_version: "1.0.0"`), Blood DevTools (`bdev.run-trace-linkage`), and Blood Localhost (`blood-localhost/v1`).

Blood Time Machine works standalone without sibling services. Every sibling correlation field (`project_id`, `worktree_id`, `preview_id`, `run_id`, `request_id`, `trace_id`) is optional and omitted when unset, so standalone invocations emit an empty `correlation_ids` object.

## Sibling fixture provenance

Sibling provider references remain explicitly provisional (`provisional: true`) while cross-project contracts are in release-candidate development. Each reference preserves `provider_name` and the raw `provider_version` string verbatim and pins the exact upstream commit inspected:

| Sibling provider | Upstream contract | Raw `provider_version` | Pinned commit | `provisional` | `fixture_provenance` |
|---|---|---|---|---|---|
| `blood-devtools` | `bdev.run-trace-linkage` | `1.0.0-rc1` | `c41acd2224af84a28bf53719d65d971dbeaad7a2` | `true` | `blood-devtools:bdev.run-trace-linkage@c41acd2224af84a28bf53719d65d971dbeaad7a2` |
| `blood-localhost` | `blood-localhost/v1` | `blood-localhost/v1` | `a1df0f934c74647e060dd116dafa54af3bf1663c` | `true` | `blood-localhost:blood-localhost/v1@a1df0f934c74647e060dd116dafa54af3bf1663c` |

Setting `provisional: false` on a `SiblingProviderRef` fails validation (`non_provisional_sibling_provider`) in both Blood and JSON Schema until a negotiated GA contract freezes across repositories.

## Wire identifier grammars and authority

Every identifier field in `CorrelationIds` belongs to one of three wire grammars enforced identically by Blood constructors (`pkg/contract/src/types.blood`), decoded-envelope validation (`Envelope.decode_validated`), `contracts/v1/bdev-contract.schema.json`, and `scripts/validate_contracts.py`.

| Grammar class | Fields | Wire pattern | Rules |
|---|---|---|---|
| Time Machine canonical IDs | `scenario_id`, `checkpoint_id`, `fork_id`, `verification_id`, `candidate_id` | `^sc_[A-Za-z0-9_-]{8,64}$`, `^cp_[A-Za-z0-9_-]{8,64}$`, `^fk_[A-Za-z0-9_-]{8,64}$`, `^vr_[A-Za-z0-9_-]{8,64}$`, `^cand_[A-Za-z0-9_-]{8,64}$` | Sole authority of Blood Time Machine. Distinct wire prefixes prevent cross-field substitution. ASCII only, no trailing newline. |
| Sibling-owned opaque IDs | `project_id`, `worktree_id`, `preview_id`, `run_id`, `request_id` (plus carrier-only `action_id`, `replay_id`, `attempt_id`, and OS-only `process_run_id`) | `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` | Aligned with DevTools `1.0.0-rc1` (`OpaqueId`) and Localhost `blood-localhost/v1` (`OpaqueToken`). Length 1 to 128, case-sensitive (`AbC` != `abc`), first character ASCII alphanumeric, remaining characters alphanumeric or `._~-`, no whitespace, colons, control bytes, Unicode, or trailing newlines. |
| W3C Trace Context `trace_id` | `trace_id` | `^[0-9a-f]{32}$` excluding `00000000000000000000000000000000` | Aligned with W3C Trace Context and DevTools `1.0.0-rc1` / OTLP. Exactly 32 lowercase ASCII hex characters and non-zero. |

### Pre-1.0 compatibility and `trace_id` retirement policy

Phase 1A used a pre-alpha `tr_` prefix on `trace_id`. Phase 2A retires the `tr_` prefix before GA and adopts the W3C Trace Context 32-character lowercase hexadecimal `trace_id` format while keeping `contract: "blood-suite/v1"` and `schema_version: "1.0.0"` during pre-alpha development.

Both Blood and JSON Schema reject retired `tr_*` strings as `invalid_id` and never silently translate them into hex. Once `blood-suite/v1` `1.0.0` reaches GA freeze, any incompatible wire grammar change will bump the contract version rather than changing existing field grammars in place.

### Strict Time Machine canonical authority and known incompatible sibling samples

Blood Time Machine owns the `sc_`, `cp_`, `fk_`, `vr_`, and `cand_` namespaces. Validators never weaken these patterns and never rewrite non-canonical sibling prefixes into canonical prefixes.

At the pinned sibling commits above:

- Blood DevTools `integrated-time-machine.json` and `check-invariant-regression.json` (at `c41acd2224af84a28bf53719d65d971dbeaad7a2`) adopted canonical `sc_`, `cp_`, `fk_`, and `vr_` Time Machine prefixes. Blood Time Machine continues to reject legacy non-canonical prefixes (`scen_`, `ckpt_`, `fork_`, `verif_`) without rewriting.
- Blood Localhost `service-snapshot-ready.json` (at `a1df0f934c74647e060dd116dafa54af3bf1663c`) still uses `chk_` (upstream value `chk_01j9x7m0a1b2c3d4e5f6`; test suites also include the synthetic example `chk_demo_01`).

If any non-canonical prefix is supplied as an authoritative Time Machine `scenario_id`, `checkpoint_id`, `fork_id`, or `verification_id` in a JSON envelope, in a `DevToolsEventLink`, or on an `x-bdev-*` carrier header, Blood Time Machine rejects it with `invalid_id`.

### Strict JSON decoding parity (explicit `null`, duplicate keys, and non-standard constants)

Both Blood (`pkg/contract`) and Python (`scripts/validate_contracts.py`, `.cursor/skills/verify-blood-time-machine/helpers/verify_cli.py`, and `scripts/test_cli_e2e.py`) enforce identical RFC 8259 JSON wire decoding rules:

- **Explicit `null` rejection.** Omitting an optional field is valid, whereas supplying explicit `null` on any of the 11 `correlation_ids` fields, `verdict`, `sibling_providers` (including `provisional`), `missing_evidence`, `errors`, `RunScope` (`run_id`, `process_run_id`), `MutationApproval`, `CarrierConflict`, `CarrierTrustPolicy` (including its boolean flags `correlation_only`, `forward_to_non_allowlisted_origins`, and `include_credentials`), `DevToolsEventLink`, or `DevToolsCheckInvariantPayload` fields fails with `invalid_field`. Only `Envelope.data`, `ErrorDetail.details`, and non-duplicate additive unknown fields accept `null`.
- **Duplicate-key rejection.** Any JSON object containing duplicate keys at any nesting depth fails with `duplicate_key` regardless of key ordering (invalid-then-valid or valid-then-invalid). Blood inspects the raw `std.json.Value` tree before typed decoding, and Python parses with a duplicate-rejecting `object_pairs_hook` (`loads_strict_json`). Non-duplicate additive unknown fields remain accepted on additive structs (`Envelope`, `CorrelationIds`, `RunScope`, `CarrierConflict`).
- **Non-standard JSON constant rejection.** `NaN`, `Infinity`, and `-Infinity` are rejected everywhere with `json_decode`, including inside unrestricted `Envelope.data` and additive unknown fields. Blood enforces RFC 8259 decoding in `std.json.Value.parse`, and Python `loads_strict_json` passes a strict `parse_constant` hook rejecting all non-standard constants.

### Provisional Blood DevTools `1.0.0-rc1` (`c41acd2`) interop records

`pkg/contract/src/devtools_interop.blood` and `contracts/v1/bdev-contract.schema.json` mirror three provisional interop surfaces from Blood DevTools `c41acd2224af84a28bf53719d65d971dbeaad7a2` (kept `provisional: true` until `1.0.0` freezes):

- **`DevToolsEventLink` (`links[]`).** Accepts optional `verification_id` (`vr_*`) and `scenario_id` (`sc_*`) targets alongside `trace_id`, `span_id`, `run_id`, `request_id`, `event_id`, `job_id`, `checkpoint_id`, and `fork_id`, requiring at least one target and rejecting unknown fields and non-canonical Time Machine prefixes. `label` enforces a 1..=128 Unicode character limit matching JSON Schema `maxLength`.
- **`DevToolsCheckInvariantPayload` (`check.invariant`).** Encodes `check_kind` (`row_unchanged`, `row_changed`, `generic`), all 8 `outcome` values (`passed`, `failed`, `inconclusive`, `regression`, `existing_failure`, `unstable`, `setup_failed`, `obsolete`), full 64-hex `^sha256:[0-9a-f]{64}$` validation on `before_digest` and `after_digest`, Unicode character limits matching JSON Schema (`check_name` 1..=128, `target_key` 1..=256, `reason` 0..=512 characters), and semantic `row_unchanged` passed checks requiring `before_observed: true`, `after_observed: true`, and non-differing digests.
- **Bidirectional verdict mapping.** `VerificationVerdict` maps 1-to-1 with 6 DevTools outcomes (`pass` <-> `passed`, `regression`, `existing_failure`, `unstable`, `setup_failed`, `obsolete`). Generic DevTools outcomes `failed` and `inconclusive` map to `None` (unmapped non-green) and never coerce to `pass`.

## Canonical HTTP carrier headers and W3C trace context

`pkg/contract/src/linkage.blood` defines pure carrier metadata and value validation (`caps: []`, zero FFI). Actual HTTP clients, proxies, and middleware live in adapter packages built in later phases.

| HTTP header | Logical field | Grammar | Canonical TM prefix | Present in `CorrelationIds` |
|---|---|---|---|---|
| `x-bdev-project-id` | `project_id` | Opaque ASCII | None | Yes |
| `x-bdev-worktree-id` | `worktree_id` | Opaque ASCII | None | Yes |
| `x-bdev-preview-id` | `preview_id` | Opaque ASCII | None | Yes |
| `x-bdev-scenario-id` | `scenario_id` | Time Machine canonical | `sc_` | Yes |
| `x-bdev-checkpoint-id` | `checkpoint_id` | Time Machine canonical | `cp_` | Yes |
| `x-bdev-fork-id` | `fork_id` | Time Machine canonical | `fk_` | Yes |
| `x-bdev-verification-id` | `verification_id` | Time Machine canonical | `vr_` | Yes |
| `x-bdev-run-id` | `run_id` | Opaque ASCII (logical run) | None | Yes |
| `x-bdev-action-id` | `action_id` | Opaque ASCII | None | Carrier metadata (`ActionId`) |
| `x-bdev-request-id` | `request_id` | Opaque ASCII | None | Yes |
| `x-bdev-replay-id` | `replay_id` | Opaque ASCII | None | Carrier metadata (`ReplayId`) |
| `x-bdev-attempt-id` | `attempt_id` | Opaque ASCII | None | Carrier metadata (`AttemptId`) |

`candidate_id` (`cand_`) is carried in Time Machine envelopes and domain records rather than in the 12 `x-bdev-*` HTTP headers.

Alongside the 12 `x-bdev-*` headers, cross-project trace propagation uses the W3C Trace Context headers:

- `traceparent`: strict version `00` format `00-<32-lowercase-hex-non-zero>-<16-lowercase-hex-non-zero>-<2-lowercase-hex>` (55 ASCII bytes, parsed by `Traceparent.parse`).
- `tracestate`: W3C vendor trace state carrier.

HTTP header name matching is case-insensitive ASCII per RFC 9110. Header values remain strictly case-sensitive (`Run_Alpha_01` and `run_alpha_01` are distinct values).

## Logical `run_id` versus OS `process_run_id`

`RunId` and `ProcessRunId` are distinct nominal types:

- `run_id` (`RunId`) identifies a logical scenario, replay, or verification workflow run and travels in `correlation_ids.run_id` and `x-bdev-run-id`.
- `process_run_id` (`ProcessRunId`) identifies one OS-level supervised service process instance (for example, a local dev server spawned by `blood-localhost`).

Restarting a local service mints a new `process_run_id` while the logical `run_id` stays unchanged. `RunScope` stores both fields separately, `RunScope.wire_run_header()` returns only `run_id` and never falls back to `process_run_id`, and `x-bdev-process-run-id` is intentionally absent from `CarrierHeader`.

## Carrier conflict recording

A single operation can observe correlation metadata from several carriers (`http_header`, `traceparent`, `envelope`, `sibling_payload`, `otlp_span`, `process_env`, `cli_flag`).

When two or more carriers report different values for the same logical field (using exact case-sensitive comparison), `resolve_carrier_values` returns `CarrierResolution.Conflict { conflict }` containing a `CarrierConflict`:

- `field`: the logical field name (for example `trace_id` or `run_id`).
- `observed`: every `CarrierValue { carrier, source_key, value }` in observation order (minimum 2 entries with at least 2 distinct values).

Blood Time Machine never silently picks a winner across conflicting carriers. Callers must surface the `CarrierConflict` or reject the ambiguous request.

### Structural versus semantic validation boundary

JSON Schema Draft 2020-12 enforces `CarrierConflict`'s structural shape (`field`, `observed` with `minItems: 2`, valid `CarrierKind`, and non-empty strings) because Draft 2020-12 cannot express cross-element field inequality inside object arrays. Both Blood (`CarrierConflict.validate`) and Python (`scripts/validate_contracts.py` via `validate_semantic_target`) enforce the semantic rule requiring at least two distinct case-sensitive `value` strings across `observed`, rejecting identical-value non-conflicts as `invalid_field`.

## Correlation-only trust policy

`CarrierTrustPolicy` defines the mandatory fail-closed boundary for forwarding correlation headers:

1. **Correlation only.** `correlation_only` must be `true`. The `x-bdev-*`, `traceparent`, and `tracestate` headers never authenticate a caller, grant authorization, or satisfy a `MutationApproval` precondition.
2. **Explicit origin allowlist.** `forward_to_non_allowlisted_origins` must be `false`, and `allowlisted_origins` defaults to empty (`[]`). Adapters forward correlation headers only to origins listed verbatim in `allowlisted_origins`. Every origin must be a canonical lowercase `http://` or `https://` origin up to 256 ASCII bytes with no userinfo, wildcard, path, query, fragment, or newline, optional port `1..65535` (no leading zero), and either:
   - a strict RFC 4291 lowercase hex IPv6 literal inside brackets (8 groups of 1 to 4 hex chars without `::`, or at most 7 explicit groups with a single `::`; rejects `[:::]`, `[1:2:3]`, `[1::2::3]`, `[12345::1]`, `[:1]`, `[1:]`), or
   - a DNS hostname made of dot-separated labels of 1 to 63 lowercase `[a-z0-9-]` chars with no leading or trailing `-` and no empty labels (rejects `-bad.localhost`, `bad-.localhost`, `a..b.localhost`, `.localhost`, `localhost.`).
   Third-party or unlisted origins have correlation headers stripped (`StripNotAllowlistedOrigin`).
3. **Credentials excluded by default.** `include_credentials` must be `false`. Sensitive authentication and session headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `WWW-Authenticate`, `Proxy-Authenticate`, `X-Api-Key`) are rejected (`RejectSensitiveHeader`) even for allowlisted origins.
4. **No arbitrary header pass-through.** Unrecognized headers fail closed (`RejectNonCorrelationHeader`).

## Reciprocal fixtures and parity verification

Contract parity between Blood and JSON Schema Draft 2020-12 is verified on every CI run and in the `verify-blood-time-machine` skill across:

- Schema: `contracts/v1/bdev-contract.schema.json`
- Reciprocal valid linkage fixture: `contracts/v1/fixtures/valid/reciprocal_cross_project_linkage.json` (combining canonical TM IDs `sc_`/`cp_`/`fk_`/`vr_`/`cand_`, DevTools `1.0.0-rc1` W3C `trace_id` and opaque `run_id`/`request_id`, Localhost `blood-localhost/v1` `project_id`/`worktree_id`/`preview_id`, and pinned provisional provider refs)
- Named fixtures and manifest: `contracts/v1/fixtures/manifest.json`
- Shared cross-language boundary corpus: `contracts/v1/fixtures/boundary_cases.json` (executed identically by both Blood and Python)
- Blood tests: `pkg/contract/src/contract_tests.blood`, `pkg/contract/src/linkage_tests.blood`, `pkg/contract/src/fixtures_tests.blood`
- Independent Python validator: `scripts/validate_contracts.py` (duplicate-rejecting strict JSON parser, stdlib Draft 2020-12 evaluator cross-checked with `jsonschema`, semantic `CarrierConflict` distinct-value check, and explicit trailing-newline defenses)
- Verification skill feature map: `.cursor/skills/verify-blood-time-machine/features/contract-linkage-parity.md`
