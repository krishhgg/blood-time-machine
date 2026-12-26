#!/usr/bin/env python3
"""Independent contract schema and golden fixture validator for Blood Time Machine.

Uses Python's standard library to evaluate contracts/v1/bdev-contract.schema.json
(JSON Schema Draft 2020-12 subset) against every golden fixture, and cross-checks
with the third-party `jsonschema` package when installed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "contracts" / "v1" / "bdev-contract.schema.json"
FIXTURES_DIR = REPO_ROOT / "contracts" / "v1" / "fixtures"
MANIFEST_PATH = FIXTURES_DIR / "manifest.json"
BOUNDARY_CASES_PATH = FIXTURES_DIR / "boundary_cases.json"


class DuplicateKeyError(ValueError):
    """Raised when a JSON object contains duplicate keys at any nesting depth."""

    def __init__(self, key: str) -> None:
        super().__init__(f"duplicate JSON object key {key!r}")
        self.key = key


class NonStandardJsonConstantError(ValueError):
    """Raised when JSON contains non-standard NaN, Infinity, or -Infinity constants."""

    def __init__(self, constant: str) -> None:
        super().__init__(f"non-standard JSON constant {constant!r} is not allowed")
        self.constant = constant


def _reject_duplicate_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise DuplicateKeyError(key)
        obj[key] = value
    return obj


def _reject_non_standard_constant(constant: str) -> Any:
    raise NonStandardJsonConstantError(constant)


def loads_strict_json(raw: str) -> Any:
    """Parse strict RFC 8259 JSON, rejecting duplicate object keys and NaN/Infinity constants."""
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_object_pairs,
        parse_constant=_reject_non_standard_constant,
    )


class SchemaError:
    def __init__(self, path: str, keyword: str, message: str, detail: str = "") -> None:
        self.path = path
        self.keyword = keyword
        self.message = message
        self.detail = detail

    def __repr__(self) -> str:
        return f"SchemaError(path={self.path!r}, keyword={self.keyword!r}, message={self.message!r})"


def _resolve_ref(root_schema: dict[str, Any], ref: str) -> dict[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"unsupported external $ref: {ref}")
    node: Any = root_schema
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            raise ValueError(f"broken $ref {ref!r} at {part!r}")
        node = node[part]
    if not isinstance(node, dict):
        raise ValueError(f"$ref {ref!r} did not resolve to an object schema")
    return node


def _matches_type(instance: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(instance, dict)
    if expected == "array":
        return isinstance(instance, list)
    if expected == "string":
        return isinstance(instance, str)
    if expected == "boolean":
        return isinstance(instance, bool)
    if expected == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if expected == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool)
    if expected == "null":
        return instance is None
    raise ValueError(f"unsupported JSON Schema type: {expected!r}")


def validate_against_schema(
    instance: Any,
    schema: dict[str, Any],
    root_schema: dict[str, Any],
    path: str = "$",
) -> list[SchemaError]:
    errors: list[SchemaError] = []

    if "$ref" in schema:
        target = _resolve_ref(root_schema, schema["$ref"])
        errors.extend(validate_against_schema(instance, target, root_schema, path))

    if "type" in schema:
        expected_types = schema["type"]
        if isinstance(expected_types, str):
            expected_types = [expected_types]
        if not any(_matches_type(instance, t) for t in expected_types):
            errors.append(
                SchemaError(
                    path,
                    "type",
                    f"expected type {expected_types}, got {type(instance).__name__}",
                )
            )
            return errors

    if "const" in schema:
        expected = schema["const"]
        if type(instance) is not type(expected) or instance != expected:
            errors.append(
                SchemaError(
                    path,
                    "const",
                    f"expected {expected!r}, got {instance!r}",
                    detail=str(expected),
                )
            )

    if "enum" in schema:
        allowed = schema["enum"]
        if not any(type(instance) is type(v) and instance == v for v in allowed):
            errors.append(
                SchemaError(
                    path,
                    "enum",
                    f"value {instance!r} is not in enum {allowed!r}",
                )
            )

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(
                SchemaError(
                    path,
                    "minLength",
                    f"string length {len(instance)} < minLength {schema['minLength']}",
                )
            )
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(
                SchemaError(
                    path,
                    "maxLength",
                    f"string length {len(instance)} > maxLength {schema['maxLength']}",
                )
            )
        if "pattern" in schema:
            pat = schema["pattern"]
            # Python's `$` matches before a trailing newline; ECMA-262 JSON Schema does not.
            if pat.endswith("$") and not pat.endswith(r"\$"):
                pat = pat[:-1] + r"\Z"
            if re.search(pat, instance) is None:
                errors.append(
                    SchemaError(
                        path,
                        "pattern",
                        f"string {instance!r} does not match pattern {schema['pattern']!r}",
                        detail=schema["pattern"],
                    )
                )

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(
                SchemaError(
                    path,
                    "minimum",
                    f"number {instance} < minimum {schema['minimum']}",
                )
            )
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(
                SchemaError(
                    path,
                    "maximum",
                    f"number {instance} > maximum {schema['maximum']}",
                )
            )

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(
                SchemaError(
                    path,
                    "minItems",
                    f"array length {len(instance)} < minItems {schema['minItems']}",
                )
            )
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(
                SchemaError(
                    path,
                    "maxItems",
                    f"array length {len(instance)} > maxItems {schema['maxItems']}",
                )
            )
        if "items" in schema:
            for idx, item in enumerate(instance):
                errors.extend(
                    validate_against_schema(item, schema["items"], root_schema, f"{path}[{idx}]")
                )
        if "contains" in schema:
            sub = schema["contains"]
            matched = any(
                len(validate_against_schema(item, sub, root_schema, f"{path}[{idx}]")) == 0
                for idx, item in enumerate(instance)
            )
            if not matched:
                errors.append(
                    SchemaError(
                        path,
                        "contains",
                        "array does not contain any matching item",
                    )
                )

    if isinstance(instance, dict):
        if "required" in schema:
            for req in schema["required"]:
                if req not in instance:
                    errors.append(
                        SchemaError(
                            f"{path}.{req}",
                            "required",
                            f"missing required property {req!r}",
                            detail=req,
                        )
                    )
        props = schema.get("properties", {})
        for key, value in instance.items():
            if key in props:
                errors.extend(
                    validate_against_schema(value, props[key], root_schema, f"{path}.{key}")
                )
            elif "additionalProperties" in schema:
                ap = schema["additionalProperties"]
                if ap is False:
                    errors.append(
                        SchemaError(
                            f"{path}.{key}",
                            "additionalProperties",
                            f"unknown property {key!r} is not allowed",
                            detail=key,
                        )
                    )
                elif isinstance(ap, dict):
                    errors.extend(
                        validate_against_schema(value, ap, root_schema, f"{path}.{key}")
                    )

    if "not" in schema:
        sub_errors = validate_against_schema(instance, schema["not"], root_schema, path)
        if not sub_errors:
            errors.append(
                SchemaError(
                    path,
                    "not",
                    "value matched forbidden `not` subschema",
                )
            )

    if "allOf" in schema:
        for sub in schema["allOf"]:
            errors.extend(validate_against_schema(instance, sub, root_schema, path))

    if "anyOf" in schema:
        if not any(
            len(validate_against_schema(instance, sub, root_schema, path)) == 0
            for sub in schema["anyOf"]
        ):
            errors.append(
                SchemaError(
                    path,
                    "anyOf",
                    "value did not match any `anyOf` subschema",
                )
            )

    if "if" in schema:
        cond_errors = validate_against_schema(instance, schema["if"], root_schema, path)
        if not cond_errors:
            if "then" in schema:
                errors.extend(validate_against_schema(instance, schema["then"], root_schema, path))
        else:
            if "else" in schema:
                errors.extend(validate_against_schema(instance, schema["else"], root_schema, path))

    return errors


def classify_error(err: SchemaError) -> str:
    if err.path == "$.schema_version" and err.keyword == "const":
        return "unsupported_schema_version"
    if err.path == "$.contract" and err.keyword == "const":
        return "invalid_contract"
    if err.path == "$.product" and err.keyword == "const":
        return "invalid_product"
    if err.path == "$.command" and err.keyword == "const" and err.detail == "verify":
        return "unexpected_verdict"
    if err.path == "$.status" and err.keyword == "const" and err.detail == "ok":
        return "pass_requires_ok_status"
    if err.path == "$.missing_evidence" and err.keyword == "not":
        return "pass_with_blocking_evidence"
    if err.path == "$.ok" and err.keyword == "const":
        return "status_ok_mismatch"
    if err.path == "$.verdict" and err.keyword == "required":
        return "missing_verification_verdict"
    if err.path.startswith("$.correlation_ids.") and err.keyword in {
        "pattern",
        "not",
        "minLength",
        "maxLength",
    }:
        return "invalid_id"
    if err.path in {
        "$.trace_id",
        "$.span_id",
        "$.run_id",
        "$.request_id",
        "$.event_id",
        "$.job_id",
        "$.checkpoint_id",
        "$.fork_id",
        "$.verification_id",
        "$.scenario_id",
    } and err.keyword in {"pattern", "not", "minLength", "maxLength"}:
        return "invalid_id"
    if err.path.endswith(".provisional") and err.keyword == "const":
        return "non_provisional_sibling_provider"
    if err.path in {
        "$.correlation_only",
        "$.forward_to_non_allowlisted_origins",
        "$.include_credentials",
    } and err.keyword == "const":
        return "trust_policy_violation"
    if err.path.startswith("$.allowlisted_origins[") and err.keyword in {
        "pattern",
        "not",
        "minLength",
        "maxLength",
    }:
        return "trust_policy_violation"
    if err.keyword in {"distinct_values", "incomplete_row_invariant", "contradictory_row_invariant"}:
        return "invalid_field"
    if err.keyword == "required":
        return "missing_required_field"
    if err.keyword == "additionalProperties":
        return "unknown_field"
    if err.keyword in {
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "pattern",
        "type",
        "enum",
        "not",
        "anyOf",
    }:
        return "invalid_field"
    return err.keyword


def load_schema() -> dict[str, Any]:
    with SCHEMA_PATH.open("r", encoding="utf-8") as fh:
        return loads_strict_json(fh.read())


DEVTOOLS_RC1_PINNED_COMMIT = "c41acd2224af84a28bf53719d65d971dbeaad7a2"
LOCALHOST_V1_PINNED_COMMIT = "a1df0f934c74647e060dd116dafa54af3bf1663c"

DEVTOOLS_OUTCOME_TO_VERDICT: dict[str, str | None] = {
    "passed": "pass",
    "failed": None,
    "inconclusive": None,
    "regression": "regression",
    "existing_failure": "existing_failure",
    "unstable": "unstable",
    "setup_failed": "setup_failed",
    "obsolete": "obsolete",
}

VERDICT_TO_DEVTOOLS_OUTCOME: dict[str, str] = {
    "pass": "passed",
    "regression": "regression",
    "existing_failure": "existing_failure",
    "unstable": "unstable",
    "setup_failed": "setup_failed",
    "obsolete": "obsolete",
}

EXPECTED_BOUNDARY_CATEGORY_FLOORS: dict[str, int] = {
    "canonical_tm": 33,
    "carrier_conflict": 2,
    "devtools_interop": 25,
    "duplicate_key": 14,
    "explicit_null": 27,
    "non_standard_json": 6,
    "opaque_id": 120,
    "origin": 33,
    "standalone": 2,
    "trace_id": 14,
}

ALLOWED_SCHEMA_TARGETS = frozenset(
    {
        "Envelope",
        "MutationApproval",
        "RunScope",
        "CarrierConflict",
        "CarrierTrustPolicy",
        "DevToolsEventLink",
        "DevToolsCheckInvariantPayload",
    }
)


def validate_structural_target(
    instance: Any, target: str, root_schema: dict[str, Any]
) -> list[SchemaError]:
    if target not in ALLOWED_SCHEMA_TARGETS:
        raise ValueError(f"unsupported schema target: {target!r}")
    subschema = {"$ref": f"#/$defs/{target}"}
    return validate_against_schema(instance, subschema, root_schema)


def validate_semantic_target(instance: Any, target: str) -> list[SchemaError]:
    """Enforce semantic invariants beyond JSON Schema Draft 2020-12 structural rules."""
    if target == "CarrierConflict" and isinstance(instance, dict):
        observed = instance.get("observed")
        if isinstance(observed, list) and len(observed) >= 2:
            values = [
                item.get("value")
                for item in observed
                if isinstance(item, dict) and isinstance(item.get("value"), str)
            ]
            if len(values) == len(observed) and len(set(values)) < 2:
                return [
                    SchemaError(
                        "$.observed",
                        "distinct_values",
                        "carrier conflict requires at least two distinct observed values",
                    )
                ]
    if target == "DevToolsCheckInvariantPayload" and isinstance(instance, dict):
        if instance.get("check_kind") == "row_unchanged" and instance.get("outcome") == "passed":
            before_obs = instance.get("before_observed")
            after_obs = instance.get("after_observed")
            if before_obs is not True or after_obs is not True:
                return [
                    SchemaError(
                        "$.before_observed",
                        "incomplete_row_invariant",
                        "row_unchanged passed check requires before_observed and after_observed to both be true",
                    )
                ]
            bd = instance.get("before_digest")
            ad = instance.get("after_digest")
            if isinstance(bd, str) and isinstance(ad, str) and bd != ad:
                return [
                    SchemaError(
                        "$.after_digest",
                        "contradictory_row_invariant",
                        "row_unchanged passed check cannot have differing before_digest and after_digest",
                    )
                ]
    return []


def validate_target(instance: Any, target: str, root_schema: dict[str, Any]) -> list[SchemaError]:
    errs = validate_structural_target(instance, target, root_schema)
    errs.extend(validate_semantic_target(instance, target))
    return errs


def _optional_jsonschema_check(
    instance: Any, target: str, root_schema: dict[str, Any]
) -> tuple[bool, bool]:
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return False, True

    subschema = {
        "$schema": root_schema["$schema"],
        "$defs": root_schema["$defs"],
        "$ref": f"#/$defs/{target}",
    }
    validator = jsonschema.Draft202012Validator(subschema)
    return True, validator.is_valid(instance)


def _evaluate_raw_json_case(
    raw_text: str,
    target: str,
    root_schema: dict[str, Any],
    label: str,
) -> tuple[Any | None, bool, set[str], bool, list[str]]:
    """Parse raw JSON with duplicate-key rejection, run structural+semantic checks, and cross-check jsonschema."""
    disagreements: list[str] = []
    try:
        data = loads_strict_json(raw_text)
    except DuplicateKeyError:
        return None, False, {"duplicate_key"}, False, disagreements
    except (json.JSONDecodeError, NonStandardJsonConstantError):
        return None, False, {"json_decode"}, False, disagreements

    structural_errs = validate_structural_target(data, target, root_schema)
    semantic_errs = validate_semantic_target(data, target)
    errs = [*structural_errs, *semantic_errs]
    structural_valid = len(structural_errs) == 0
    is_valid = len(errs) == 0

    used_lib, lib_valid = _optional_jsonschema_check(data, target, root_schema)
    if used_lib and lib_valid != structural_valid:
        disagreements.append(
            f"stdlib structural validator ({structural_valid}) disagreed with jsonschema ({lib_valid}) on {label}"
        )

    reasons = {classify_error(e) for e in errs}
    return data, is_valid, reasons, used_lib, disagreements


def check_shared_boundary_corpus(root_schema: dict[str, Any]) -> tuple[int, int, int]:
    """Validate every entry in contracts/v1/fixtures/boundary_cases.json (shared with Blood)."""
    if not BOUNDARY_CASES_PATH.is_file():
        print(f"FAIL: missing shared boundary corpus {BOUNDARY_CASES_PATH}", file=sys.stderr)
        return 0, 0, 1

    corpus = loads_strict_json(BOUNDARY_CASES_PATH.read_text(encoding="utf-8"))
    cases = corpus.get("cases", [])
    if not cases:
        print("FAIL: boundary_cases.json lists zero cases", file=sys.stderr)
        return 0, 0, 1

    checked = 0
    jsonschema_checked = 0
    failures = 0
    seen_ids: set[str] = set()
    category_counts: dict[str, int] = {}

    for entry in cases:
        case_id = entry["id"]
        if case_id in seen_ids:
            print(f"FAIL: duplicate boundary case id {case_id!r}", file=sys.stderr)
            failures += 1
        seen_ids.add(case_id)
        cat = entry["category"]
        category_counts[cat] = category_counts.get(cat, 0) + 1

        target = entry["target"]
        expect_valid = entry["expect_valid"]
        expected_error = entry.get("expected_error")
        raw_json = entry["raw_json"]

        _, is_valid, reasons, used_lib, disagreements = _evaluate_raw_json_case(
            raw_json, target, root_schema, f"boundary:{case_id}"
        )
        if used_lib:
            jsonschema_checked += 1
        for msg in disagreements:
            print(f"FAIL: {msg}", file=sys.stderr)
            failures += 1

        if expect_valid:
            if not is_valid:
                print(
                    f"FAIL: boundary {case_id} expected valid but failed with {sorted(reasons)}",
                    file=sys.stderr,
                )
                failures += 1
        else:
            if is_valid:
                print(f"FAIL: boundary {case_id} unexpectedly passed validation", file=sys.stderr)
                failures += 1
            elif expected_error and expected_error not in reasons:
                print(
                    f"FAIL: boundary {case_id} failed with {sorted(reasons)}, expected {expected_error!r}",
                    file=sys.stderr,
                )
                failures += 1
        checked += 1

    min_total = sum(EXPECTED_BOUNDARY_CATEGORY_FLOORS.values())
    if checked < min_total:
        print(
            f"FAIL: shared boundary corpus has {checked} cases, expected >= {min_total}",
            file=sys.stderr,
        )
        failures += 1
    for cat, floor in EXPECTED_BOUNDARY_CATEGORY_FLOORS.items():
        actual = category_counts.get(cat, 0)
        if actual < floor:
            print(
                f"FAIL: shared boundary category {cat!r} has {actual} cases, expected >= {floor}",
                file=sys.stderr,
            )
            failures += 1
    unknown_cats = sorted(set(category_counts) - set(EXPECTED_BOUNDARY_CATEGORY_FLOORS))
    if unknown_cats:
        print(f"FAIL: unexpected boundary categories {unknown_cats}", file=sys.stderr)
        failures += 1

    return checked, jsonschema_checked, failures


def verify_devtools_verdict_mapping(root_schema: dict[str, Any]) -> list[str]:
    """Verify DevTools 1.0.0-rc1 CheckOutcome <-> VerificationVerdict mapping invariants."""
    errors: list[str] = []
    schema_outcomes = root_schema["$defs"]["DevToolsCheckOutcome"]["enum"]
    schema_verdicts = root_schema["$defs"]["VerificationVerdict"]["enum"]

    if set(schema_outcomes) != set(DEVTOOLS_OUTCOME_TO_VERDICT):
        errors.append(
            f"DevToolsCheckOutcome enum mismatch: schema={sorted(schema_outcomes)} vs map={sorted(DEVTOOLS_OUTCOME_TO_VERDICT)}"
        )
    if set(schema_verdicts) != set(VERDICT_TO_DEVTOOLS_OUTCOME):
        errors.append(
            f"VerificationVerdict enum mismatch: schema={sorted(schema_verdicts)} vs map={sorted(VERDICT_TO_DEVTOOLS_OUTCOME)}"
        )
    if DEVTOOLS_OUTCOME_TO_VERDICT.get("passed") != "pass" or VERDICT_TO_DEVTOOLS_OUTCOME.get("pass") != "passed":
        errors.append("verdict mapping failed: 'passed' <-> 'pass' required")
    for non_green_generic in ("failed", "inconclusive"):
        mapped = DEVTOOLS_OUTCOME_TO_VERDICT.get(non_green_generic)
        if mapped is not None or mapped == "pass":
            errors.append(
                f"verdict mapping violation: {non_green_generic!r} must map to None and never coerce to 'pass' (got {mapped!r})"
            )
    for verdict in schema_verdicts:
        dt_outcome = VERDICT_TO_DEVTOOLS_OUTCOME[verdict]
        back = DEVTOOLS_OUTCOME_TO_VERDICT[dt_outcome]
        if back != verdict:
            errors.append(f"verdict round-trip mismatch: {verdict!r} -> {dt_outcome!r} -> {back!r}")
    for outcome, mapped in DEVTOOLS_OUTCOME_TO_VERDICT.items():
        if outcome != "passed" and mapped == "pass":
            errors.append(f"non-passing DevTools outcome {outcome!r} coerced to 'pass'")
    return errors


def check_all_fixtures() -> int:
    root_schema = load_schema()
    manifest = loads_strict_json(MANIFEST_PATH.read_text(encoding="utf-8"))

    fixtures = manifest.get("fixtures", [])
    if not fixtures:
        print("FAIL: manifest.json lists zero fixtures", file=sys.stderr)
        return 1

    listed_files = {entry["file"] for entry in fixtures}
    disk_files = {
        str(p.relative_to(FIXTURES_DIR).as_posix())
        for sub in ("valid", "invalid")
        for p in (FIXTURES_DIR / sub).glob("*.json")
    }
    unlisted = sorted(disk_files - listed_files)
    missing = sorted(listed_files - disk_files)
    if unlisted:
        print(f"FAIL: fixtures on disk missing from manifest.json: {unlisted}", file=sys.stderr)
        return 1
    if missing:
        print(f"FAIL: fixtures in manifest.json missing on disk: {missing}", file=sys.stderr)
        return 1

    failures = 0
    valid_checked = 0
    invalid_checked = 0
    jsonschema_checked = 0

    for entry in fixtures:
        rel = entry["file"]
        target = entry["target"]
        expect_valid = entry["expect_valid"]
        expected_error = entry.get("expected_error")
        fixture_path = FIXTURES_DIR / rel

        raw_text = fixture_path.read_text(encoding="utf-8")
        data, is_valid, reasons, used_lib, disagreements = _evaluate_raw_json_case(
            raw_text, target, root_schema, rel
        )
        if used_lib:
            jsonschema_checked += 1
        for msg in disagreements:
            print(f"FAIL: {msg}", file=sys.stderr)
            failures += 1

        if expect_valid:
            if not is_valid or data is None:
                print(
                    f"FAIL: valid fixture {rel} failed schema validation: {sorted(reasons)}",
                    file=sys.stderr,
                )
                failures += 1
            else:
                if target == "Envelope":
                    expected_ok = data["status"] == "ok"
                    if data["ok"] is not expected_ok:
                        print(f"FAIL: valid fixture {rel} has inconsistent ok/status", file=sys.stderr)
                        failures += 1
                    if "verification_existing_failure" in rel:
                        if not (data["ok"] is True and data.get("verdict") == "existing_failure"):
                            print(
                                f"FAIL: {rel} must have ok=true and verdict='existing_failure'",
                                file=sys.stderr,
                            )
                            failures += 1
                    if "reciprocal_cross_project_linkage" in rel:
                        ids = data["correlation_ids"]
                        providers = {
                            p["provider_name"]: p for p in data.get("sibling_providers", [])
                        }
                        if (
                            ids.get("project_id") != "proj_demo.app-01"
                            or ids.get("preview_id") != "prv_demo_01"
                            or ids.get("run_id") != "run_replay_002"
                            or ids.get("request_id") != "req_001"
                            or providers.get("blood-devtools", {}).get("provider_version") != "1.0.0-rc1"
                            or providers.get("blood-devtools", {}).get("provisional") is not True
                            or DEVTOOLS_RC1_PINNED_COMMIT
                            not in providers.get("blood-devtools", {}).get("fixture_provenance", "")
                            or providers.get("blood-localhost", {}).get("provider_version")
                            != "blood-localhost/v1"
                            or providers.get("blood-localhost", {}).get("provisional") is not True
                            or LOCALHOST_V1_PINNED_COMMIT
                            not in providers.get("blood-localhost", {}).get("fixture_provenance", "")
                        ):
                            print(
                                f"FAIL: {rel} missing expected reciprocal linkage IDs or pinned provenance",
                                file=sys.stderr,
                            )
                            failures += 1
                    if "opaque_id_boundaries" in rel:
                        ids = data["correlation_ids"]
                        if (
                            len(ids.get("project_id", "")) != 1
                            or len(ids.get("worktree_id", "")) != 128
                            or ids.get("preview_id") == ids.get("run_id")
                        ):
                            print(
                                f"FAIL: {rel} failed opaque boundary length or case-preservation checks",
                                file=sys.stderr,
                            )
                            failures += 1
                valid_checked += 1
        else:
            if is_valid:
                print(f"FAIL: invalid fixture {rel} unexpectedly passed schema validation", file=sys.stderr)
                failures += 1
            else:
                if expected_error and expected_error not in reasons:
                    print(
                        f"FAIL: invalid fixture {rel} failed with {sorted(reasons)}, expected {expected_error!r}",
                        file=sys.stderr,
                    )
                    failures += 1
                else:
                    invalid_checked += 1

    boundary_checked, boundary_js_checked, boundary_failures = check_shared_boundary_corpus(root_schema)
    failures += boundary_failures

    verdict_map_errors = verify_devtools_verdict_mapping(root_schema)
    for err_msg in verdict_map_errors:
        print(f"FAIL: {err_msg}", file=sys.stderr)
        failures += 1

    if failures:
        print(f"FAIL: contract validation encountered {failures} error(s)", file=sys.stderr)
        return 1

    extra = (
        f" (cross-checked {jsonschema_checked} fixtures + {boundary_js_checked} shared boundary cases with jsonschema)"
        if jsonschema_checked
        else ""
    )
    print(
        f"OK: validated {valid_checked} positive and {invalid_checked} negative contract fixtures plus {boundary_checked} shared boundary cases against {SCHEMA_PATH.name}{extra}"
    )
    return 0


def validate_envelope_text(raw: str) -> int:
    root_schema = load_schema()
    try:
        data = loads_strict_json(raw)
    except DuplicateKeyError as exc:
        print(f"FAIL: duplicate JSON key in envelope: {exc}", file=sys.stderr)
        return 1
    except NonStandardJsonConstantError as exc:
        print(f"FAIL: non-standard JSON constant in envelope: {exc}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(f"FAIL: invalid JSON envelope: {exc}", file=sys.stderr)
        return 1
    errs = validate_target(data, "Envelope", root_schema)
    if errs:
        print(f"FAIL: envelope failed schema validation: {errs}", file=sys.stderr)
        return 1
    used_lib, lib_valid = _optional_jsonschema_check(data, "Envelope", root_schema)
    if used_lib and not lib_valid:
        print("FAIL: envelope failed jsonschema Draft202012Validator", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Blood Time Machine v1 contract fixtures.")
    parser.add_argument(
        "--validate-envelope-stdin",
        action="store_true",
        help="Validate a single JSON envelope read from stdin instead of running the fixture suite.",
    )
    args = parser.parse_args()
    if args.validate_envelope_stdin:
        return validate_envelope_text(sys.stdin.read())
    return check_all_fixtures()


if __name__ == "__main__":
    raise SystemExit(main())
