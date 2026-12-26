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
    if err.path.startswith("$.correlation_ids.") and err.keyword == "pattern":
        return "invalid_id"
    if err.path.endswith(".provisional") and err.keyword == "const":
        return "non_provisional_sibling_provider"
    if err.keyword == "required":
        return "missing_required_field"
    if err.keyword == "additionalProperties":
        return "unknown_field"
    if err.keyword in {"minimum", "maximum", "minLength", "pattern", "type", "enum"}:
        return "invalid_field"
    return err.keyword


def load_schema() -> dict[str, Any]:
    with SCHEMA_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def validate_target(instance: Any, target: str, root_schema: dict[str, Any]) -> list[SchemaError]:
    if target == "Envelope":
        subschema = {"$ref": "#/$defs/Envelope"}
    elif target == "MutationApproval":
        subschema = {"$ref": "#/$defs/MutationApproval"}
    else:
        raise ValueError(f"unsupported schema target: {target!r}")
    return validate_against_schema(instance, subschema, root_schema)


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


def check_all_fixtures() -> int:
    root_schema = load_schema()
    with MANIFEST_PATH.open("r", encoding="utf-8") as fh:
        manifest = json.load(fh)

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

        with fixture_path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)

        errs = validate_target(data, target, root_schema)
        is_valid = len(errs) == 0

        used_lib, lib_valid = _optional_jsonschema_check(data, target, root_schema)
        if used_lib:
            jsonschema_checked += 1
            if lib_valid != is_valid:
                print(
                    f"FAIL: stdlib validator ({is_valid}) disagreed with jsonschema ({lib_valid}) on {rel}",
                    file=sys.stderr,
                )
                failures += 1

        if expect_valid:
            if not is_valid:
                print(f"FAIL: valid fixture {rel} failed schema validation: {errs}", file=sys.stderr)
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
                valid_checked += 1
        else:
            if is_valid:
                print(f"FAIL: invalid fixture {rel} unexpectedly passed schema validation", file=sys.stderr)
                failures += 1
            else:
                reasons = {classify_error(e) for e in errs}
                if expected_error and expected_error not in reasons:
                    print(
                        f"FAIL: invalid fixture {rel} failed with {sorted(reasons)}, expected {expected_error!r} (details: {errs})",
                        file=sys.stderr,
                    )
                    failures += 1
                else:
                    invalid_checked += 1

    if failures:
        print(f"FAIL: contract validation encountered {failures} error(s)", file=sys.stderr)
        return 1

    extra = f" (cross-checked {jsonschema_checked} with jsonschema)" if jsonschema_checked else ""
    print(
        f"OK: validated {valid_checked} positive and {invalid_checked} negative contract fixtures against {SCHEMA_PATH.name}{extra}"
    )
    return 0


def validate_envelope_text(raw: str) -> int:
    root_schema = load_schema()
    try:
        data = json.loads(raw)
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
