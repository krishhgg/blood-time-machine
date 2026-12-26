#!/usr/bin/env python3
"""Repository hygiene verifier for Blood Time Machine.

Runs three fail-closed checks:
1. `.gitignore` regression suite via `git check-ignore --no-index`.
2. Committed-file path and content leak scanner across all `git ls-files`.
3. Synthetic canary self-test proving every scanner rule catches planted leaks.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent

MUST_NOT_BE_IGNORED = [
    "apps/bdev/package.blood",
    "apps/bdev/src/main.blood",
    "contracts/v1/bdev-contract.schema.json",
    "contracts/v1/bdev-state.schema.json",
    "examples/bdev-workflow.md",
    "tests/redaction_secret_fixture.json",
    "package.lock",
    ".env.example",
    "apps/bdev-tm",
    "apps/bdev-tm/example.txt",
    "apps/dist/example.txt",
]

MUST_BE_IGNORED = [
    ".env",
    ".env.local",
    ".envrc",
    ".pgpass",
    "." + "captains/OPERATIONS.md",
    ".auth/state.json",
    "foo.sqlite3-wal",
    "foo.sqlite3-shm",
    "foo.db-journal",
    "storageState.json",
    "bdev-tm",
    "bdev",
    "blood-time-machine",
    "dist/bundle.js",
    ".btm/state.json",
    ".bdev/cache.db",
    "debug.log",
]

FORBIDDEN_PATH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("forbidden_env_file", re.compile(r"(^|/)\.env($|\.(?!example$))")),
    ("forbidden_envrc", re.compile(r"(^|/)\.envrc$")),
    ("forbidden_pgpass", re.compile(r"(^|/)\.pgpass$")),
    ("forbidden_captains_path", re.compile(r"(^|/)\." + r"captains(/|$)")),
    ("forbidden_auth_path", re.compile(r"(^|/)\.auth(/|$)")),
    ("forbidden_storage_state", re.compile(r"(^|/)storageState.*\.json$")),
    ("forbidden_private_key_file", re.compile(r"\.(pem|key|p12)$")),
    ("forbidden_database_capture", re.compile(r"\.(sqlite|sqlite3|db|dump)(-wal|-shm|-journal)?$")),
    ("forbidden_journal_file", re.compile(r"-journal$")),
]

# Patterns are built cleanly without embedding live secrets or private addresses.
CONTENT_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "tailscale_cgnat_ip",
        re.compile(r"\b100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
    ),
    (
        "rfc1918_private_ip",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            r"|172\.(?:1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}"
            r"|192\.168\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
    (
        "tailscale_magicdns",
        re.compile(r"\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.ts\.net\b"),
    ),
    (
        "private_home_path",
        re.compile(r"(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\)"),
    ),
    (
        "private_captains_reference",
        re.compile(r"\." + r"captains/"),
    ),
    (
        "pem_private_key",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "generic_api_token",
        re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b"),
    ),
    (
        "db_url_with_password",
        re.compile(r"\b(?:postgres|postgresql|mysql|redis|mongodb)://[^/\s:@]+:[^/\s@]+@"),
    ),
    (
        "raw_cookie_header",
        re.compile(r"(?i)\b(?:set-)?cookie\s*:\s*[^;\r\n=]{2,}=[^;\r\n]{6,}"),
    ),
    (
        "raw_jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "playwright_storage_state_dump",
        re.compile(r'"cookies"\s*:\s*\[\s*\{[^}]*"(?:httpOnly|sameSite|value)"', re.DOTALL),
    ),
]

# Only .gitignore legitimately contains the literal ignore pattern for that private directory.
CAPTAINS_REF_ALLOWED_PATHS = {
    ".gitignore",
}


def check_ignore(path: str) -> bool:
    proc = subprocess.run(
        ["git", "check-ignore", "--no-index", "--quiet", path],
        cwd=str(REPO_ROOT),
        capture_output=True,
        check=False,
    )
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    raise RuntimeError(
        f"git check-ignore failed for {path!r} (rc={proc.returncode}): {proc.stderr.decode('utf-8', 'replace')}"
    )


def run_gitignore_regression() -> list[str]:
    errors: list[str] = []
    for path in MUST_NOT_BE_IGNORED:
        if check_ignore(path):
            errors.append(f".gitignore unexpectedly ignores {path!r}")
    for path in MUST_BE_IGNORED:
        if not check_ignore(path):
            errors.append(f".gitignore failed to ignore {path!r}")
    return errors


def scan_path_and_text(rel_path: str, text: str) -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    for rule_id, pattern in FORBIDDEN_PATH_PATTERNS:
        if pattern.search(rel_path):
            findings.append((rule_id, f"forbidden tracked path: {rel_path}"))

    for rule_id, pattern in CONTENT_RULES:
        if rule_id == "private_captains_reference" and rel_path in CAPTAINS_REF_ALLOWED_PATHS:
            continue
        match = pattern.search(text)
        if match:
            line_no = text.count("\n", 0, match.start()) + 1
            findings.append((rule_id, f"{rel_path}:{line_no}: matched {rule_id}"))
    return findings


def scan_committed_repo() -> list[tuple[str, str]]:
    proc = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        check=True,
    )
    tracked = [p.decode("utf-8") for p in proc.stdout.split(b"\x00") if p]
    findings: list[tuple[str, str]] = []
    for rel_path in tracked:
        full_path = REPO_ROOT / rel_path
        if not full_path.is_file():
            continue
        raw = full_path.read_bytes()
        if b"\x00" in raw:
            # Binary file: still check path rules
            for rule_id, pattern in FORBIDDEN_PATH_PATTERNS:
                if pattern.search(rel_path):
                    findings.append((rule_id, f"forbidden tracked path: {rel_path}"))
            continue
        text = raw.decode("utf-8", errors="replace")
        findings.extend(scan_path_and_text(rel_path, text))
    return findings


def run_canary_self_test() -> tuple[int, list[str]]:
    # Construct every canary dynamically so this file itself contains zero matches.
    canaries: list[tuple[str, str, str]] = [
        (
            "tailscale_cgnat_ip",
            "docs/canary.txt",
            f"host = {100}.{77}.{42}.{9}\n",
        ),
        (
            "rfc1918_private_ip",
            "docs/canary.txt",
            f"lan = {192}.{168}.{1}.{50}\n",
        ),
        (
            "tailscale_magicdns",
            "docs/canary.txt",
            "host = my-box.tail9999." + "ts." + "net\n",
        ),
        (
            "private_home_path",
            "docs/canary.txt",
            "path = /" + "Users" + "/alice/workspace/project\n",
        ),
        (
            "private_home_path",
            "docs/canary.txt",
            "path = /" + "home" + "/alice/workspace/project\n",
        ),
        (
            "private_captains_reference",
            "docs/canary.txt",
            "notes = ." + "captains/OPERATIONS.md\n",
        ),
        (
            "pem_private_key",
            "docs/canary.txt",
            "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nAAAA\n",
        ),
        (
            "github_token",
            "docs/canary.txt",
            "token = ghp_" + "0123456789abcdef0123456789abcdef0123\n",
        ),
        (
            "aws_access_key",
            "docs/canary.txt",
            "key = AKIA" + "IOSFODNN7EXAMPLE\n",
        ),
        (
            "generic_api_token",
            "docs/canary.txt",
            "key = sk-" + "live1234567890abcdef1234567890\n",
        ),
        (
            "db_url_with_password",
            "docs/canary.txt",
            "db = postgres" + "://appuser:topsecret@db.example:5432/app\n",
        ),
        (
            "raw_cookie_header",
            "docs/canary.txt",
            "Cookie" + ": session_id=abc123def456\n",
        ),
        (
            "raw_jwt_token",
            "docs/canary.txt",
            "auth = eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n",
        ),
        (
            "playwright_storage_state_dump",
            "docs/canary.txt",
            '{"coo' + 'kies": [{"name": "sid", "value": "abc123", "httpOnly": true}], "origins": []}\n',
        ),
        (
            "forbidden_env_file",
            ".env",
            "APP_MODE=dev\n",
        ),
        (
            "forbidden_captains_path",
            "." + "captains/OPERATIONS.md",
            "internal note\n",
        ),
        (
            "forbidden_storage_state",
            "storageState.json",
            "{}\n",
        ),
    ]

    errors: list[str] = []
    for expected_rule, rel_path, sample in canaries:
        found_rules = {rule for rule, _ in scan_path_and_text(rel_path, sample)}
        if expected_rule not in found_rules:
            errors.append(
                f"canary self-test MISSED {expected_rule!r} on {rel_path!r} (got {sorted(found_rules)})"
            )

    # Clean control sample must produce zero findings.
    control_findings = scan_path_and_text(
        "contracts/v1/fixtures/valid/cli_version_envelope.json",
        '{"contract":"blood-suite/v1","schema_version":"1.0.0","product":"time-machine","command":"version","status":"ok","ok":true}\n',
    )
    if control_findings:
        errors.append(f"canary self-test false positive on benign control: {control_findings}")

    return len(canaries), errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Run .gitignore, secret/leak scan, and canary self-test.")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run only the synthetic canary self-test.",
    )
    args = parser.parse_args()

    canary_count, canary_errors = run_canary_self_test()
    if canary_errors:
        for err in canary_errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print(f"OK: synthetic canary self-test caught all {canary_count}/{canary_count} planted leaks (0 false positives)")
    if args.self_test:
        return 0

    ignore_errors = run_gitignore_regression()
    if ignore_errors:
        for err in ignore_errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print(
        f"OK: .gitignore regression verified {len(MUST_NOT_BE_IGNORED)} allowed and {len(MUST_BE_IGNORED)} ignored paths"
    )

    repo_findings = scan_committed_repo()
    if repo_findings:
        for _, msg in repo_findings:
            print(f"FAIL: leak scan finding: {msg}", file=sys.stderr)
        return 1
    print("OK: committed-content leak scan found 0 private/secret findings across tracked files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
