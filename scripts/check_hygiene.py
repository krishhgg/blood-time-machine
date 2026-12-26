#!/usr/bin/env python3
"""Repository hygiene verifier for Blood Time Machine.

Runs three fail-closed checks:
1. Synthetic canary self-test proving every rule and the real git-blob scanner
   catch planted leaks (including deleted intermediate-commit secrets and symlinks).
2. `.gitignore` regression suite via `git check-ignore --no-index`.
3. Committed git-blob path and content leak scanner across `base..HEAD` commits,
   the current `HEAD` tree, and any staged git index blobs.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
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


def _git(repo: Path, args: list[str], check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        check=check,
    )


def check_ignore(path: str, repo: Path = REPO_ROOT) -> bool:
    proc = _git(repo, ["check-ignore", "--no-index", "--quiet", path], check=False)
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    raise RuntimeError(
        f"git check-ignore failed for {path!r} (rc={proc.returncode}): {proc.stderr.decode('utf-8', 'replace')}"
    )


def run_gitignore_regression(repo: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    for path in MUST_NOT_BE_IGNORED:
        if check_ignore(path, repo):
            errors.append(f".gitignore unexpectedly ignores {path!r}")
    for path in MUST_BE_IGNORED:
        if not check_ignore(path, repo):
            errors.append(f".gitignore failed to ignore {path!r}")
    return errors


def scan_path_and_text(rel_path: str, text: str, source_label: str = "") -> list[tuple[str, str]]:
    prefix = f"[{source_label}] " if source_label else ""
    findings: list[tuple[str, str]] = []
    for rule_id, pattern in FORBIDDEN_PATH_PATTERNS:
        if pattern.search(rel_path):
            findings.append((rule_id, f"{prefix}forbidden path: {rel_path}"))

    for rule_id, pattern in CONTENT_RULES:
        if rule_id == "private_captains_reference" and rel_path in CAPTAINS_REF_ALLOWED_PATHS:
            continue
        match = pattern.search(text)
        if match:
            line_no = text.count("\n", 0, match.start()) + 1
            findings.append((rule_id, f"{prefix}{rel_path}:{line_no}: matched {rule_id}"))
    return findings


def _resolve_base_commit(repo: Path, base_ref: str | None) -> str | None:
    candidates: list[str] = []
    if base_ref:
        candidates.append(base_ref)
    gh_base = os.environ.get("GITHUB_BASE_REF")
    if gh_base:
        candidates.extend([f"origin/{gh_base}", gh_base])
    candidates.extend(["origin/main", "main"])

    for ref in candidates:
        verify = _git(repo, ["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], check=False)
        if verify.returncode != 0:
            continue
        mb = _git(repo, ["merge-base", ref, "HEAD"], check=False)
        if mb.returncode == 0:
            sha = mb.stdout.decode("utf-8").strip()
            if sha:
                return sha
    return None


def _parse_ls_tree_z(raw: bytes) -> list[tuple[str, str, str, str]]:
    entries: list[tuple[str, str, str, str]] = []
    for rec in raw.split(b"\x00"):
        if not rec:
            continue
        meta_b, path_b = rec.split(b"\t", 1)
        mode, obj_type, sha = meta_b.decode("utf-8").split(" ")
        rel_path = path_b.decode("utf-8", errors="replace")
        entries.append((mode, obj_type, sha, rel_path))
    return entries


def _parse_ls_files_stage_z(raw: bytes) -> list[tuple[str, str, str]]:
    entries: list[tuple[str, str, str]] = []
    for rec in raw.split(b"\x00"):
        if not rec:
            continue
        meta_b, path_b = rec.split(b"\t", 1)
        parts = meta_b.decode("utf-8").split(" ")
        mode, sha = parts[0], parts[1]
        rel_path = path_b.decode("utf-8", errors="replace")
        entries.append((mode, sha, rel_path))
    return entries


def scan_git_blobs(
    repo: Path = REPO_ROOT,
    base_ref: str | None = None,
    include_index: bool = True,
) -> tuple[int, int, list[tuple[str, str]]]:
    """Scan all unique git blobs in `base..HEAD`, current `HEAD`, and staged index."""
    head_sha = _git(repo, ["rev-parse", "HEAD"]).stdout.decode("utf-8").strip()
    base_sha = _resolve_base_commit(repo, base_ref)

    commits: list[str] = [head_sha]
    if base_sha and base_sha != head_sha:
        rev_out = _git(repo, ["rev-list", f"{base_sha}..{head_sha}"]).stdout.decode("utf-8")
        for line in rev_out.splitlines():
            sha = line.strip()
            if sha and sha not in commits:
                commits.append(sha)

    seen_blobs: set[tuple[str, str]] = set()
    findings: list[tuple[str, str]] = []

    def inspect_blob(mode: str, blob_sha: str, rel_path: str, source_label: str) -> None:
        key = (blob_sha, rel_path)
        if key in seen_blobs:
            return
        seen_blobs.add(key)

        raw = _git(repo, ["cat-file", "blob", blob_sha]).stdout
        # Always check forbidden path rules even for binary blobs and symlinks.
        if mode == "120000":
            target = raw.decode("utf-8", errors="replace").strip()
            findings.extend(scan_path_and_text(rel_path, target, source_label=f"{source_label} symlink"))
            if target.startswith("/") or ".." in Path(target).parts:
                # Check if symlink points to a sensitive path outside the repository.
                for rule_id, pattern in FORBIDDEN_PATH_PATTERNS:
                    if pattern.search(target):
                        findings.append(
                            (rule_id, f"[{source_label} symlink] {rel_path} -> {target}: matched {rule_id}")
                        )
            return

        if b"\x00" in raw:
            for rule_id, pattern in FORBIDDEN_PATH_PATTERNS:
                if pattern.search(rel_path):
                    findings.append((rule_id, f"[{source_label}] forbidden binary path: {rel_path}"))
            return

        text = raw.decode("utf-8", errors="replace")
        findings.extend(scan_path_and_text(rel_path, text, source_label=source_label))

    for commit in commits:
        short = commit[:12]
        tree_raw = _git(repo, ["ls-tree", "-r", "-z", commit]).stdout
        for mode, obj_type, sha, rel_path in _parse_ls_tree_z(tree_raw):
            if obj_type != "blob":
                continue
            inspect_blob(mode, sha, rel_path, source_label=f"commit:{short}")

    if include_index:
        stage_raw = _git(repo, ["ls-files", "--stage", "-z"]).stdout
        for mode, sha, rel_path in _parse_ls_files_stage_z(stage_raw):
            inspect_blob(mode, sha, rel_path, source_label="index")

    return len(commits), len(seen_blobs), findings


def _run_git_blob_canary_test() -> list[str]:
    """Proves real git-blob scanning catches deleted intermediate secrets and symlinks."""
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="btm-hygiene-canary-") as tmp:
        repo = Path(tmp)
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Hygiene Canary",
            "GIT_AUTHOR_EMAIL": "canary@example.invalid",
            "GIT_COMMITTER_NAME": "Hygiene Canary",
            "GIT_COMMITTER_EMAIL": "canary@example.invalid",
        }

        def run_git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=str(repo), env=env, capture_output=True, check=True)

        run_git("init", "-b", "main")
        (repo / "README.md").write_text("clean baseline\n", encoding="utf-8")
        run_git("add", "README.md")
        run_git("commit", "-m", "base")

        # Clean branch check: must report 0 findings.
        run_git("checkout", "-b", "clean-branch")
        (repo / "notes.txt").write_text("safe content\n", encoding="utf-8")
        run_git("add", "notes.txt")
        run_git("commit", "-m", "clean change")
        _, _, clean_findings = scan_git_blobs(repo, base_ref="main")
        if clean_findings:
            errors.append(f"git-blob canary false positive on clean repo: {clean_findings}")

        # Leaky intermediate commit followed by deletion in HEAD.
        run_git("checkout", "-b", "leaky-branch", "main")
        leaked_token = "ghp_" + "0123456789abcdef0123456789abcdef0123"
        (repo / "leaked.txt").write_text(f"token = {leaked_token}\n", encoding="utf-8")
        symlink_target = "/" + "Users" + "/alice/.env"
        os.symlink(symlink_target, repo / "escape_link")
        run_git("add", "leaked.txt", "escape_link")
        run_git("commit", "-m", "intermediate commit with deleted leak and symlink")

        # Delete both in HEAD so working tree and HEAD appear clean.
        run_git("rm", "leaked.txt", "escape_link")
        run_git("commit", "-m", "delete leaked artifacts")

        commits_n, _, leaky_findings = scan_git_blobs(repo, base_ref="main")
        found_rules = {rule for rule, _ in leaky_findings}
        if commits_n < 2:
            errors.append(f"git-blob canary scanned only {commits_n} commit(s), expected >= 2")
        if "github_token" not in found_rules:
            errors.append(
                f"git-blob canary MISSED deleted intermediate-commit github_token (got {sorted(found_rules)})"
            )
        if "private_home_path" not in found_rules:
            errors.append(
                f"git-blob canary MISSED deleted intermediate-commit symlink private_home_path (got {sorted(found_rules)})"
            )
        if "forbidden_env_file" not in found_rules:
            errors.append(
                f"git-blob canary MISSED deleted intermediate-commit symlink forbidden_env_file (got {sorted(found_rules)})"
            )
    return errors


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

    # Real temporary git repo canary proving deleted intermediate-commit blobs and symlinks are caught.
    errors.extend(_run_git_blob_canary_test())

    return len(canaries) + 3, errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Run .gitignore, git-blob leak scan, and canary self-test.")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run only the synthetic canary self-test.",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Optional git base ref for commit-range blob scanning (defaults to origin/$GITHUB_BASE_REF or origin/main).",
    )
    args = parser.parse_args()

    canary_count, canary_errors = run_canary_self_test()
    if canary_errors:
        for err in canary_errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print(
        f"OK: synthetic canary self-test caught all {canary_count}/{canary_count} planted leaks (including deleted git blobs and symlinks, 0 false positives)"
    )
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

    commits_scanned, blobs_scanned, repo_findings = scan_git_blobs(
        REPO_ROOT, base_ref=args.base_ref, include_index=True
    )
    if repo_findings:
        for _, msg in repo_findings:
            print(f"FAIL: leak scan finding: {msg}", file=sys.stderr)
        return 1
    print(
        f"OK: committed git-blob leak scan checked {commits_scanned} commit(s) and {blobs_scanned} unique blob(s) with 0 findings"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
