#!/usr/bin/env python3
"""Isolated end-to-end verification helper for Blood Time Machine (bdev-tm).

Implements the pstack verification lifecycle for the bdev-tm CLI:
  - launch:  Atomically claim a fresh <run-dir> and <evidence-dir>, build bdev-tm
             into <run-dir>/bin/bdev-tm without touching repo-root ./bdev-tm or
             human edits, and clean up partial <run-dir> on build failure.
  - doctor:  Read-only readiness check verifying ownership, HEAD revision, binary
             SHA-256, version JSON contract conformance, and zero mutations.
  - drive:   Exercise all mapped feature groups (171 cases across 6 groups: 148
             CLI cases + 23 contract linkage parity cases; 109 positive JSON
             schema checks) with strict RFC 8259 parsing (rejecting duplicate
             keys and NaN/Infinity constants), per-invocation SHA-256 content
             fingerprinting, and pre-write hygiene gating.
  - exec:    Run a single isolated bdev-tm command with HEAD verification,
             optional --expect-exit/--expect-json assertions, timeout capture,
             and strict single-component --case path validation.
  - cleanup: Re-verify non-symlink (st_dev, st_ino) and run_id ownership before
             deleting <run-dir> while preserving <evidence-dir>.
  - all:     Run launch -> doctor -> drive inside try/finally so cleanup always
             removes only a run directory claimed by this invocation.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import traceback
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


HELPER_PATH = Path(__file__).resolve()
REPO_ROOT = HELPER_PATH.parents[4]
SCRIPTS_DIR = REPO_ROOT / "scripts"

if not (REPO_ROOT / "workspace.blood").is_file():
    raise RuntimeError("verify_cli.py could not locate repository root (missing workspace.blood)")

sys.dont_write_bytecode = True
sys.path.insert(0, str(SCRIPTS_DIR))
import check_hygiene  # noqa: E402
import validate_contracts  # noqa: E402


EXPECTED_BINARY_NAME = "bdev-tm"
EXPECTED_CLI_VERSION = "0.1.0-alpha.1"
EXPECTED_TOOLCHAIN_VERSION = "0.0.23"
EXPECTED_CONTRACT_NAME = "blood-suite/v1"
EXPECTED_SCHEMA_VERSION = "1.0.0"

RUN_MARKER_FILENAME = ".btm-verify-run.json"
RUN_MARKER_KIND = "blood-time-machine-verify-run"
RUN_MARKER_VERSION = 2

EVIDENCE_MARKER_FILENAME = ".btm-verify-evidence.json"
EVIDENCE_MARKER_KIND = "blood-time-machine-verify-evidence"
EVIDENCE_MARKER_VERSION = 2

LOGICAL_BINARY_PATH = "<run-dir>/bin/bdev-tm"

CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
RUN_ID_RE = re.compile(r"^run_[0-9a-f]{24}\Z")

CREDENTIAL_FLAG_NAMES_RE = re.compile(
    r"^--(?:password|passwd|pass|token|secret|api[-_]?key|apikey|auth(?:[-_]?token)?|access[-_]?token|refresh[-_]?token|bearer|cookie|session[-_]?id)\Z",
    re.IGNORECASE,
)

# Additional pre-write leak detectors evaluated on every individual raw string leaf
# BEFORE outer JSON escaping (catching embedded JSON dumps and credential-style args).
EXTRA_PREWRITE_HYGIENE_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "credential_cli_argument",
        re.compile(
            r"(?i)(?:^|[\s'\"])(?:--(?:password|passwd|pass|token|secret|api[-_]?key|apikey|auth(?:[-_]?token)?|access[-_]?token|refresh[-_]?token|bearer|cookie|session[-_]?id)\s*(?:=|\s+)\S+|(?:password|passwd|secret|api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|token)\s*=\s*\S+)"
        ),
    ),
    (
        "authorization_header",
        re.compile(r"(?i)\bauthorization\s*:\s*\S+"),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{6,}"),
    ),
    (
        "cookie_header",
        re.compile(r"(?i)\b(?:set-)?cookie\s*:\s*[^;\r\n=]{1,}=[^;\r\n]{1,}"),
    ),
    (
        "browser_storage_json",
        re.compile(
            r'(?:"cookies"\s*:\s*\[\s*\{|"(?:origins|localStorage|sessionStorage)"\s*:\s*\[)',
            re.DOTALL,
        ),
    ),
]

# Documented safe exclusion list for working-tree fingerprinting: excludes git
# internals and compiler/tool build caches while hashing all tracked, modified,
# and untracked source/user files (including any repo-root ./bdev-tm binary).
REPO_EXCLUDED_DIR_NAMES = frozenset(
    {
        ".git",
        ".blood",
        "__pycache__",
        "node_modules",
        ".pnpm-store",
    }
)
REPO_EXCLUDED_TOP_LEVEL_DIRS = frozenset({"target", "build", "dist", "out"})
REPO_EXCLUDED_FILE_SUFFIXES = (".k2", ".pyc")

ALLOWED_EVIDENCE_TOP_LEVEL_ENTRIES = frozenset(
    {
        EVIDENCE_MARKER_FILENAME,
        "launch.json",
        "doctor.json",
        "cleanup.json",
        "summary.json",
        "summary.md",
        "hygiene-block.json",
        "features",
        "exec",
    }
)

PLANNED_COMMANDS = [
    "undo",
    "fork",
    "diff",
    "verify",
    "capture",
    "history",
    "apply",
    "ui",
    "mcp",
]

ALL_COMMANDS = ["save", "restore", *PLANNED_COMMANDS, "version", "help"]

FEATURE_IDS = [
    "cli-version-help-json",
    "cli-malformed-arguments",
    "cli-unsupported-commands",
    "cli-save",
    "cli-restore",
    "contract-linkage-parity",
]


class VerificationError(RuntimeError):
    """Raised when a verification lifecycle or safety check fails."""


class HygieneBlockError(VerificationError):
    """Raised when the pre-write hygiene gate blocks a raw leak before persistence."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_run_id() -> str:
    return f"run_{uuid.uuid4().hex[:24]}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def validate_case_id(case_id: str) -> str:
    """Enforce strict single-component case identifiers (no traversal or separators)."""
    if (
        not case_id
        or "\x00" in case_id
        or "/" in case_id
        or "\\" in case_id
        or ".." in case_id
        or not CASE_ID_RE.fullmatch(case_id)
    ):
        raise VerificationError(
            "Invalid --case identifier: must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ without '..' or path separators"
        )
    return case_id


def _normalize_darwin_system_prefix(path: Path) -> Path:
    """Map macOS root-level /tmp and /var system symlinks to /private/* before walking."""
    if sys.platform != "darwin":
        return path
    parts = path.parts
    if len(parts) >= 2 and parts[0] == "/" and parts[1] in {"tmp", "var"}:
        root_link = Path("/") / parts[1]
        try:
            if root_link.is_symlink() and os.readlink(root_link) == f"private/{parts[1]}":
                return Path("/private", *parts[1:])
        except OSError:
            pass
    return path


def _assert_no_symlink_in_path(raw_path: Path, label: str) -> Path:
    """Reject symlinks at the target path or any existing parent component."""
    if "\x00" in str(raw_path):
        raise VerificationError(f"Refusing NUL byte in {label}")
    if ".." in raw_path.parts:
        raise VerificationError(f"Refusing '..' component in {label}")

    abs_path = Path(os.path.abspath(str(raw_path)))
    checked_path = _normalize_darwin_system_prefix(abs_path)

    cur = Path("/")
    for part in checked_path.parts[1:]:
        cur = cur / part
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise VerificationError(f"Refusing symlink component in {label}")
    return checked_path


def assert_tree_has_no_symlinks(root: Path, label: str) -> None:
    """Walk an existing directory tree without following symlinks and reject any symlink."""
    if not os.path.lexists(root):
        return
    root_st = os.lstat(root)
    if stat.S_ISLNK(root_st.st_mode):
        raise VerificationError(f"Refusing symlinked {label}")
    if not stat.S_ISDIR(root_st.st_mode):
        return

    stack = [root]
    while stack:
        current = stack.pop()
        with os.scandir(current) as it:
            for entry in it:
                st = os.lstat(entry.path)
                if stat.S_ISLNK(st.st_mode):
                    raise VerificationError(f"Refusing symlink inside {label}")
                if stat.S_ISDIR(st.st_mode):
                    stack.append(Path(entry.path))


def is_same_or_child(path: Path, base: Path) -> bool:
    resolved_path = path.resolve()
    resolved_base = base.resolve()
    return resolved_path == resolved_base or resolved_base in resolved_path.parents


def _forbidden_roots() -> set[Path]:
    roots = {
        Path("/").resolve(),
        Path.home().resolve(),
        Path(tempfile.gettempdir()).resolve(),
    }
    for candidate in ("/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp"):
        p = Path(candidate)
        if p.exists():
            roots.add(p.resolve())
    return roots


def validate_directory_boundaries(
    run_dir: Path,
    evidence_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> tuple[Path, Path]:
    """Fail-closed validation ensuring run_dir and evidence_dir are safe, non-symlink, and disjoint."""
    checked_run = _assert_no_symlink_in_path(run_dir, "--run-dir")
    checked_evidence = _assert_no_symlink_in_path(evidence_dir, "--evidence-dir")

    resolved_run = checked_run.resolve()
    resolved_evidence = checked_evidence.resolve()
    resolved_repo = repo_root.resolve()
    forbidden = _forbidden_roots()

    if resolved_run in forbidden:
        raise VerificationError("Refusing unsafe top-level directory as --run-dir")
    if resolved_evidence in forbidden:
        raise VerificationError("Refusing unsafe top-level directory as --evidence-dir")

    if is_same_or_child(resolved_run, resolved_repo) or is_same_or_child(resolved_repo, resolved_run):
        raise VerificationError("--run-dir must be outside the repository working tree")
    if is_same_or_child(resolved_evidence, resolved_repo) or is_same_or_child(resolved_repo, resolved_evidence):
        raise VerificationError("--evidence-dir must be outside the repository working tree")

    if is_same_or_child(resolved_evidence, resolved_run) or is_same_or_child(resolved_run, resolved_evidence):
        raise VerificationError("--evidence-dir and --run-dir must be strictly disjoint")

    return checked_run, checked_evidence


def sanitize_text(
    text: str,
    run_dir: Path,
    evidence_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> str:
    """Replace local filesystem paths with logical placeholders before inspection."""
    candidates = [
        (str(run_dir), "<run-dir>"),
        (str(run_dir.resolve()), "<run-dir>"),
        (str(evidence_dir), "<evidence-dir>"),
        (str(evidence_dir.resolve()), "<evidence-dir>"),
        (str(repo_root), "<repo-root>"),
        (str(repo_root.resolve()), "<repo-root>"),
        (str(Path.home()), "<home>"),
        (str(Path.home().resolve()), "<home>"),
    ]
    seen: set[str] = set()
    replacements: list[tuple[str, str]] = []
    for raw, label in sorted(candidates, key=lambda item: len(item[0]), reverse=True):
        if raw and raw not in seen:
            seen.add(raw)
            replacements.append((raw, label))

    out = text
    for raw, label in replacements:
        out = out.replace(raw, label)
    return out


def sanitize_value(
    value: Any,
    run_dir: Path,
    evidence_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> Any:
    if isinstance(value, str):
        return sanitize_text(value, run_dir, evidence_dir, repo_root)
    if isinstance(value, list):
        return [sanitize_value(item, run_dir, evidence_dir, repo_root) for item in value]
    if isinstance(value, dict):
        return {
            sanitize_text(str(k), run_dir, evidence_dir, repo_root): sanitize_value(
                v, run_dir, evidence_dir, repo_root
            )
            for k, v in value.items()
        }
    return value


def _open_dir_nofollow(path: Path, label: str) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise VerificationError(f"Refusing symlink or non-directory for {label}") from exc
        raise VerificationError(f"Cannot open {label}: {exc.strerror or exc}") from exc
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        os.close(fd)
        raise VerificationError(f"{label} is not a directory")
    return fd, st


def _read_regular_json_in_dir(dir_fd: int, filename: str, label: str) -> Any:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(filename, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise VerificationError(f"Refusing symlinked {label}") from exc
        raise VerificationError(f"Missing or unreadable {label}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VerificationError(f"{label} is not a regular file")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            return validate_contracts.loads_strict_json(fh.read())
    except (
        json.JSONDecodeError,
        validate_contracts.DuplicateKeyError,
        validate_contracts.NonFiniteJsonConstantError,
    ) as exc:
        raise VerificationError(f"Malformed JSON in {label}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write while persisting evidence file")
        view = view[written:]


def _atomic_write_in_dir(
    dir_fd: int,
    filename: str,
    text: str,
    *,
    exclusive: bool = False,
    mode: int = 0o644,
) -> None:
    if "/" in filename or "\\" in filename or filename in {"", ".", ".."} or "\x00" in filename:
        raise VerificationError("Invalid single-component filename for evidence write")

    data = text.encode("utf-8")
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    if exclusive:
        fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, mode, dir_fd=dir_fd)
        try:
            _write_all(fd, data)
            os.fsync(fd)
        except Exception:
            os.close(fd)
            fd = -1
            try:
                os.unlink(filename, dir_fd=dir_fd)
            except OSError:
                pass
            raise
        finally:
            if fd >= 0:
                os.close(fd)
        return

    try:
        existing_st = os.lstat(filename, dir_fd=dir_fd)
        if stat.S_ISLNK(existing_st.st_mode):
            raise VerificationError(f"Refusing to overwrite symlinked file {filename!r}")
        if not stat.S_ISREG(existing_st.st_mode):
            raise VerificationError(f"Refusing to overwrite non-regular file {filename!r}")
    except FileNotFoundError:
        pass

    tmp_name = f".tmp-{os.getpid()}-{uuid.uuid4().hex[:12]}"
    fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, mode, dir_fd=dir_fd)
    try:
        _write_all(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def _create_dir_chain_nofollow(target: Path, label: str) -> None:
    """Create target directory chain safely, rejecting any symlink component."""
    checked = _assert_no_symlink_in_path(target, label)
    cur = Path("/")
    for part in checked.parts[1:]:
        cur = cur / part
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise VerificationError(f"Refusing symlink component in {label}")
            if not stat.S_ISDIR(st.st_mode):
                raise VerificationError(f"Non-directory component blocks {label}")
        else:
            os.mkdir(cur, 0o755)


def claim_fresh_run_dir(run_dir: Path, run_id: str) -> tuple[int, int]:
    """Atomically claim a fresh empty --run-dir bound to (st_dev, st_ino) and run_id."""
    checked = _assert_no_symlink_in_path(run_dir, "--run-dir")
    _create_dir_chain_nofollow(checked.parent, "--run-dir parent")

    if os.path.lexists(checked):
        st_l = os.lstat(checked)
        if stat.S_ISLNK(st_l.st_mode) or not stat.S_ISDIR(st_l.st_mode):
            raise VerificationError("Refusing non-directory or symlinked --run-dir")
    else:
        os.mkdir(checked, 0o700)

    run_fd, run_st = _open_dir_nofollow(checked, "--run-dir")
    try:
        if os.listdir(run_fd):
            raise VerificationError(
                "Refusing to launch into non-empty --run-dir (even if it contains an existing marker)"
            )
        marker = {
            "marker_kind": RUN_MARKER_KIND,
            "marker_version": RUN_MARKER_VERSION,
            "run_id": run_id,
            "run_dir_dev": run_st.st_dev,
            "run_dir_ino": run_st.st_ino,
            "state": "launching",
            "created_at": utc_now_iso(),
        }
        rendered = json.dumps(marker, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        try:
            _atomic_write_in_dir(run_fd, RUN_MARKER_FILENAME, rendered, exclusive=True, mode=0o600)
        except FileExistsError as exc:
            raise VerificationError("Refusing to adopt pre-existing run marker in --run-dir") from exc
        return run_st.st_dev, run_st.st_ino
    finally:
        os.close(run_fd)


def update_run_marker(run_dir: Path, expected_run_id: str, expected_identity: tuple[int, int], marker: dict[str, Any]) -> None:
    """Verify run_dir identity and atomically update .btm-verify-run.json."""
    checked = _assert_no_symlink_in_path(run_dir, "--run-dir")
    run_fd, run_st = _open_dir_nofollow(checked, "--run-dir")
    try:
        if (run_st.st_dev, run_st.st_ino) != expected_identity:
            raise VerificationError("--run-dir identity changed during launch")
        existing = _read_regular_json_in_dir(run_fd, RUN_MARKER_FILENAME, RUN_MARKER_FILENAME)
        if existing.get("run_id") != expected_run_id:
            raise VerificationError("--run-dir ownership changed during launch")
        rendered = json.dumps(marker, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        _atomic_write_in_dir(run_fd, RUN_MARKER_FILENAME, rendered, exclusive=False, mode=0o600)
    finally:
        os.close(run_fd)


def load_verified_run_marker(
    run_dir: Path,
    *,
    require_ready: bool = True,
    expected_run_id: str | None = None,
    expected_identity: tuple[int, int] | None = None,
) -> tuple[dict[str, Any], tuple[int, int]]:
    """Open --run-dir with O_NOFOLLOW and strictly verify (st_dev, st_ino), run_id, and marker."""
    checked = _assert_no_symlink_in_path(run_dir, "--run-dir")
    run_fd, run_st = _open_dir_nofollow(checked, "--run-dir")
    try:
        identity = (run_st.st_dev, run_st.st_ino)
        if expected_identity is not None and identity != expected_identity:
            raise VerificationError("--run-dir device/inode identity does not match claimed directory")
        marker = _read_regular_json_in_dir(run_fd, RUN_MARKER_FILENAME, RUN_MARKER_FILENAME)
        if not isinstance(marker, dict):
            raise VerificationError("Invalid run ownership marker structure")
        if marker.get("marker_kind") != RUN_MARKER_KIND or marker.get("marker_version") != RUN_MARKER_VERSION:
            raise VerificationError("Invalid or foreign run ownership marker in --run-dir")
        run_id = marker.get("run_id")
        if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
            raise VerificationError("Invalid run_id in run ownership marker")
        if marker.get("run_dir_dev") != identity[0] or marker.get("run_dir_ino") != identity[1]:
            raise VerificationError(
                "Run ownership marker (st_dev, st_ino) does not match --run-dir; refusing foreign/copied marker"
            )
        if expected_run_id is not None and run_id != expected_run_id:
            raise VerificationError("Run ownership marker run_id does not match claimed run")
        if require_ready and marker.get("state") != "ready":
            raise VerificationError(
                f"Run directory is not ready (state={marker.get('state')!r}); clean up and re-run `--mode launch`"
            )
        return marker, identity
    finally:
        os.close(run_fd)


def claim_fresh_evidence_dir(
    evidence_dir: Path,
    run_id: str,
    run_dir_identity: tuple[int, int],
) -> tuple[int, int]:
    """Claim a fresh (missing or empty) --evidence-dir paired to (run_id, run_dir_dev, run_dir_ino)."""
    checked = _assert_no_symlink_in_path(evidence_dir, "--evidence-dir")
    _create_dir_chain_nofollow(checked.parent, "--evidence-dir parent")

    if os.path.lexists(checked):
        st_l = os.lstat(checked)
        if stat.S_ISLNK(st_l.st_mode) or not stat.S_ISDIR(st_l.st_mode):
            raise VerificationError("Refusing non-directory or symlinked --evidence-dir")
    else:
        os.mkdir(checked, 0o755)

    ev_fd, ev_st = _open_dir_nofollow(checked, "--evidence-dir")
    try:
        if os.listdir(ev_fd):
            raise VerificationError(
                "Refusing to overwrite non-empty --evidence-dir on launch (preserve existing files and prior proof)"
            )
        marker = {
            "marker_kind": EVIDENCE_MARKER_KIND,
            "marker_version": EVIDENCE_MARKER_VERSION,
            "run_id": run_id,
            "run_dir_dev": run_dir_identity[0],
            "run_dir_ino": run_dir_identity[1],
            "evidence_dir_dev": ev_st.st_dev,
            "evidence_dir_ino": ev_st.st_ino,
            "created_at": utc_now_iso(),
        }
        rendered = json.dumps(marker, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        try:
            _atomic_write_in_dir(ev_fd, EVIDENCE_MARKER_FILENAME, rendered, exclusive=True, mode=0o644)
        except FileExistsError as exc:
            raise VerificationError("Refusing to adopt pre-existing evidence marker") from exc
        return ev_st.st_dev, ev_st.st_ino
    finally:
        os.close(ev_fd)


def load_verified_evidence_marker(
    evidence_dir: Path,
    *,
    expected_run_id: str | None = None,
    expected_run_identity: tuple[int, int] | None = None,
) -> tuple[dict[str, Any], tuple[int, int]]:
    """Verify --evidence-dir ownership, run_dir pairing, non-symlink tree, and allowed entries."""
    checked = _assert_no_symlink_in_path(evidence_dir, "--evidence-dir")
    assert_tree_has_no_symlinks(checked, "--evidence-dir")
    ev_fd, ev_st = _open_dir_nofollow(checked, "--evidence-dir")
    try:
        identity = (ev_st.st_dev, ev_st.st_ino)
        marker = _read_regular_json_in_dir(ev_fd, EVIDENCE_MARKER_FILENAME, EVIDENCE_MARKER_FILENAME)
        if not isinstance(marker, dict):
            raise VerificationError("Invalid evidence ownership marker structure")
        if (
            marker.get("marker_kind") != EVIDENCE_MARKER_KIND
            or marker.get("marker_version") != EVIDENCE_MARKER_VERSION
        ):
            raise VerificationError("Invalid or foreign evidence ownership marker in --evidence-dir")
        run_id = marker.get("run_id")
        if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
            raise VerificationError("Invalid run_id in evidence ownership marker")
        if not isinstance(marker.get("run_dir_dev"), int) or not isinstance(marker.get("run_dir_ino"), int):
            raise VerificationError("Missing run_dir device/inode pairing in evidence ownership marker")
        if marker.get("evidence_dir_dev") != identity[0] or marker.get("evidence_dir_ino") != identity[1]:
            raise VerificationError("Evidence ownership marker (st_dev, st_ino) does not match --evidence-dir")
        if expected_run_id is not None and run_id != expected_run_id:
            raise VerificationError(
                "--evidence-dir belongs to a different run_id; refusing to mix or overwrite another run's proof"
            )
        if expected_run_identity is not None and (
            marker["run_dir_dev"],
            marker["run_dir_ino"],
        ) != expected_run_identity:
            raise VerificationError(
                "--evidence-dir is paired with a different --run-dir identity; refusing crossed run/evidence pair"
            )
        entries = set(os.listdir(ev_fd))
        foreign = sorted(e for e in entries if e not in ALLOWED_EVIDENCE_TOP_LEVEL_ENTRIES and not e.startswith(".tmp-"))
        if foreign:
            raise VerificationError(
                f"Refusing --evidence-dir containing unexpected/foreign entries: {len(foreign)} entry(s)"
            )
        return marker, identity
    finally:
        os.close(ev_fd)


def _safe_write_under_evidence(
    evidence_dir: Path,
    rel_parts: tuple[str, ...],
    text: str,
    *,
    expected_run_id: str | None = None,
    exclusive: bool = False,
) -> None:
    """Write text strictly inside owned --evidence-dir using dir_fd + O_NOFOLLOW at every level."""
    if not rel_parts:
        raise VerificationError("Empty relative destination path under --evidence-dir")
    for part in rel_parts:
        if not part or part in {".", ".."} or "/" in part or "\\" in part or "\x00" in part:
            raise VerificationError("Invalid path component under --evidence-dir")

    _, expected_identity = load_verified_evidence_marker(evidence_dir, expected_run_id=expected_run_id)
    checked = _assert_no_symlink_in_path(evidence_dir, "--evidence-dir")
    cur_fd, root_st = _open_dir_nofollow(checked, "--evidence-dir")
    try:
        if (root_st.st_dev, root_st.st_ino) != expected_identity:
            raise VerificationError("--evidence-dir identity changed before write")
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_dir = getattr(os, "O_DIRECTORY", 0)
        for subdir in rel_parts[:-1]:
            try:
                os.mkdir(subdir, 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                next_fd = os.open(subdir, os.O_RDONLY | o_dir | nofollow, dir_fd=cur_fd)
            except OSError as exc:
                raise VerificationError(f"Refusing symlink or non-directory component {subdir!r} inside --evidence-dir") from exc
            os.close(cur_fd)
            cur_fd = next_fd
        try:
            _atomic_write_in_dir(cur_fd, rel_parts[-1], text, exclusive=exclusive, mode=0o644)
        except FileExistsError as exc:
            raise VerificationError(
                f"Refusing to overwrite existing evidence file {'/'.join(rel_parts)}"
            ) from exc
    finally:
        os.close(cur_fd)


def _assert_exec_case_absent(
    evidence_dir: Path,
    validated_case: str,
    expected_run_id: str,
) -> None:
    """Fail closed without following symlinks if exec/<validated_case>.json already exists."""
    _, expected_identity = load_verified_evidence_marker(evidence_dir, expected_run_id=expected_run_id)
    checked = _assert_no_symlink_in_path(evidence_dir, "--evidence-dir")
    ev_fd, root_st = _open_dir_nofollow(checked, "--evidence-dir")
    try:
        if (root_st.st_dev, root_st.st_ino) != expected_identity:
            raise VerificationError("--evidence-dir identity changed before exec check")
        try:
            exec_st = os.lstat("exec", dir_fd=ev_fd)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(exec_st.st_mode) or not stat.S_ISDIR(exec_st.st_mode):
            raise VerificationError("Refusing symlink or non-directory 'exec' inside --evidence-dir")
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_dir = getattr(os, "O_DIRECTORY", 0)
        exec_fd = os.open("exec", os.O_RDONLY | o_dir | nofollow, dir_fd=ev_fd)
        try:
            filename = f"{validated_case}.json"
            try:
                os.lstat(filename, dir_fd=exec_fd)
            except FileNotFoundError:
                return
            raise VerificationError(
                f"Duplicate --case identifier {validated_case!r}: exec/{filename} already exists; "
                "refusing to overwrite prior exec evidence"
            )
        finally:
            os.close(exec_fd)
    finally:
        os.close(ev_fd)


def scan_serialized_in_memory(
    rel_path: str,
    serialized: str,
    run_dir: Path,
    evidence_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> list[tuple[str, str]]:
    """Run check_hygiene rules, credential/storage rules, and local-path checks in memory."""
    findings = list(check_hygiene.scan_path_and_text(rel_path, serialized, source_label="pre-write"))
    for rule_id, pattern in EXTRA_PREWRITE_HYGIENE_RULES:
        if pattern.search(serialized):
            findings.append((rule_id, f"[pre-write] {rel_path}: matched {rule_id}"))
    home_variants = {str(Path.home()), str(Path.home().resolve())}
    local_variants = {
        str(run_dir),
        str(run_dir.resolve()),
        str(evidence_dir),
        str(evidence_dir.resolve()),
        str(repo_root),
        str(repo_root.resolve()),
    }
    for home_p in home_variants:
        if home_p and len(home_p) > 1 and home_p in serialized:
            findings.append(("unredacted_home_path", f"[pre-write] {rel_path}: unredacted home path"))
            break
    for local_p in local_variants:
        if local_p and len(local_p) > 1 and local_p in serialized:
            findings.append(("unredacted_local_path", f"[pre-write] {rel_path}: unredacted local path"))
            break
    return findings


def scan_object_leaves_in_memory(
    obj: Any,
    rel_path: str,
    run_dir: Path,
    evidence_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> list[tuple[str, str]]:
    """Recursively scan every individual raw string leaf (and argv flag/value pairs) BEFORE JSON escaping."""
    findings: list[tuple[str, str]] = []

    def walk(node: Any, key_name: str | None = None) -> None:
        if isinstance(node, str):
            findings.extend(scan_serialized_in_memory(rel_path, node, run_dir, evidence_dir, repo_root))
            return
        if isinstance(node, list):
            if key_name == "argv":
                for idx, item in enumerate(node):
                    if isinstance(item, str) and CREDENTIAL_FLAG_NAMES_RE.fullmatch(item):
                        if idx + 1 < len(node):
                            findings.append(
                                (
                                    "credential_cli_argument",
                                    f"[pre-write-leaf] {rel_path}: credential flag with value in argv",
                                )
                            )
            for item in node:
                walk(item)
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str):
                    findings.extend(scan_serialized_in_memory(rel_path, k, run_dir, evidence_dir, repo_root))
                walk(v, key_name=str(k))

    walk(obj)
    return findings


def _append_hygiene_block_record(
    evidence_dir: Path,
    *,
    run_dir: Path,
    run_id: str | None,
    git_revision: str | None,
    binary_sha256: str | None,
    blocked_artifact: str,
    matched_rules: list[str],
    repo_root: Path = REPO_ROOT,
) -> None:
    """Append a run-bound block entry into hygiene-block.json without erasing prior blocks."""
    existing_blocks: list[dict[str, Any]] = []
    hb_path = evidence_dir / "hygiene-block.json"
    if hb_path.is_file() and not hb_path.is_symlink():
        try:
            prev = read_json(hb_path)
            if isinstance(prev, dict) and prev.get("run_id") == run_id and isinstance(prev.get("blocks"), list):
                existing_blocks = list(prev["blocks"])
        except Exception:
            existing_blocks = []

    existing_blocks.append(
        {
            "timestamp": utc_now_iso(),
            "run_id": run_id,
            "git_revision": git_revision,
            "binary_sha256": binary_sha256,
            "blocked_artifact": blocked_artifact,
            "matched_rules": matched_rules,
        }
    )
    record = {
        "timestamp": utc_now_iso(),
        "run_id": run_id,
        "git_revision": git_revision,
        "binary_sha256": binary_sha256,
        "passed": False,
        "redacted_due_to_hygiene_block": True,
        "block_count": len(existing_blocks),
        "blocks": existing_blocks,
    }
    serialized = json.dumps(record, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    if scan_serialized_in_memory("hygiene-block.json", serialized, run_dir, evidence_dir, repo_root):
        raise HygieneBlockError(f"Pre-write hygiene gate blocked unsafe hygiene-block record (rules: {matched_rules})")
    _safe_write_under_evidence(evidence_dir, ("hygiene-block.json",), serialized, expected_run_id=run_id)


def persist_sanitized_json(
    evidence_dir: Path,
    rel_parts: tuple[str, ...],
    payload: Any,
    *,
    run_dir: Path,
    run_id: str | None,
    git_revision: str | None,
    binary_sha256: str | None,
    exclusive: bool = False,
    repo_root: Path = REPO_ROOT,
) -> None:
    """Sanitize and hygiene-scan raw string leaves AND serialized JSON IN MEMORY before disk write."""
    rel_path = "/".join(rel_parts)
    sanitized = sanitize_value(payload, run_dir, evidence_dir, repo_root)
    leaf_findings = scan_object_leaves_in_memory(sanitized, rel_path, run_dir, evidence_dir, repo_root)
    serialized = json.dumps(sanitized, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    outer_findings = scan_serialized_in_memory(rel_path, serialized, run_dir, evidence_dir, repo_root)
    findings = [*leaf_findings, *outer_findings]
    if findings:
        matched_rules = sorted({rule for rule, _ in findings})
        path_only_findings = check_hygiene.scan_path_and_text(rel_path, "", source_label="path")
        safe_artifact_label = "<redacted-path>" if path_only_findings else rel_path
        _append_hygiene_block_record(
            evidence_dir,
            run_dir=run_dir,
            run_id=run_id,
            git_revision=git_revision,
            binary_sha256=binary_sha256,
            blocked_artifact=safe_artifact_label,
            matched_rules=matched_rules,
            repo_root=repo_root,
        )
        if not path_only_findings and rel_parts != ("hygiene-block.json",):
            minimal_record = {
                "timestamp": utc_now_iso(),
                "run_id": run_id,
                "git_revision": git_revision,
                "binary_sha256": binary_sha256,
                "passed": False,
                "redacted_due_to_hygiene_block": True,
                "blocked_artifact": safe_artifact_label,
                "matched_rules": matched_rules,
            }
            minimal_serialized = json.dumps(minimal_record, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
            if not scan_serialized_in_memory(rel_path, minimal_serialized, run_dir, evidence_dir, repo_root):
                _safe_write_under_evidence(
                    evidence_dir,
                    rel_parts,
                    minimal_serialized,
                    expected_run_id=run_id,
                    exclusive=exclusive,
                )
        raise HygieneBlockError(
            f"Pre-write hygiene gate blocked raw leak before persisting {safe_artifact_label} (rules: {matched_rules})"
        )

    _safe_write_under_evidence(
        evidence_dir,
        rel_parts,
        serialized,
        expected_run_id=run_id,
        exclusive=exclusive,
    )


def persist_sanitized_markdown(
    evidence_dir: Path,
    rel_parts: tuple[str, ...],
    text: str,
    *,
    run_dir: Path,
    run_id: str | None,
    git_revision: str | None,
    binary_sha256: str | None,
    repo_root: Path = REPO_ROOT,
) -> None:
    """Sanitize and hygiene-scan Markdown summary IN MEMORY before writing a single byte to disk."""
    rel_path = "/".join(rel_parts)
    sanitized = sanitize_text(text, run_dir, evidence_dir, repo_root)
    findings = scan_serialized_in_memory(rel_path, sanitized, run_dir, evidence_dir, repo_root)
    if findings:
        matched_rules = sorted({rule for rule, _ in findings})
        _append_hygiene_block_record(
            evidence_dir,
            run_dir=run_dir,
            run_id=run_id,
            git_revision=git_revision,
            binary_sha256=binary_sha256,
            blocked_artifact=rel_path,
            matched_rules=matched_rules,
            repo_root=repo_root,
        )
        minimal_md = (
            "# Blood Time Machine CLI verification proof\n\n"
            "- Result: FAIL\n"
            f"- Run ID: `{run_id or 'n/a'}`\n"
            f"- Git revision: `{git_revision or 'n/a'}`\n"
            f"- Binary SHA-256: `{binary_sha256 or 'n/a'}`\n"
            f"- Pre-write hygiene gate blocked raw leak; matched rules: `{', '.join(matched_rules)}`\n"
        )
        _safe_write_under_evidence(evidence_dir, rel_parts, minimal_md, expected_run_id=run_id)
        raise HygieneBlockError(
            f"Pre-write hygiene gate blocked raw leak before persisting {rel_path} (rules: {matched_rules})"
        )

    _safe_write_under_evidence(evidence_dir, rel_parts, sanitized, expected_run_id=run_id)


def read_json(path: Path) -> Any:
    return validate_contracts.loads_strict_json(path.read_text(encoding="utf-8"))


def verify_evidence_hygiene(evidence_dir: Path) -> dict[str, Any]:
    """Audit every persisted file under --evidence-dir with scripts/check_hygiene.py rules."""
    findings: list[dict[str, str]] = []
    scanned_files = 0
    if evidence_dir.exists():
        assert_tree_has_no_symlinks(evidence_dir, "--evidence-dir")
        for path in sorted(evidence_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(evidence_dir).as_posix()
            text = path.read_text(encoding="utf-8", errors="replace")
            scanned_files += 1
            for rule_id, message in check_hygiene.scan_path_and_text(
                rel, text, source_label="evidence"
            ):
                findings.append({"rule": rule_id, "message": message})
    return {
        "scanned_files": scanned_files,
        "findings_count": len(findings),
        "passed": len(findings) == 0,
        "findings": findings,
    }


def git_info(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    rev = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "status", "--porcelain=v1", "-uall"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return {
        "revision": rev,
        "dirty": bool(status.strip()),
        "status_sha256": f"sha256:{sha256_bytes(status.encode('utf-8'))}",
    }


def find_blood_executable() -> str:
    found = shutil.which("blood")
    if found:
        return found
    candidate = Path.home() / ".blood" / "bin" / "blood"
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    raise VerificationError(
        "blood compiler not found on PATH (export PATH=\"$HOME/.blood/bin:$PATH\" and verify `blood --version`)"
    )


def fingerprint_tree(root: Path) -> dict[str, Any]:
    """Capture SHA-256 fingerprint of every path, mode, byte payload, and symlink target hash."""
    entries: list[dict[str, Any]] = []

    def walk_dir(current: Path) -> None:
        with os.scandir(current) as it:
            children = sorted(it, key=lambda entry: entry.name)
        for child in children:
            child_path = Path(child.path)
            rel = child_path.relative_to(root).as_posix()
            st = os.lstat(child.path)
            mode = oct(stat.S_IMODE(st.st_mode))
            if stat.S_ISLNK(st.st_mode):
                target_bytes = os.readlink(child.path).encode("utf-8", errors="surrogateescape")
                entries.append(
                    {
                        "path": rel,
                        "kind": "symlink",
                        "mode": mode,
                        "target_sha256": f"sha256:{sha256_bytes(target_bytes)}",
                    }
                )
            elif stat.S_ISREG(st.st_mode):
                entries.append(
                    {
                        "path": rel,
                        "kind": "file",
                        "mode": mode,
                        "size": st.st_size,
                        "sha256": f"sha256:{sha256_file(child_path)}",
                    }
                )
            elif stat.S_ISDIR(st.st_mode):
                entries.append(
                    {
                        "path": rel,
                        "kind": "dir",
                        "mode": mode,
                    }
                )
                walk_dir(child_path)
            else:
                entries.append(
                    {
                        "path": rel,
                        "kind": "other",
                        "mode": mode,
                    }
                )

    if root.exists():
        walk_dir(root)

    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "digest": f"sha256:{sha256_bytes(canonical)}",
        "entry_count": len(entries),
        "entries": entries,
    }


def fingerprint_repo_working_tree(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Fingerprint actual SHA-256 content, mode, and symlink target hash across the working tree.

    Excludes documented compiler/git/tool caches (.git, .blood, __pycache__,
    node_modules, .pnpm-store, top-level target/build/dist/out, *.k2, *.pyc) while
    covering all tracked, dirty, and untracked files plus repo-root ./bdev-tm.
    Never returns file contents or raw symlink targets.
    """
    entries: list[dict[str, Any]] = []

    def walk_repo(current: Path, depth: int) -> None:
        with os.scandir(current) as it:
            children = sorted(it, key=lambda entry: entry.name)
        for child in children:
            name = child.name
            child_path = Path(child.path)
            rel = child_path.relative_to(repo_root).as_posix()
            st = os.lstat(child.path)
            mode = oct(stat.S_IMODE(st.st_mode))
            if stat.S_ISLNK(st.st_mode):
                target_bytes = os.readlink(child.path).encode("utf-8", errors="surrogateescape")
                entries.append(
                    {
                        "path_sha256": sha256_bytes(rel.encode("utf-8")),
                        "kind": "symlink",
                        "mode": mode,
                        "target_sha256": f"sha256:{sha256_bytes(target_bytes)}",
                    }
                )
            elif stat.S_ISDIR(st.st_mode):
                if name in REPO_EXCLUDED_DIR_NAMES:
                    continue
                if depth == 0 and name in REPO_EXCLUDED_TOP_LEVEL_DIRS:
                    continue
                entries.append(
                    {
                        "path_sha256": sha256_bytes(rel.encode("utf-8")),
                        "kind": "dir",
                        "mode": mode,
                    }
                )
                walk_repo(child_path, depth + 1)
            elif stat.S_ISREG(st.st_mode):
                if name.endswith(REPO_EXCLUDED_FILE_SUFFIXES):
                    continue
                entries.append(
                    {
                        "path_sha256": sha256_bytes(rel.encode("utf-8")),
                        "kind": "file",
                        "mode": mode,
                        "size": st.st_size,
                        "sha256": f"sha256:{sha256_file(child_path)}",
                    }
                )
            else:
                entries.append(
                    {
                        "path_sha256": sha256_bytes(rel.encode("utf-8")),
                        "kind": "other",
                        "mode": mode,
                    }
                )

    walk_repo(repo_root, 0)
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "digest": f"sha256:{sha256_bytes(canonical)}",
        "entry_count": len(entries),
    }


def _describe_file_state(path: Path) -> dict[str, Any]:
    """Describe file state without ever exposing raw symlink targets or file contents."""
    if not os.path.lexists(path):
        return {"exists": False}
    st = os.lstat(path)
    mode = oct(stat.S_IMODE(st.st_mode))
    if stat.S_ISLNK(st.st_mode):
        target_bytes = os.readlink(path).encode("utf-8", errors="surrogateescape")
        return {
            "exists": True,
            "kind": "symlink",
            "mode": mode,
            "target_sha256": f"sha256:{sha256_bytes(target_bytes)}",
        }
    if stat.S_ISREG(st.st_mode):
        return {
            "exists": True,
            "kind": "file",
            "mode": mode,
            "size": st.st_size,
            "sha256": f"sha256:{sha256_file(path)}",
        }
    return {"exists": True, "kind": "dir" if stat.S_ISDIR(st.st_mode) else "other", "mode": mode}


def snapshot_repo_guard(
    sentinel_file: Path | None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Snapshot working-tree content/mode fingerprint, git HEAD/status, repo-root binary, and sentinel."""
    ginfo = git_info(repo_root)
    wt = fingerprint_repo_working_tree(repo_root)
    state: dict[str, Any] = {
        "git_revision": ginfo["revision"],
        "git_status_sha256": ginfo["status_sha256"],
        "working_tree_digest": wt["digest"],
        "working_tree_entry_count": wt["entry_count"],
        "repo_root_binary": _describe_file_state(repo_root / EXPECTED_BINARY_NAME),
    }
    if sentinel_file is not None:
        state["external_sentinel"] = _describe_file_state(sentinel_file)
    canonical = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "digest": f"sha256:{sha256_bytes(canonical)}",
        "state": state,
    }


def diff_tree_entries(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    if before["digest"] == after["digest"]:
        return []
    before_map = {e["path"]: e for e in before["entries"]}
    after_map = {e["path"]: e for e in after["entries"]}
    diffs: list[str] = []
    for path in sorted(set(before_map) | set(after_map)):
        if path not in before_map:
            diffs.append(f"added:{path}")
        elif path not in after_map:
            diffs.append(f"removed:{path}")
        elif before_map[path] != after_map[path]:
            diffs.append(f"modified:{path}")
    return diffs


def build_isolated_env(run_dir: Path) -> dict[str, str]:
    env_root = run_dir / "env"
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(env_root / "home"),
        "TMPDIR": str(env_root / "tmp"),
        "TMP": str(env_root / "tmp"),
        "TEMP": str(env_root / "tmp"),
        "XDG_CONFIG_HOME": str(env_root / "xdg_config"),
        "XDG_DATA_HOME": str(env_root / "xdg_data"),
        "XDG_CACHE_HOME": str(env_root / "xdg_cache"),
        "NO_COLOR": "1",
        "TERM": "dumb",
    }


def _coerce_bytes(raw: bytes | str | None) -> bytes:
    if raw is None:
        return b""
    if isinstance(raw, bytes):
        return raw
    return raw.encode("utf-8", errors="replace")


def run_isolated_bdev(
    binary_path: Path,
    argv: list[str],
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
    cwd_override: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    workspace_dir = run_dir / "workspace"
    env_root = run_dir / "env"
    run_cwd = workspace_dir if cwd_override is None else cwd_override
    run_env = build_isolated_env(run_dir)
    if extra_env:
        run_env.update(extra_env)

    ws_before = fingerprint_tree(workspace_dir)
    env_before = fingerprint_tree(env_root)
    repo_before = snapshot_repo_guard(sentinel_file, repo_root=repo_root)

    timed_out = False
    try:
        proc = subprocess.run(
            [str(binary_path), *argv],
            cwd=str(run_cwd),
            env=run_env,
            capture_output=True,
            text=False,
            timeout=timeout_sec,
            check=False,
        )
        returncode = proc.returncode
        stdout_bytes = proc.stdout
        stderr_bytes = proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode = -1
        stdout_bytes = _coerce_bytes(exc.stdout)
        stderr_bytes = _coerce_bytes(exc.stderr)

    # Always capture post-invocation fingerprints, even after subprocess timeout.
    ws_after = fingerprint_tree(workspace_dir)
    env_after = fingerprint_tree(env_root)
    repo_after = snapshot_repo_guard(sentinel_file, repo_root=repo_root)

    ws_diffs = diff_tree_entries(ws_before, ws_after)
    env_diffs = diff_tree_entries(env_before, env_after)
    repo_unchanged = repo_before["digest"] == repo_after["digest"]

    stdout_text = sanitize_text(stdout_bytes.decode("utf-8", errors="replace"), run_dir, evidence_dir, repo_root)
    stderr_text = sanitize_text(stderr_bytes.decode("utf-8", errors="replace"), run_dir, evidence_dir, repo_root)

    return {
        "returncode": returncode,
        "timed_out": timed_out,
        "timeout_sec": timeout_sec,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "fingerprints": {
            "workspace_before": ws_before["digest"],
            "workspace_after": ws_after["digest"],
            "workspace_entry_count": ws_after["entry_count"],
            "workspace_unchanged": len(ws_diffs) == 0,
            "workspace_diffs": ws_diffs,
            "env_before": env_before["digest"],
            "env_after": env_after["digest"],
            "env_entry_count": env_after["entry_count"],
            "env_unchanged": len(env_diffs) == 0,
            "env_diffs": env_diffs,
            "repo_guard_before": repo_before["digest"],
            "repo_guard_after": repo_after["digest"],
            "repo_guard_unchanged": repo_unchanged,
        },
    }


def validate_json_envelope(raw_stdout: str, root_schema: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    try:
        parsed = validate_contracts.loads_strict_json(raw_stdout)
    except validate_contracts.DuplicateKeyError as exc:
        return None, {
            "checked": True,
            "valid": False,
            "jsonschema_cross_checked": False,
            "errors": [f"duplicate JSON key: {exc}"],
        }
    except (json.JSONDecodeError, validate_contracts.NonFiniteJsonConstantError) as exc:
        return None, {
            "checked": True,
            "valid": False,
            "jsonschema_cross_checked": False,
            "errors": [f"invalid JSON: {exc}"],
        }

    schema_errs = validate_contracts.validate_target(parsed, "Envelope", root_schema)
    err_strings = [repr(err) for err in schema_errs]
    used_lib, lib_valid = validate_contracts._optional_jsonschema_check(parsed, "Envelope", root_schema)
    if used_lib and not lib_valid:
        err_strings.append("jsonschema Draft202012Validator rejected envelope")

    return parsed, {
        "checked": True,
        "valid": len(err_strings) == 0,
        "jsonschema_cross_checked": used_lib,
        "errors": err_strings,
    }


def mode_launch(
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    *,
    cleanup_on_failure: bool = True,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    run_id = new_run_id()
    ginfo = git_info(repo_root)
    claimed_identity: tuple[int, int] | None = None
    evidence_claimed = False

    # Claim both directories atomically before writing any build output.
    claimed_identity = claim_fresh_run_dir(run_dir, run_id)
    try:
        claim_fresh_evidence_dir(evidence_dir, run_id, claimed_identity)
        evidence_claimed = True

        blood_bin = find_blood_executable()
        blood_ver_proc = subprocess.run(
            [blood_bin, "--version"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=True,
        )
        blood_version_line = blood_ver_proc.stdout.strip()

        bin_dir = run_dir / "bin"
        workspace_dir = run_dir / "workspace"
        env_root = run_dir / "env"
        for subdir in (
            bin_dir,
            workspace_dir / "nested",
            env_root / "home",
            env_root / "tmp",
            env_root / "xdg_config",
            env_root / "xdg_data",
            env_root / "xdg_cache",
        ):
            subdir.mkdir(parents=True, exist_ok=True)

        sentinel_a = workspace_dir / "sentinel.txt"
        sentinel_a.write_text("blood-time-machine verification sentinel\n", encoding="utf-8")
        os.chmod(sentinel_a, 0o644)
        sentinel_b = workspace_dir / "nested" / "keep.txt"
        sentinel_b.write_text("nested immutable content 0123456789\n", encoding="utf-8")
        os.chmod(sentinel_b, 0o640)

        repo_before = snapshot_repo_guard(sentinel_file, repo_root=repo_root)
        binary_path = bin_dir / EXPECTED_BINARY_NAME

        build_proc = subprocess.run(
            [blood_bin, "build", "bdev.main", "-o", str(binary_path)],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if build_proc.returncode != 0:
            raw_detail = (build_proc.stderr or build_proc.stdout or "").strip()
            detail = sanitize_text(raw_detail, run_dir, evidence_dir, repo_root)
            fail_record = {
                "phase": "launch",
                "timestamp": utc_now_iso(),
                "run_id": run_id,
                "passed": False,
                "git_revision": ginfo["revision"],
                "git_dirty": ginfo["dirty"],
                "blood_version": blood_version_line,
                "build_command": ["blood", "build", "bdev.main", "-o", LOGICAL_BINARY_PATH],
                "build_exit_code": build_proc.returncode,
                "binary_path": LOGICAL_BINARY_PATH,
                "binary_sha256": None,
                "error": f"blood build failed (exit {build_proc.returncode}): {detail}",
            }
            try:
                persist_sanitized_json(
                    evidence_dir,
                    ("launch.json",),
                    fail_record,
                    run_dir=run_dir,
                    run_id=run_id,
                    git_revision=ginfo["revision"],
                    binary_sha256=None,
                    repo_root=repo_root,
                )
            except HygieneBlockError:
                pass
            raise VerificationError(f"blood build failed (exit {build_proc.returncode})")

        if not binary_path.is_file() or binary_path.is_symlink() or not os.access(binary_path, os.X_OK):
            raise VerificationError("Built bdev-tm binary is missing, symlinked, or not executable")

        repo_after = snapshot_repo_guard(sentinel_file, repo_root=repo_root)
        if repo_before["digest"] != repo_after["digest"]:
            raise VerificationError(
                "Launch build mutated repository working tree or pre-existing repo-root ./bdev-tm binary"
            )

        binary_sha = f"sha256:{sha256_file(binary_path)}"
        ws_fp = fingerprint_tree(workspace_dir)
        env_fp = fingerprint_tree(env_root)

        marker = {
            "marker_kind": RUN_MARKER_KIND,
            "marker_version": RUN_MARKER_VERSION,
            "run_id": run_id,
            "run_dir_dev": claimed_identity[0],
            "run_dir_ino": claimed_identity[1],
            "state": "ready",
            "created_at": utc_now_iso(),
            "git_revision": ginfo["revision"],
            "git_dirty": ginfo["dirty"],
            "blood_version": blood_version_line,
            "binary_rel_path": f"bin/{EXPECTED_BINARY_NAME}",
            "binary_logical_path": LOGICAL_BINARY_PATH,
            "binary_sha256": binary_sha,
        }
        update_run_marker(run_dir, run_id, claimed_identity, marker)

        evidence = {
            "phase": "launch",
            "timestamp": utc_now_iso(),
            "run_id": run_id,
            "passed": True,
            "git_revision": ginfo["revision"],
            "git_dirty": ginfo["dirty"],
            "blood_version": blood_version_line,
            "build_command": ["blood", "build", "bdev.main", "-o", LOGICAL_BINARY_PATH],
            "binary_path": LOGICAL_BINARY_PATH,
            "binary_sha256": binary_sha,
            "repo_guard_unchanged": True,
            "repo_root_binary_state": repo_after["state"]["repo_root_binary"],
            "working_tree_digest": repo_after["state"]["working_tree_digest"],
            "working_tree_entry_count": repo_after["state"]["working_tree_entry_count"],
            "workspace_fingerprint": ws_fp["digest"],
            "workspace_entry_count": ws_fp["entry_count"],
            "env_fingerprint": env_fp["digest"],
            "env_entry_count": env_fp["entry_count"],
        }
        persist_sanitized_json(
            evidence_dir,
            ("launch.json",),
            evidence,
            run_dir=run_dir,
            run_id=run_id,
            git_revision=ginfo["revision"],
            binary_sha256=binary_sha,
            repo_root=repo_root,
        )

        print(
            f"OK [launch:{run_id}]: built {LOGICAL_BINARY_PATH} ({binary_sha[:23]}...) at rev {ginfo['revision'][:12]}; "
            "repo root untouched"
        )
        return evidence
    except Exception as exc:
        if evidence_claimed and not (evidence_dir / "launch.json").is_file():
            fail_payload = {
                "phase": "launch",
                "timestamp": utc_now_iso(),
                "run_id": run_id,
                "passed": False,
                "git_revision": ginfo["revision"],
                "binary_path": LOGICAL_BINARY_PATH,
                "binary_sha256": None,
                "error": sanitize_text(str(exc), run_dir, evidence_dir, repo_root),
            }
            try:
                persist_sanitized_json(
                    evidence_dir,
                    ("launch.json",),
                    fail_payload,
                    run_dir=run_dir,
                    run_id=run_id,
                    git_revision=ginfo["revision"],
                    binary_sha256=None,
                    repo_root=repo_root,
                )
            except HygieneBlockError:
                pass
        if cleanup_on_failure and claimed_identity is not None and run_dir.exists():
            try:
                if evidence_claimed:
                    mode_cleanup(
                        run_dir,
                        evidence_dir,
                        reason="launch_failure",
                        expected_run_id=run_id,
                        expected_identity=claimed_identity,
                        repo_root=repo_root,
                    )
                    render_summary(
                        evidence_dir,
                        run_dir=run_dir,
                        expected_run_id=run_id,
                        expected_revision=ginfo["revision"],
                        expected_binary_sha256=None,
                        fatal_error=sanitize_text(str(exc), run_dir, evidence_dir, repo_root),
                        repo_root=repo_root,
                    )
                else:
                    _delete_verified_run_dir(run_dir, expected_run_id=run_id, expected_identity=claimed_identity)
            except Exception:
                pass
        raise


def mode_doctor(
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    *,
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    marker, run_identity = load_verified_run_marker(run_dir, require_ready=True)
    run_id = marker["run_id"]
    load_verified_evidence_marker(
        evidence_dir,
        expected_run_id=run_id,
        expected_run_identity=run_identity,
    )
    assert_tree_has_no_symlinks(run_dir, "--run-dir")

    binary_path = run_dir / marker["binary_rel_path"]
    failures: list[str] = []

    current_git = git_info(repo_root)
    if marker["git_revision"] != current_git["revision"]:
        failures.append(
            f"revision mismatch: run binary built at {marker['git_revision']}, repo HEAD is {current_git['revision']}"
        )

    if not binary_path.is_file() or binary_path.is_symlink():
        failures.append("built binary is missing or symlinked in <run-dir>/bin/bdev-tm")
        actual_sha = None
    elif not os.access(binary_path, os.X_OK):
        failures.append("built binary is not executable")
        actual_sha = f"sha256:{sha256_file(binary_path)}"
    else:
        actual_sha = f"sha256:{sha256_file(binary_path)}"
        if actual_sha != marker["binary_sha256"]:
            failures.append(
                f"binary SHA-256 drift: expected {marker['binary_sha256']}, got {actual_sha}"
            )

    for required_dir in (
        run_dir / "workspace",
        run_dir / "env" / "home",
        run_dir / "env" / "tmp",
        run_dir / "env" / "xdg_config",
        run_dir / "env" / "xdg_data",
        run_dir / "env" / "xdg_cache",
    ):
        if not required_dir.is_dir() or required_dir.is_symlink():
            rel = required_dir.relative_to(run_dir).as_posix()
            failures.append(f"missing or symlinked isolated directory <run-dir>/{rel}")

    probe_record: dict[str, Any] = {}
    if not failures:
        root_schema = validate_contracts.load_schema()
        run_res = run_isolated_bdev(
            binary_path,
            ["--version", "--json"],
            run_dir,
            evidence_dir,
            sentinel_file,
            timeout_sec=timeout_sec,
            repo_root=repo_root,
        )
        if run_res["timed_out"]:
            failures.append(f"doctor version probe timed out after {timeout_sec}s")
            parsed, schema_res = None, {
                "checked": True,
                "valid": False,
                "jsonschema_cross_checked": False,
                "errors": ["subprocess timed out"],
            }
        else:
            parsed, schema_res = validate_json_envelope(run_res["stdout"], root_schema)

        if run_res["returncode"] != 0:
            failures.append(f"doctor version probe returned exit {run_res['returncode']}, expected 0")
        if run_res["stderr"] != "":
            failures.append(f"doctor version probe wrote unexpected stderr: {run_res['stderr']!r}")
        if not schema_res["valid"]:
            failures.append(f"doctor version probe failed schema validation: {schema_res['errors']}")
        if parsed is not None:
            data = parsed.get("data") or {}
            if parsed.get("command") != "version" or parsed.get("status") != "ok" or parsed.get("ok") is not True:
                failures.append("doctor version envelope missing command=version / status=ok / ok=true")
            if data.get("binary") != EXPECTED_BINARY_NAME:
                failures.append(f"unexpected binary name {data.get('binary')!r}")
            if data.get("version") != EXPECTED_CLI_VERSION:
                failures.append(
                    f"unexpected CLI version {data.get('version')!r}, expected {EXPECTED_CLI_VERSION!r}"
                )
            if data.get("toolchain") != EXPECTED_TOOLCHAIN_VERSION:
                failures.append(
                    f"unexpected toolchain {data.get('toolchain')!r}, expected {EXPECTED_TOOLCHAIN_VERSION!r}"
                )

        fp = run_res["fingerprints"]
        if not (fp["workspace_unchanged"] and fp["env_unchanged"] and fp["repo_guard_unchanged"]):
            failures.append("doctor probe unexpectedly mutated workspace, env, or repo guard")

        probe_record = {
            "argv": ["--version", "--json"],
            "exit_code": run_res["returncode"],
            "timed_out": run_res["timed_out"],
            "stdout": run_res["stdout"],
            "stderr": run_res["stderr"],
            "schema_validation": schema_res,
            "fingerprints": fp,
        }

    evidence = {
        "phase": "doctor",
        "timestamp": utc_now_iso(),
        "run_id": run_id,
        "passed": len(failures) == 0,
        "git_revision": current_git["revision"],
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": actual_sha,
        "expected_cli_version": EXPECTED_CLI_VERSION,
        "expected_toolchain_version": EXPECTED_TOOLCHAIN_VERSION,
        "probe": probe_record,
        "failures": failures,
    }
    persist_sanitized_json(
        evidence_dir,
        ("doctor.json",),
        evidence,
        run_dir=run_dir,
        run_id=run_id,
        git_revision=current_git["revision"],
        binary_sha256=actual_sha,
        repo_root=repo_root,
    )

    if failures:
        raise VerificationError("Doctor check failed: " + "; ".join(failures))

    print(
        f"OK [doctor:{run_id}]: {LOGICAL_BINARY_PATH} verified ({EXPECTED_CLI_VERSION}, blood {EXPECTED_TOOLCHAIN_VERSION}, "
        f"rev {current_git['revision'][:12]}, schema valid, 0 mutations)"
    )
    return evidence


def _record_case(
    *,
    case_id: str,
    feature_id: str,
    sub_feature: str,
    run_id: str,
    binary_path: Path,
    binary_sha: str,
    git_revision: str,
    argv: list[str],
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    expect_exit: int,
    expect_json: bool,
    root_schema: dict[str, Any],
    extra_checks: Any,
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
    cwd_override: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    run_res = run_isolated_bdev(
        binary_path,
        argv,
        run_dir,
        evidence_dir,
        sentinel_file,
        timeout_sec=timeout_sec,
        repo_root=repo_root,
        cwd_override=cwd_override,
        extra_env=extra_env,
    )
    failures: list[str] = []

    if run_res["timed_out"]:
        failures.append(f"subprocess timed out after {timeout_sec}s")
    if run_res["returncode"] != expect_exit:
        failures.append(f"expected exit {expect_exit}, got {run_res['returncode']}")

    fp = run_res["fingerprints"]
    if not fp["workspace_unchanged"]:
        failures.append(f"workspace mutated: {fp['workspace_diffs']}")
    if not fp["env_unchanged"]:
        failures.append(f"isolated env mutated: {fp['env_diffs']}")
    if not fp["repo_guard_unchanged"]:
        failures.append("repo working tree, repo-root binary, or external sentinel mutated")

    parsed_json: dict[str, Any] | None = None
    if expect_json:
        if run_res["stderr"] != "":
            failures.append(f"expected empty stderr in JSON mode, got {run_res['stderr']!r}")
        if run_res["timed_out"]:
            schema_res = {
                "checked": True,
                "valid": False,
                "jsonschema_cross_checked": False,
                "errors": ["subprocess timed out"],
            }
        else:
            parsed_json, schema_res = validate_json_envelope(run_res["stdout"], root_schema)
            if not schema_res["valid"]:
                failures.append(f"JSON envelope failed schema validation: {schema_res['errors']}")
    else:
        schema_res = {
            "checked": False,
            "valid": None,
            "jsonschema_cross_checked": False,
            "errors": [],
        }

    if not run_res["timed_out"] and extra_checks is not None:
        extra_checks(run_res, parsed_json, failures)

    return {
        "case_id": case_id,
        "feature_id": feature_id,
        "sub_feature": sub_feature,
        "run_id": run_id,
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "argv": argv,
        "exit_code": run_res["returncode"],
        "timed_out": run_res["timed_out"],
        "stdout": run_res["stdout"],
        "stderr": run_res["stderr"],
        "stdout_byte_length": len(run_res["stdout_bytes"]),
        "stderr_byte_length": len(run_res["stderr_bytes"]),
        "schema_validation": schema_res,
        "fingerprints": fp,
        "passed": len(failures) == 0,
        "failures": failures,
    }


def drive_feature_version_help_json(
    run_id: str,
    binary_path: Path,
    binary_sha: str,
    git_revision: str,
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    root_schema: dict[str, Any],
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    feature_id = "cli-version-help-json"
    cases: list[dict[str, Any]] = []

    def check_version_text(res: dict[str, Any], _parsed: Any, errs: list[str]) -> None:
        if res["stderr"] != "":
            errs.append(f"expected empty stderr, got {res['stderr']!r}")
        for token in (
            EXPECTED_BINARY_NAME,
            EXPECTED_CLI_VERSION,
            EXPECTED_CONTRACT_NAME,
            EXPECTED_SCHEMA_VERSION,
            EXPECTED_TOOLCHAIN_VERSION,
        ):
            if token not in res["stdout"]:
                errs.append(f"stdout missing {token!r}")

    for idx, argv in enumerate((["--version"], ["-V"], ["version"]), start=1):
        case = _record_case(
            case_id=f"version-text-{idx}",
            feature_id=feature_id,
            sub_feature="version-text",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=argv,
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=0,
            expect_json=False,
            root_schema=root_schema,
            extra_checks=check_version_text,
            timeout_sec=timeout_sec,
            repo_root=repo_root,
        )
        cases.append(case)
        if case["timed_out"]:
            return {
                "feature_id": feature_id,
                "timestamp": utc_now_iso(),
                "run_id": run_id,
                "git_revision": git_revision,
                "binary_path": LOGICAL_BINARY_PATH,
                "binary_sha256": binary_sha,
                "total_cases": len(cases),
                "passed_cases": sum(1 for c in cases if c["passed"]),
                "failed_cases": sum(1 for c in cases if not c["passed"]),
                "aborted_on_timeout": True,
                "passed": False,
                "cases": cases,
            }

    def check_version_json(_res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
        if parsed is None:
            return
        if parsed.get("command") != "version":
            errs.append(f"expected command='version', got {parsed.get('command')!r}")
        if parsed.get("status") != "ok" or parsed.get("ok") is not True:
            errs.append("expected status='ok' and ok=true")
        data = parsed.get("data") or {}
        expected_data = {
            "binary": EXPECTED_BINARY_NAME,
            "version": EXPECTED_CLI_VERSION,
            "toolchain": EXPECTED_TOOLCHAIN_VERSION,
        }
        if data != expected_data:
            errs.append(f"expected data={expected_data!r}, got {data!r}")

    version_json_invocations = [
        ["--version", "--json"],
        ["--json", "--version"],
        ["version", "--json"],
        ["-V", "--format", "json"],
        ["--format=json", "version"],
    ]
    for idx, argv in enumerate(version_json_invocations, start=1):
        cases.append(
            _record_case(
                case_id=f"version-json-{idx}",
                feature_id=feature_id,
                sub_feature="version-json",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=argv,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=0,
                expect_json=True,
                root_schema=root_schema,
                extra_checks=check_version_json,
                timeout_sec=timeout_sec,
                repo_root=repo_root,
            )
        )

    def check_help_text(expect_topic: str | None) -> Any:
        def _check(res: dict[str, Any], _parsed: Any, errs: list[str]) -> None:
            if res["stderr"] != "":
                errs.append(f"expected empty stderr, got {res['stderr']!r}")
            if EXPECTED_BINARY_NAME not in res["stdout"] or "Usage:" not in res["stdout"]:
                errs.append("help stdout missing binary name or Usage line")
            if expect_topic is None:
                for cmd in ALL_COMMANDS:
                    if f"  {cmd}" not in res["stdout"]:
                        errs.append(f"general help missing command {cmd!r}")
                if "--json" not in res["stdout"]:
                    errs.append("general help missing '--json' option")
            else:
                if f"Command: {expect_topic}" not in res["stdout"]:
                    errs.append(f"topic help missing 'Command: {expect_topic}'")

        return _check

    help_text_invocations: list[tuple[list[str], str | None]] = [
        ([], None),
        (["--help"], None),
        (["-h"], None),
        (["help"], None),
        (["save", "--help"], "save"),
        (["help", "save"], "save"),
        (["restore", "--help"], "restore"),
        (["help", "restore"], "restore"),
    ]
    for idx, (argv, topic) in enumerate(help_text_invocations, start=1):
        cases.append(
            _record_case(
                case_id=f"help-text-{idx}",
                feature_id=feature_id,
                sub_feature="help-text",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=argv,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=0,
                expect_json=False,
                root_schema=root_schema,
                extra_checks=check_help_text(topic),
                timeout_sec=timeout_sec,
                repo_root=repo_root,
            )
        )

    def check_help_json(_res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
        if parsed is None:
            return
        if parsed.get("command") != "help":
            errs.append(f"expected command='help', got {parsed.get('command')!r}")
        if parsed.get("status") != "ok" or parsed.get("ok") is not True:
            errs.append("expected status='ok' and ok=true")
        data = parsed.get("data") or {}
        if data.get("binary") != EXPECTED_BINARY_NAME:
            errs.append(f"unexpected help binary {data.get('binary')!r}")
        commands = data.get("commands") or []
        by_name = {entry.get("name"): entry for entry in commands if isinstance(entry, dict)}
        for cmd in ALL_COMMANDS:
            if cmd not in by_name:
                errs.append(f"help JSON missing command {cmd!r}")
                continue
            expected_impl = cmd in {"version", "help", "save", "restore"}
            if by_name[cmd].get("implemented") is not expected_impl:
                errs.append(
                    f"help JSON command {cmd!r} implemented={by_name[cmd].get('implemented')!r}, expected {expected_impl!r}"
                )

    help_json_invocations = [
        ["--help", "--json"],
        ["-h", "--json"],
        ["help", "--json"],
        ["--format", "json", "--help"],
        ["--format=json", "help"],
        ["save", "--help", "--json"],
        ["restore", "--help", "--json"],
    ]
    for idx, argv in enumerate(help_json_invocations, start=1):
        cases.append(
            _record_case(
                case_id=f"help-json-{idx}",
                feature_id=feature_id,
                sub_feature="help-json",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=argv,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=0,
                expect_json=True,
                root_schema=root_schema,
                extra_checks=check_help_json,
                timeout_sec=timeout_sec,
                repo_root=repo_root,
            )
        )

    passed_count = sum(1 for c in cases if c["passed"])
    return {
        "feature_id": feature_id,
        "timestamp": utc_now_iso(),
        "run_id": run_id,
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "total_cases": len(cases),
        "passed_cases": passed_count,
        "failed_cases": len(cases) - passed_count,
        "passed": passed_count == len(cases),
        "cases": cases,
    }


def drive_feature_malformed_arguments(
    run_id: str,
    binary_path: Path,
    binary_sha: str,
    git_revision: str,
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    root_schema: dict[str, Any],
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    feature_id = "cli-malformed-arguments"
    cases: list[dict[str, Any]] = []

    def check_invalid_text(res: dict[str, Any], _parsed: Any, errs: list[str]) -> None:
        if res["stdout"] != "":
            errs.append(f"expected empty stdout in text error mode, got {res['stdout']!r}")
        if "INVALID_ARGUMENT" not in res["stderr"]:
            errs.append(f"stderr missing 'INVALID_ARGUMENT': {res['stderr']!r}")
        if "Run 'bdev-tm --help' for usage." not in res["stderr"]:
            errs.append("stderr missing usage hint line")

    def check_invalid_json(_res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
        if parsed is None:
            return
        if parsed.get("status") != "error" or parsed.get("ok") is not False:
            errs.append(
                f"expected status='error' and ok=false, got status={parsed.get('status')!r} ok={parsed.get('ok')!r}"
            )
        errors = parsed.get("errors") or []
        if len(errors) != 1:
            errs.append(f"expected exactly 1 error entry, got {len(errors)}")
            return
        if errors[0].get("code") != "INVALID_ARGUMENT":
            errs.append(f"expected error code 'INVALID_ARGUMENT', got {errors[0].get('code')!r}")
        if errors[0].get("retryable") is not False:
            errs.append("expected retryable=false")

    text_malformed: list[tuple[str, list[str]]] = [
        ("unknown-flags-and-commands", ["--unknown-flag"]),
        ("unknown-flags-and-commands", ["-x"]),
        ("unknown-flags-and-commands", ["unknown-cmd"]),
        ("unknown-flags-and-commands", ["help", "nonexistent"]),
        ("unknown-flags-and-commands", ["version", "extra"]),
        ("unknown-flags-and-commands", ["save", "--unknown-flag"]),
        ("missing-and-invalid-values", ["--format"]),
        ("missing-and-invalid-values", ["--format=xml"]),
        ("missing-and-invalid-values", ["--format="]),
        ("missing-and-invalid-values", ["--version", "--help"]),
        ("missing-and-invalid-values", ["--version", "save"]),
    ]
    for idx, (sub, argv) in enumerate(text_malformed, start=1):
        cases.append(
            _record_case(
                case_id=f"malformed-text-{idx}",
                feature_id=feature_id,
                sub_feature=sub,
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=argv,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=2,
                expect_json=False,
                root_schema=root_schema,
                extra_checks=check_invalid_text,
                timeout_sec=timeout_sec,
                repo_root=repo_root,
            )
        )

    json_malformed: list[tuple[str, list[str]]] = [
        ("unknown-flags-and-commands", ["--unknown-flag", "--json"]),
        ("unknown-flags-and-commands", ["--json", "--unknown-flag"]),
        ("unknown-flags-and-commands", ["unknown-cmd", "--json"]),
        ("unknown-flags-and-commands", ["help", "nonexistent", "--json"]),
        ("unknown-flags-and-commands", ["version", "extra", "--json"]),
        ("unknown-flags-and-commands", ["save", "--unknown-flag", "--json"]),
        ("missing-and-invalid-values", ["--json", "--format"]),
        ("missing-and-invalid-values", ["--format", "--json"]),
        ("missing-and-invalid-values", ["--format=xml", "--json"]),
        ("missing-and-invalid-values", ["--format=", "--json"]),
        ("missing-and-invalid-values", ["--json", "--format", "text"]),
        ("missing-and-invalid-values", ["--version", "--help", "--json"]),
        ("missing-and-invalid-values", ["--version", "save", "--json"]),
    ]
    for idx, (sub, argv) in enumerate(json_malformed, start=1):
        cases.append(
            _record_case(
                case_id=f"malformed-json-{idx}",
                feature_id=feature_id,
                sub_feature=sub,
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=argv,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=2,
                expect_json=True,
                root_schema=root_schema,
                extra_checks=check_invalid_json,
                timeout_sec=timeout_sec,
                repo_root=repo_root,
            )
        )

    control_inputs: list[tuple[str, str, str]] = [
        ("newline", "--bad\nflag", "\\n"),
        ("tab", "--bad\tflag", "\\t"),
        ("cr", "--bad\rflag", "\\r"),
        ("ansi-esc", "\x1b[31m--ansi-flag\x1b[0m", "\\x1b"),
        ("del", "--del\x7fflag", "\\x7f"),
        ("cmd-newline", "bad\ncmd", "\\n"),
        ("format-newline", "--format=bad\nval", "\\n"),
    ]

    for label, bad_arg, expected_escape in control_inputs:
        def check_ctrl_text(expected_esc: str) -> Any:
            def _check(res: dict[str, Any], _parsed: Any, errs: list[str]) -> None:
                check_invalid_text(res, None, errs)
                raw_err = res["stderr_bytes"]
                for forbidden_byte in (b"\x1b", b"\r", b"\t", b"\x7f"):
                    if forbidden_byte in raw_err:
                        errs.append(f"raw control byte {forbidden_byte!r} leaked into stderr")
                if len(res["stderr"].splitlines()) != 2:
                    errs.append(
                        f"expected exactly 2 stderr lines (no raw newline injection), got {len(res['stderr'].splitlines())}"
                    )
                if expected_esc not in res["stderr"]:
                    errs.append(f"stderr missing escaped token {expected_esc!r}")

            return _check

        def check_ctrl_json(expected_esc: str) -> Any:
            def _check(res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
                check_invalid_json(res, parsed, errs)
                if b"\x1b" in res["stdout_bytes"] or b"\x7f" in res["stdout_bytes"]:
                    errs.append("raw ESC or DEL byte leaked into JSON stdout")
                if parsed is None:
                    return
                errors = parsed.get("errors") or []
                if not errors:
                    return
                msg = errors[0].get("message", "")
                for ch in ("\n", "\r", "\t", "\x1b", "\x7f"):
                    if ch in msg:
                        errs.append(f"raw control char {ch!r} leaked into JSON error message")
                if expected_esc not in msg:
                    errs.append(f"JSON error message missing escaped token {expected_esc!r}")

            return _check

        cases.append(
            _record_case(
                case_id=f"control-text-{label}",
                feature_id=feature_id,
                sub_feature="control-char-sanitization",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=[bad_arg],
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=2,
                expect_json=False,
                root_schema=root_schema,
                extra_checks=check_ctrl_text(expected_escape),
                timeout_sec=timeout_sec,
                repo_root=repo_root,
            )
        )

        for order_tag, json_argv in (("before", ["--json", bad_arg]), ("after", [bad_arg, "--json"])):
            cases.append(
                _record_case(
                    case_id=f"control-json-{label}-{order_tag}",
                    feature_id=feature_id,
                    sub_feature="control-char-sanitization",
                    run_id=run_id,
                    binary_path=binary_path,
                    binary_sha=binary_sha,
                    git_revision=git_revision,
                    argv=json_argv,
                    run_dir=run_dir,
                    evidence_dir=evidence_dir,
                    sentinel_file=sentinel_file,
                    expect_exit=2,
                    expect_json=True,
                    root_schema=root_schema,
                    extra_checks=check_ctrl_json(expected_escape),
                    timeout_sec=timeout_sec,
                    repo_root=repo_root,
                )
            )

    passed_count = sum(1 for c in cases if c["passed"])
    return {
        "feature_id": feature_id,
        "timestamp": utc_now_iso(),
        "run_id": run_id,
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "total_cases": len(cases),
        "passed_cases": passed_count,
        "failed_cases": len(cases) - passed_count,
        "passed": passed_count == len(cases),
        "cases": cases,
    }


def drive_feature_unsupported_commands(
    run_id: str,
    binary_path: Path,
    binary_sha: str,
    git_revision: str,
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    root_schema: dict[str, Any],
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    feature_id = "cli-unsupported-commands"
    cases: list[dict[str, Any]] = []

    for cmd in PLANNED_COMMANDS:
        def check_refusal_text(command_name: str) -> Any:
            def _check(res: dict[str, Any], _parsed: Any, errs: list[str]) -> None:
                if res["stdout"] != "":
                    errs.append(f"expected empty stdout for text refusal, got {res['stdout']!r}")
                if "NOT_IMPLEMENTED" not in res["stderr"]:
                    errs.append(f"stderr missing 'NOT_IMPLEMENTED': {res['stderr']!r}")
                if f"'{command_name}'" not in res["stderr"]:
                    errs.append(f"stderr missing command name {command_name!r}")

            return _check

        def check_refusal_json(command_name: str) -> Any:
            def _check(_res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
                if parsed is None:
                    return
                if parsed.get("command") != command_name:
                    errs.append(f"expected command={command_name!r}, got {parsed.get('command')!r}")
                if parsed.get("status") != "blocked" or parsed.get("ok") is not False:
                    errs.append(
                        f"expected status='blocked' and ok=false, got status={parsed.get('status')!r} ok={parsed.get('ok')!r}"
                    )
                errors = parsed.get("errors") or []
                if len(errors) != 1:
                    errs.append(f"expected 1 error entry, got {len(errors)}")
                    return
                if errors[0].get("code") != "NOT_IMPLEMENTED":
                    errs.append(f"expected error code 'NOT_IMPLEMENTED', got {errors[0].get('code')!r}")
                if errors[0].get("retryable") is not False:
                    errs.append("expected retryable=false")

            return _check

        cases.append(
            _record_case(
                case_id=f"refusal-text-{cmd}",
                feature_id=feature_id,
                sub_feature="planned-command-refusal-text",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=[cmd],
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=2,
                expect_json=False,
                root_schema=root_schema,
                extra_checks=check_refusal_text(cmd),
                timeout_sec=timeout_sec,
                repo_root=repo_root,
            )
        )

        json_variants = [
            ("after", [cmd, "--json"]),
            ("before", ["--json", cmd]),
            ("format-space", ["--format", "json", cmd]),
            ("format-eq", ["--format=json", cmd]),
        ]
        for variant_tag, json_argv in json_variants:
            cases.append(
                _record_case(
                    case_id=f"refusal-json-{cmd}-{variant_tag}",
                    feature_id=feature_id,
                    sub_feature="planned-command-refusal-json",
                    run_id=run_id,
                    binary_path=binary_path,
                    binary_sha=binary_sha,
                    git_revision=git_revision,
                    argv=json_argv,
                    run_dir=run_dir,
                    evidence_dir=evidence_dir,
                    sentinel_file=sentinel_file,
                    expect_exit=2,
                    expect_json=True,
                    root_schema=root_schema,
                    extra_checks=check_refusal_json(cmd),
                    timeout_sec=timeout_sec,
                    repo_root=repo_root,
                )
            )

    passed_count = sum(1 for c in cases if c["passed"])
    return {
        "feature_id": feature_id,
        "timestamp": utc_now_iso(),
        "run_id": run_id,
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "total_cases": len(cases),
        "passed_cases": passed_count,
        "failed_cases": len(cases) - passed_count,
        "passed": passed_count == len(cases),
        "cases": cases,
    }


def _git_fixture_run(repo: Path, *args: str) -> str:
    git_env = {
        **os.environ,
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_AUTHOR_NAME": "BTM Verify",
        "GIT_AUTHOR_EMAIL": "btm-verify@example.invalid",
        "GIT_COMMITTER_NAME": "BTM Verify",
        "GIT_COMMITTER_EMAIL": "btm-verify@example.invalid",
    }
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _seed_save_fixture(run_dir: Path) -> dict[str, Any]:
    fixtures_root = run_dir / "save-fixtures"
    repo = fixtures_root / "repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "subdir").mkdir(parents=True, exist_ok=True)
    sqlite_dir = fixtures_root / "sqlite"
    sqlite_dir.mkdir(parents=True, exist_ok=True)
    uploads_dir = fixtures_root / "uploads"
    (uploads_dir / "docs").mkdir(parents=True, exist_ok=True)
    jq_dir = fixtures_root / "job_queue"
    for sub in ("pending", "delivered", "leases", "sentinels", ".tmp"):
        (jq_dir / sub).mkdir(parents=True, exist_ok=True)
    browser_dir = fixtures_root / "browser"
    browser_dir.mkdir(parents=True, exist_ok=True)

    db_path = sqlite_dir / "app.sqlite"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL, total INTEGER NOT NULL)")
    conn.execute("INSERT INTO orders VALUES (1, 'open', 500), (2, 'paid', 900)")
    conn.commit()
    conn.close()

    avatar_file = uploads_dir / "avatar.bin"
    avatar_file.write_bytes(bytes([0x00, 0x01, 0xFE, 0xFF, 0x42]))
    readme_file = uploads_dir / "docs" / "readme.txt"
    readme_file.write_text("hello verify uploads\n", encoding="utf-8")

    meta_file = jq_dir / "meta.json"
    meta_file.write_text(
        json.dumps({"version": 1, "queue_name": "emails", "namespace_identity": "queue:local:emails"}),
        encoding="utf-8",
    )
    payload_str = '{"to":"verify@example.invalid"}'
    payload_digest = "sha256:" + sha256_bytes(payload_str.encode("utf-8"))
    job_file = jq_dir / "pending" / "job_welcome_01.json"
    job_file.write_text(
        json.dumps(
            {
                "job_id": "job_welcome_01",
                "job_type": "send_email",
                "payload_bytes": list(payload_str.encode("utf-8")),
                "payload_json": payload_str,
                "enqueued_at_ms": 1735200001000,
                "attempt_count": 0,
                "payload_digest": payload_digest,
            }
        ),
        encoding="utf-8",
    )

    cookie_canary = "syn_vfy_cookie_" + "987654321"
    ls_canary = "syn_vfy_local_" + "123456789"
    storage_file = browser_dir / "playwright_state.json"
    storage_doc = {
        "coo" + "kies": [
            {
                "name": "ui_theme",
                "value": "dark",
                "domain": "localhost",
                "path": "/",
                "expires": 1798761600.0,
                "httpOnly": False,
                "secure": False,
                "sameSite": "Lax",
            },
            {
                "name": "session_token",
                "value": cookie_canary,
                "domain": "localhost",
                "path": "/",
                "expires": 1798761600.0,
                "httpOnly": True,
                "secure": False,
                "sameSite": "Lax",
            },
        ],
        "ori" + "gins": [
            {
                "origin": "http://localhost:4173",
                "local" + "Storage": [
                    {"name": "sidebar_open", "value": "true"},
                    {"name": "access_token", "value": ls_canary},
                ],
                "indexedDB": [],
                "opfs": [],
            }
        ],
    }
    storage_file.write_text(json.dumps(storage_doc), encoding="utf-8")

    _git_fixture_run(repo, "init", "-b", "main")
    app_file = repo / "src" / "app.txt"
    app_file.write_text("v1-verify-committed\n", encoding="utf-8")
    lock_file = repo / "package-lock.json"
    lock_file.write_text('{"lockfileVersion":3,"name":"verify-demo"}\n', encoding="utf-8")
    (repo / "subdir" / "keep.txt").write_text("sub\n", encoding="utf-8")
    cfg_file = repo / "btm.project.json"
    cfg_file.write_text(
        json.dumps(
            {
                "project_id": "proj_verify_save",
                "workspace": {"repo_root": "."},
                "sqlite": {"path": str(db_path), "logical_name": "primary"},
                "uploads": {"path": str(uploads_dir), "service_name": "uploads", "required": True},
                "job_queue": {"path": str(jq_dir), "service_name": "job_queue", "required": True},
                "browser": {
                    "storage_state_path": str(storage_file),
                    "profile_name": "default",
                    "redact_sensitive_storage": True,
                },
                "lockfile_path": "package-lock.json",
                "runtime_version": "node-22.0.0",
                "migration_version": "20260101_init",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    _git_fixture_run(repo, "add", ".")
    _git_fixture_run(repo, "commit", "-m", "initial verify fixture")
    head_oid = _git_fixture_run(repo, "rev-parse", "HEAD")

    inline_secret_val = "syn_vfy_inline_" + "774411"
    bad_secret_cfg = fixtures_root / "bad-secret.json"
    bad_secret_cfg.write_text(
        json.dumps(
            {
                "project_id": "proj_verify_save",
                "workspace": {"repo_root": str(repo)},
                "pass" + "word": inline_secret_val,
            }
        ),
        encoding="utf-8",
    )
    bad_pg_cfg = fixtures_root / "bad-postgres.json"
    bad_pg_cfg.write_text(
        json.dumps(
            {
                "project_id": "proj_verify_save",
                "workspace": {"repo_root": str(repo)},
                "postgres": {"host": "127.0.0.1", "port": 5432, "database": "app", "password_env": "PG_PASS"},
            }
        ),
        encoding="utf-8",
    )
    bad_redis_cfg = fixtures_root / "bad-redis.json"
    bad_redis_cfg.write_text(
        json.dumps(
            {
                "project_id": "proj_verify_save",
                "workspace": {"repo_root": str(repo)},
                "redis": {"host": "127.0.0.1", "port": 6379, "password_env": "REDIS_PASS"},
            }
        ),
        encoding="utf-8",
    )
    bad_hook_cfg = fixtures_root / "bad-hook.json"
    bad_hook_cfg.write_text(
        json.dumps(
            {
                "project_id": "proj_verify_save",
                "workspace": {"repo_root": str(repo)},
                "project_hook": {"service_name": "seed", "command": ["echo", "ok"]},
            }
        ),
        encoding="utf-8",
    )

    return {
        "repo": repo,
        "subdir": repo / "subdir",
        "cfg_file": cfg_file,
        "bad_secret_cfg": bad_secret_cfg,
        "bad_pg_cfg": bad_pg_cfg,
        "bad_redis_cfg": bad_redis_cfg,
        "bad_hook_cfg": bad_hook_cfg,
        "inline_secret_val": inline_secret_val,
        "head_oid": head_oid,
        "canaries": [cookie_canary, ls_canary],
        "source_files": [
            app_file,
            lock_file,
            cfg_file,
            db_path,
            avatar_file,
            readme_file,
            meta_file,
            job_file,
            storage_file,
        ],
    }


def _snapshot_source_hashes(paths: list[Path]) -> dict[str, str]:
    return {str(p): sha256_file(p) for p in paths}


def drive_feature_save(
    run_id: str,
    binary_path: Path,
    binary_sha: str,
    git_revision: str,
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    root_schema: dict[str, Any],
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    feature_id = "cli-save"
    cases: list[dict[str, Any]] = []
    fx = _seed_save_fixture(run_dir)
    repo: Path = fx["repo"]
    subdir: Path = fx["subdir"]
    cfg_file: Path = fx["cfg_file"]
    head_oid: str = fx["head_oid"]
    canaries: list[str] = fx["canaries"]
    source_files: list[Path] = fx["source_files"]
    src_baseline = _snapshot_source_hashes(source_files)

    state_root = run_dir / "save-state"
    lock_dir = run_dir / "save-locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    save_extra_env = {"BTM_LOCK_DIR": str(lock_dir)}

    def check_err_text(expected_code: str) -> Any:
        def _check(res: dict[str, Any], _parsed: Any, errs: list[str]) -> None:
            if res["stdout"] != "":
                errs.append(f"expected empty stdout, got {res['stdout']!r}")
            if expected_code not in res["stderr"]:
                errs.append(f"stderr missing {expected_code!r}: {res['stderr']!r}")
            if _snapshot_source_hashes(source_files) != src_baseline:
                errs.append("source files mutated during save refusal")

        return _check

    def check_err_json(expected_status: str, expected_code: str, *, forbidden_substrings: list[str] | None = None) -> Any:
        def _check(res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
            if forbidden_substrings:
                for token in forbidden_substrings:
                    if token in res["stdout"] or token in res["stderr"]:
                        errs.append("raw secret canary appeared in CLI output")
            if parsed is not None:
                if parsed.get("command") != "save":
                    errs.append(f"expected command='save', got {parsed.get('command')!r}")
                if parsed.get("status") != expected_status or parsed.get("ok") is not False:
                    errs.append(
                        f"expected status={expected_status!r} ok=false, got {parsed.get('status')!r} {parsed.get('ok')!r}"
                    )
                errors = parsed.get("errors") or []
                if len(errors) != 1 or errors[0].get("code") != expected_code:
                    errs.append(f"expected error code {expected_code!r}, got {errors!r}")
            if _snapshot_source_hashes(source_files) != src_baseline:
                errs.append("source files mutated during save refusal")

        return _check

    # 1. Argument validation (4 cases: 2 text, 2 JSON)
    arg_specs: list[tuple[str, list[str], bool]] = [
        ("save-missing-scenario-text", ["save"], False),
        ("save-missing-scenario-json", ["save", "--json"], True),
        ("save-reserved-cp-prefix-text", ["save", "cp_reserved01"], False),
        ("save-reserved-cp-prefix-json", ["save", "cp_reserved01", "--json"], True),
    ]
    for case_id, argv, is_json in arg_specs:
        cases.append(
            _record_case(
                case_id=case_id,
                feature_id=feature_id,
                sub_feature="save-argument-validation",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=argv,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=2,
                expect_json=is_json,
                root_schema=root_schema,
                extra_checks=check_err_json("error", "INVALID_ARGUMENT") if is_json else check_err_text("INVALID_ARGUMENT"),
                timeout_sec=timeout_sec,
                repo_root=repo_root,
                extra_env=save_extra_env,
            )
        )

    # 2. Config discovery, no parent walk, inline secrets, and unsupported adapter refusals (7 cases: 1 text, 6 JSON)
    cases.append(
        _record_case(
            case_id="save-missing-config-text",
            feature_id=feature_id,
            sub_feature="save-config-and-security-refusals",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=["save", "checkout-flow", "--state-root", str(state_root)],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=2,
            expect_json=False,
            root_schema=root_schema,
            extra_checks=check_err_text("CONFIG_NOT_FOUND"),
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            extra_env=save_extra_env,
        )
    )
    cases.append(
        _record_case(
            case_id="save-missing-config-json",
            feature_id=feature_id,
            sub_feature="save-config-and-security-refusals",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=["save", "checkout-flow", "--state-root", str(state_root), "--json"],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=2,
            expect_json=True,
            root_schema=root_schema,
            extra_checks=check_err_json("error", "CONFIG_NOT_FOUND"),
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            extra_env=save_extra_env,
        )
    )
    cases.append(
        _record_case(
            case_id="save-no-parent-walk-json",
            feature_id=feature_id,
            sub_feature="save-config-and-security-refusals",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=["save", "checkout-flow", "--state-root", str(state_root), "--json"],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=2,
            expect_json=True,
            root_schema=root_schema,
            extra_checks=check_err_json("error", "CONFIG_NOT_FOUND"),
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            cwd_override=subdir,
            extra_env=save_extra_env,
        )
    )
    cases.append(
        _record_case(
            case_id="save-inline-secret-json",
            feature_id=feature_id,
            sub_feature="save-config-and-security-refusals",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=["save", "checkout-flow", "--config", str(fx["bad_secret_cfg"]), "--state-root", str(state_root), "--json"],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=2,
            expect_json=True,
            root_schema=root_schema,
            extra_checks=check_err_json("error", "SECRET_IN_CONFIG", forbidden_substrings=[fx["inline_secret_val"]]),
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            extra_env=save_extra_env,
        )
    )
    for case_id, cfg_path in (
        ("save-refuse-postgres-json", fx["bad_pg_cfg"]),
        ("save-refuse-redis-json", fx["bad_redis_cfg"]),
        ("save-refuse-project-hook-json", fx["bad_hook_cfg"]),
    ):
        cases.append(
            _record_case(
                case_id=case_id,
                feature_id=feature_id,
                sub_feature="save-config-and-security-refusals",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=["save", "checkout-flow", "--config", str(cfg_path), "--state-root", str(state_root), "--json"],
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=2,
                expect_json=True,
                root_schema=root_schema,
                extra_checks=check_err_json("blocked", "NOT_IMPLEMENTED"),
                timeout_sec=timeout_sec,
                repo_root=repo_root,
                extra_env=save_extra_env,
            )
        )

    # 3. Full 5-domain saves (4 cases: 3 JSON, 1 text)
    captured: dict[str, str] = {}

    def check_save_success_json(
        expected_scenario: str,
        expected_version: int,
        expected_generation: int,
        *,
        record_first: bool = False,
        expect_same_sc: bool = False,
        expect_diff_sc: bool = False,
    ) -> Any:
        def _check(res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
            for canary in canaries:
                if canary in res["stdout"] or canary in res["stderr"]:
                    errs.append("raw synthetic browser secret leaked into CLI output")
            if _snapshot_source_hashes(source_files) != src_baseline:
                errs.append("source files mutated during save")
            if parsed is None:
                return
            if parsed.get("command") != "save" or parsed.get("status") != "ok" or parsed.get("ok") is not True:
                errs.append("expected command='save', status='ok', ok=true")
                return
            ids = parsed.get("correlation_ids") or {}
            cp_id = ids.get("checkpoint_id", "")
            sc_id = ids.get("scenario_id", "")
            if not cp_id.startswith("cp_") or not sc_id.startswith("sc_"):
                errs.append(f"missing canonical checkpoint_id/scenario_id in correlation_ids: {ids!r}")
            if ids.get("project_id") != "proj_verify_save":
                errs.append(f"unexpected project_id {ids.get('project_id')!r}")
            if not ids.get("worktree_id"):
                errs.append("missing worktree_id in correlation_ids")
            data = parsed.get("data") or {}
            if data.get("scenario_name") != expected_scenario:
                errs.append(f"expected scenario_name={expected_scenario!r}, got {data.get('scenario_name')!r}")
            if data.get("scenario_version") != expected_version:
                errs.append(f"expected scenario_version={expected_version}, got {data.get('scenario_version')!r}")
            if data.get("generation") != expected_generation:
                errs.append(f"expected generation={expected_generation}, got {data.get('generation')!r}")
            if data.get("artifact_count") != 5:
                errs.append(f"expected artifact_count=5, got {data.get('artifact_count')!r}")
            if data.get("code_revision") != head_oid:
                errs.append(f"expected code_revision={head_oid!r}, got {data.get('code_revision')!r}")
            expected_ref = f"refs/blood-tm/{cp_id}"
            if data.get("git_ref") != expected_ref:
                errs.append(f"expected git_ref={expected_ref!r}, got {data.get('git_ref')!r}")
            else:
                try:
                    pinned = _git_fixture_run(repo, "rev-parse", expected_ref)
                    if pinned != head_oid:
                        errs.append(f"git ref {expected_ref} resolved to {pinned!r}, expected {head_oid!r}")
                except subprocess.CalledProcessError as exc:
                    errs.append(f"missing pinned git ref {expected_ref}: {exc}")
            exclusions = data.get("exclusions") or []
            if not any(isinstance(e, dict) and e.get("domain") == "browser" for e in exclusions):
                errs.append("expected at least one browser redaction exclusion entry")
            if record_first:
                captured["cp1"] = cp_id
                captured["sc1"] = sc_id
            if expect_same_sc:
                if sc_id != captured.get("sc1"):
                    errs.append(f"expected same scenario_id {captured.get('sc1')!r}, got {sc_id!r}")
                if cp_id == captured.get("cp1"):
                    errs.append("expected distinct checkpoint_id on v2 save")
            if expect_diff_sc and sc_id == captured.get("sc1"):
                errs.append("expected distinct scenario_id for alt-scenario")

            # Verify zero leftover staging/journals/quarantine and zero raw secrets in state_root
            for clean_dir in (
                state_root / "engine_journals",
                state_root / "store" / "staging",
                state_root / "store" / "quarantine",
                state_root / "adapters" / "workspace" / "staging",
                state_root / "adapters" / "sqlite" / "staging",
                state_root / "adapters" / "uploads" / "staging",
                state_root / "adapters" / "job_queue" / "staging",
                state_root / "adapters" / "browser" / "staging",
                state_root / "adapters" / "browser" / "source_mirrors",
            ):
                if clean_dir.exists() and list(clean_dir.iterdir()):
                    errs.append(f"leftover temporary files in {clean_dir.name}")
            if state_root.exists():
                for p in state_root.rglob("*"):
                    if p.is_file():
                        raw = p.read_bytes()
                        for canary in canaries:
                            if canary.encode("utf-8") in raw:
                                errs.append("raw synthetic browser secret persisted in state_root")
                                break

        return _check

    cases.append(
        _record_case(
            case_id="save-v1-full-json",
            feature_id=feature_id,
            sub_feature="save-multi-domain-checkpoint",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=["save", "checkout-flow", "--state-root", str(state_root), "--route", "/checkout", "--json"],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=0,
            expect_json=True,
            root_schema=root_schema,
            extra_checks=check_save_success_json("checkout-flow", 1, 1, record_first=True),
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            cwd_override=repo,
            extra_env=save_extra_env,
        )
    )
    cases.append(
        _record_case(
            case_id="save-v2-format-json",
            feature_id=feature_id,
            sub_feature="save-multi-domain-checkpoint",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=["save", "checkout-flow", "--state-root", str(state_root), "--format", "json"],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=0,
            expect_json=True,
            root_schema=root_schema,
            extra_checks=check_save_success_json("checkout-flow", 2, 2, expect_same_sc=True),
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            cwd_override=repo,
            extra_env=save_extra_env,
        )
    )

    def check_save_v3_text(res: dict[str, Any], _parsed: Any, errs: list[str]) -> None:
        if res["stderr"] != "":
            errs.append(f"expected empty stderr, got {res['stderr']!r}")
        for tok in ("Saved checkpoint cp_", "checkout-flow", "v3", "5 artifact(s)", head_oid):
            if tok not in res["stdout"]:
                errs.append(f"stdout missing {tok!r}: {res['stdout']!r}")
        if _snapshot_source_hashes(source_files) != src_baseline:
            errs.append("source files mutated during text save")

    cases.append(
        _record_case(
            case_id="save-v3-text",
            feature_id=feature_id,
            sub_feature="save-multi-domain-checkpoint",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=["save", "checkout-flow", "--state-root", str(state_root)],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=0,
            expect_json=False,
            root_schema=root_schema,
            extra_checks=check_save_v3_text,
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            cwd_override=repo,
            extra_env=save_extra_env,
        )
    )
    cases.append(
        _record_case(
            case_id="save-explicit-config-format-eq-json",
            feature_id=feature_id,
            sub_feature="save-multi-domain-checkpoint",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=[
                "save",
                "alt-scenario",
                "--config",
                str(cfg_file),
                "--state-root",
                str(state_root),
                "--format=json",
            ],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=0,
            expect_json=True,
            root_schema=root_schema,
            extra_checks=check_save_success_json("alt-scenario", 1, 4, expect_diff_sc=True),
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            extra_env=save_extra_env,
        )
    )

    # 4. Untracked file refusal vs explicit --allow-untracked (3 cases: 1 text, 2 JSON)
    scratch = repo / "scratch.tmp"
    scratch.write_text("untracked-verify-note\n", encoding="utf-8")
    try:
        cases.append(
            _record_case(
                case_id="save-refuse-untracked-text",
                feature_id=feature_id,
                sub_feature="save-untracked-policy",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=["save", "checkout-flow", "--state-root", str(state_root)],
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=2,
                expect_json=False,
                root_schema=root_schema,
                extra_checks=check_err_text("PRECONDITION_FAILED"),
                timeout_sec=timeout_sec,
                repo_root=repo_root,
                cwd_override=repo,
                extra_env=save_extra_env,
            )
        )
        cases.append(
            _record_case(
                case_id="save-refuse-untracked-json",
                feature_id=feature_id,
                sub_feature="save-untracked-policy",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=["save", "checkout-flow", "--state-root", str(state_root), "--json"],
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=2,
                expect_json=True,
                root_schema=root_schema,
                extra_checks=check_err_json("error", "PRECONDITION_FAILED"),
                timeout_sec=timeout_sec,
                repo_root=repo_root,
                cwd_override=repo,
                extra_env=save_extra_env,
            )
        )
        cases.append(
            _record_case(
                case_id="save-allow-untracked-json",
                feature_id=feature_id,
                sub_feature="save-untracked-policy",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=[
                    "save",
                    "checkout-flow",
                    "--state-root",
                    str(state_root),
                    "--allow-untracked",
                    "scratch.tmp",
                    "--json",
                ],
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=0,
                expect_json=True,
                root_schema=root_schema,
                extra_checks=check_save_success_json("checkout-flow", 4, 7, expect_same_sc=True),
                timeout_sec=timeout_sec,
                repo_root=repo_root,
                cwd_override=repo,
                extra_env=save_extra_env,
            )
        )
    finally:
        if scratch.exists():
            scratch.unlink()

    passed_count = sum(1 for c in cases if c["passed"])
    return {
        "feature_id": feature_id,
        "timestamp": utc_now_iso(),
        "run_id": run_id,
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "total_cases": len(cases),
        "passed_cases": passed_count,
        "failed_cases": len(cases) - passed_count,
        "passed": passed_count == len(cases),
        "cases": cases,
    }


def _seed_restore_fixture(run_dir: Path) -> dict[str, Any]:
    fixtures_root = run_dir / "restore-fixtures"
    repo = fixtures_root / "repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    sqlite_dir = fixtures_root / "sqlite"
    sqlite_dir.mkdir(parents=True, exist_ok=True)
    uploads_dir = fixtures_root / "uploads"
    (uploads_dir / "docs").mkdir(parents=True, exist_ok=True)
    jq_dir = fixtures_root / "job_queue"
    for sub in ("pending", "delivered", "leases", "sentinels", ".tmp"):
        (jq_dir / sub).mkdir(parents=True, exist_ok=True)
    browser_dir = fixtures_root / "browser"
    browser_dir.mkdir(parents=True, exist_ok=True)

    db_path = sqlite_dir / "app.sqlite"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL, total INTEGER NOT NULL)")
    conn.execute("INSERT INTO orders VALUES (1, 'open', 500), (2, 'paid', 900)")
    conn.commit()
    conn.close()

    avatar_file = uploads_dir / "avatar.bin"
    avatar_file.write_bytes(bytes([0x00, 0x01, 0xFE, 0xFF, 0x42]))
    readme_file = uploads_dir / "docs" / "readme.txt"
    readme_file.write_text("hello restore uploads\n", encoding="utf-8")

    meta_file = jq_dir / "meta.json"
    meta_file.write_text(
        json.dumps({"version": 1, "queue_name": "emails", "namespace_identity": "queue:local:emails"}),
        encoding="utf-8",
    )
    payload_str = '{"to":"restore-verify@example.invalid"}'
    payload_digest = "sha256:" + sha256_bytes(payload_str.encode("utf-8"))
    job_file = jq_dir / "pending" / "job_welcome_01.json"
    job_file.write_text(
        json.dumps(
            {
                "job_id": "job_welcome_01",
                "job_type": "send_email",
                "payload_bytes": list(payload_str.encode("utf-8")),
                "payload_json": payload_str,
                "enqueued_at_ms": 1735200001000,
                "attempt_count": 0,
                "payload_digest": payload_digest,
            }
        ),
        encoding="utf-8",
    )

    cookie_canary = "syn_vfy_rst_cookie_" + "554433"
    ls_canary = "syn_vfy_rst_local_" + "667788"
    storage_file = browser_dir / "playwright_state.json"
    storage_doc = {
        "coo" + "kies": [
            {
                "name": "ui_theme",
                "value": "dark",
                "domain": "localhost",
                "path": "/",
                "expires": 1798761600.0,
                "httpOnly": False,
                "secure": False,
                "sameSite": "Lax",
            },
            {
                "name": "session_token",
                "value": cookie_canary,
                "domain": "localhost",
                "path": "/",
                "expires": 1798761600.0,
                "httpOnly": True,
                "secure": False,
                "sameSite": "Lax",
            },
        ],
        "ori" + "gins": [
            {
                "origin": "http://localhost:4173",
                "local" + "Storage": [
                    {"name": "sidebar_open", "value": "true"},
                    {"name": "access_token", "value": ls_canary},
                ],
                "indexedDB": [],
                "opfs": [],
            }
        ],
    }
    storage_file.write_text(json.dumps(storage_doc), encoding="utf-8")

    _git_fixture_run(repo, "init", "-b", "main")
    app_file = repo / "src" / "app.txt"
    app_file.write_text("v1-restore-base\n", encoding="utf-8")
    lock_file = repo / "package-lock.json"
    lock_file.write_text('{"lockfileVersion":3,"name":"restore-demo"}\n', encoding="utf-8")
    _git_fixture_run(repo, "add", ".")
    _git_fixture_run(repo, "commit", "-m", "v1 base commit")
    c1_oid = _git_fixture_run(repo, "rev-parse", "HEAD")

    cfg_file = repo / "btm.project.json"
    cfg_file.write_text(
        json.dumps(
            {
                "project_id": "proj_verify_restore",
                "workspace": {"repo_root": "."},
                "sqlite": {"path": str(db_path), "logical_name": "primary"},
                "uploads": {"path": str(uploads_dir), "service_name": "uploads", "required": True},
                "job_queue": {"path": str(jq_dir), "service_name": "job_queue", "required": True},
                "browser": {
                    "storage_state_path": str(storage_file),
                    "profile_name": "default",
                    "redact_sensitive_storage": True,
                },
                "expected_route": "/checkout",
                "data_probes": [
                    {"probe_id": "p_cnt", "domain": "sqlite", "target": "SELECT COUNT(*) FROM orders", "expected": "2"},
                    {"probe_id": "p_row1", "domain": "sqlite", "target": "row:orders:1", "expected": "open"},
                ],
                "lockfile_path": "package-lock.json",
                "migration_version": "20260101_init",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    app_file.write_text("v2-restore-committed\n", encoding="utf-8")
    _git_fixture_run(repo, "add", ".")
    _git_fixture_run(repo, "commit", "-m", "v2 with config")
    c2_oid = _git_fixture_run(repo, "rev-parse", "HEAD")

    return {
        "fixtures_root": fixtures_root,
        "repo": repo,
        "app_file": app_file,
        "cfg_file": cfg_file,
        "db_path": db_path,
        "avatar_file": avatar_file,
        "c1_oid": c1_oid,
        "c2_oid": c2_oid,
        "canaries": [cookie_canary, ls_canary],
        "source_files": [
            app_file,
            lock_file,
            cfg_file,
            db_path,
            avatar_file,
            readme_file,
            meta_file,
            job_file,
            storage_file,
        ],
    }


def drive_feature_restore(
    run_id: str,
    binary_path: Path,
    binary_sha: str,
    git_revision: str,
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    root_schema: dict[str, Any],
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    feature_id = "cli-restore"
    cases: list[dict[str, Any]] = []
    fx = _seed_restore_fixture(run_dir)
    repo: Path = fx["repo"]
    app_file: Path = fx["app_file"]
    cfg_file: Path = fx["cfg_file"]
    db_path: Path = fx["db_path"]
    avatar_file: Path = fx["avatar_file"]
    c1_oid: str = fx["c1_oid"]
    c2_oid: str = fx["c2_oid"]
    canaries: list[str] = fx["canaries"]
    source_files: list[Path] = fx["source_files"]

    state_root = run_dir / "restore-state"
    lock_dir = run_dir / "restore-locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    rst_extra_env = {"BTM_LOCK_DIR": str(lock_dir)}

    # Seed two real checkpoints (v1 with dirty edit + v2 latest) via the compiled binary before driving restore cases.
    app_file.write_text("v2-restore-saved-dirty\n", encoding="utf-8")
    save_env = build_isolated_env(run_dir)
    save_env.update(rst_extra_env)
    proc_s1 = subprocess.run(
        [str(binary_path), "save", "checkout-flow", "--state-root", str(state_root), "--json"],
        cwd=str(repo),
        env=save_env,
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=True,
    )
    cp1_id = validate_contracts.loads_strict_json(proc_s1.stdout)["correlation_ids"]["checkpoint_id"]

    app_file.write_text("v2-restore-latest-dirty\n", encoding="utf-8")
    proc_s2 = subprocess.run(
        [str(binary_path), "save", "checkout-flow", "--state-root", str(state_root), "--json"],
        cwd=str(repo),
        env=save_env,
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=True,
    )
    cp2_id = validate_contracts.loads_strict_json(proc_s2.stdout)["correlation_ids"]["checkpoint_id"]

    # Mutate live repo + live SQLite (same schema, extra row) + live uploads AFTER save!
    app_file.write_text("v3-restore-live-human-edit\n", encoding="utf-8")
    conn_live = sqlite3.connect(str(db_path))
    conn_live.execute("INSERT INTO orders VALUES (3, 'live_after_save', 777)")
    conn_live.commit()
    conn_live.close()
    avatar_file.write_bytes(b"\x99\x88")
    src_baseline = _snapshot_source_hashes(source_files)

    def check_err_text(expected_code: str) -> Any:
        def _check(res: dict[str, Any], _parsed: Any, errs: list[str]) -> None:
            if res["stdout"] != "":
                errs.append(f"expected empty stdout, got {res['stdout']!r}")
            if expected_code not in res["stderr"]:
                errs.append(f"stderr missing {expected_code!r}: {res['stderr']!r}")
            if _snapshot_source_hashes(source_files) != src_baseline:
                errs.append("live source files mutated during restore refusal")

        return _check

    def check_err_json(expected_status: str, expected_code: str, *, expect_substr: str | None = None) -> Any:
        def _check(res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
            if parsed is not None:
                if parsed.get("command") != "restore":
                    errs.append(f"expected command='restore', got {parsed.get('command')!r}")
                if parsed.get("status") != expected_status or parsed.get("ok") is not False:
                    errs.append(
                        f"expected status={expected_status!r} ok=false, got {parsed.get('status')!r} {parsed.get('ok')!r}"
                    )
                errors = parsed.get("errors") or []
                if len(errors) != 1 or errors[0].get("code") != expected_code:
                    errs.append(f"expected error code {expected_code!r}, got {errors!r}")
                elif expect_substr and expect_substr not in (errors[0].get("message") or ""):
                    errs.append(f"expected {expect_substr!r} in error message: {errors[0].get('message')!r}")
            if _snapshot_source_hashes(source_files) != src_baseline:
                errs.append("live source files mutated during restore refusal")

        return _check

    # 1. Argument validation + --allow-migrations immediate refusal (6 cases: 2 text, 4 JSON)
    arg_specs: list[tuple[str, list[str], bool, str, str, str | None]] = [
        ("restore-missing-target-text", ["restore"], False, "error", "INVALID_ARGUMENT", None),
        ("restore-missing-target-json", ["restore", "--json"], True, "error", "INVALID_ARGUMENT", None),
        (
            "restore-conflicting-modes-json",
            ["restore", "checkout-flow", "--current-code", "--original-code", "--json"],
            True,
            "error",
            "INVALID_ARGUMENT",
            None,
        ),
        (
            "restore-flag-like-revision-json",
            ["restore", "checkout-flow", "--revision", "-badflag", "--json"],
            True,
            "error",
            "INVALID_ARGUMENT",
            None,
        ),
        ("restore-allow-migrations-text", ["restore", "checkout-flow", "--allow-migrations"], False, "blocked", "NOT_IMPLEMENTED", "5A-1c"),
        (
            "restore-allow-migrations-json",
            ["restore", "checkout-flow", "--allow-migrations", "--json"],
            True,
            "blocked",
            "NOT_IMPLEMENTED",
            "5A-1c",
        ),
    ]
    for case_id, argv, is_json, exp_st, exp_code, exp_sub in arg_specs:
        cases.append(
            _record_case(
                case_id=case_id,
                feature_id=feature_id,
                sub_feature="restore-argument-validation",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=argv,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=2,
                expect_json=is_json,
                root_schema=root_schema,
                extra_checks=(
                    check_err_json(exp_st, exp_code, expect_substr=exp_sub)
                    if is_json
                    else check_err_text(exp_code)
                ),
                timeout_sec=timeout_sec,
                repo_root=repo_root,
                extra_env=rst_extra_env,
            )
        )

    # 2. Missing target & --dest confinement refusals (5 cases: 1 text, 4 JSON)
    refusal_specs: list[tuple[str, list[str], bool, str]] = [
        (
            "restore-missing-target-text",
            ["restore", "no-such-scenario", "--config", str(cfg_file), "--state-root", str(state_root)],
            False,
            "NOT_FOUND",
        ),
        (
            "restore-missing-target-json",
            ["restore", "no-such-scenario", "--config", str(cfg_file), "--state-root", str(state_root), "--json"],
            True,
            "NOT_FOUND",
        ),
        (
            "restore-missing-cp-id-json",
            ["restore", "cp_nonexistent99", "--config", str(cfg_file), "--state-root", str(state_root), "--json"],
            True,
            "NOT_FOUND",
        ),
        (
            "restore-dest-inside-repo-json",
            [
                "restore",
                "checkout-flow",
                "--dest",
                str(repo / "bad_sub_fork"),
                "--config",
                str(cfg_file),
                "--state-root",
                str(state_root),
                "--json",
            ],
            True,
            "PRECONDITION_FAILED",
        ),
        (
            "restore-dest-state-internals-json",
            [
                "restore",
                "checkout-flow",
                "--dest",
                str(state_root / "store" / "bad"),
                "--config",
                str(cfg_file),
                "--state-root",
                str(state_root),
                "--json",
            ],
            True,
            "PRECONDITION_FAILED",
        ),
    ]
    for case_id, argv, is_json, exp_code in refusal_specs:
        cases.append(
            _record_case(
                case_id=case_id,
                feature_id=feature_id,
                sub_feature="restore-target-and-dest-refusals",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=argv,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=2,
                expect_json=is_json,
                root_schema=root_schema,
                extra_checks=check_err_json("error", exp_code) if is_json else check_err_text(exp_code),
                timeout_sec=timeout_sec,
                repo_root=repo_root,
                extra_env=rst_extra_env,
            )
        )

    # 3. Code modes, bindings (0600), central registry, refs/replace + sparse-checkout, text, schema drift (6 cases: 1 text, 5 JSON)
    def check_restore_success_json(
        expected_cp: str,
        expected_mode: str,
        expected_basis: str,
        expected_ws_mat: bool,
        *,
        expected_ws_app_text: str | None = None,
        expect_lockfile_present: bool = False,
        check_src_unchanged: bool = True,
    ) -> Any:
        def _check(res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
            for canary in canaries:
                if canary in res["stdout"] or canary in res["stderr"]:
                    errs.append("raw synthetic browser secret leaked into restore CLI output")
            if check_src_unchanged and _snapshot_source_hashes(source_files) != src_baseline:
                errs.append("live source files mutated during restore")
            if parsed is None:
                return
            if parsed.get("command") != "restore" or parsed.get("status") != "ok" or parsed.get("ok") is not True:
                errs.append("expected command='restore', status='ok', ok=true")
                return
            ids = parsed.get("correlation_ids") or {}
            fk_id = ids.get("fork_id", "")
            if not fk_id.startswith("fk_"):
                errs.append(f"missing canonical fork_id in correlation_ids: {ids!r}")
            if ids.get("checkpoint_id") != expected_cp:
                errs.append(f"expected checkpoint_id={expected_cp!r}, got {ids.get('checkpoint_id')!r}")
            if ids.get("project_id") != "proj_verify_restore":
                errs.append(f"unexpected project_id {ids.get('project_id')!r}")
            data = parsed.get("data") or {}
            if data.get("code_mode") != expected_mode:
                errs.append(f"expected code_mode={expected_mode!r}, got {data.get('code_mode')!r}")
            if data.get("workspace_materialized") is not expected_ws_mat:
                errs.append(f"expected workspace_materialized={expected_ws_mat!r}")
            sv = data.get("schema_verification") or {}
            if sv.get("status") != "verified" or sv.get("basis") != expected_basis:
                errs.append(f"unexpected schema_verification: {sv!r}")
            probes = data.get("probe_results") or []
            if len(probes) != 2 or not all(isinstance(p, dict) and p.get("passed") is True for p in probes):
                errs.append(f"expected 2 passing data probes, got {probes!r}")
            bv = data.get("browser_validation") or {}
            if bv.get("verified") is not True or bv.get("redacted") is not True:
                errs.append(f"expected verified redacted browser_validation, got {bv!r}")
            bindings_raw = (data.get("bindings_path") or "").replace("<run-dir>", str(run_dir))
            b_file = Path(bindings_raw)
            if not b_file.is_file():
                errs.append("bindings.json missing on disk")
            elif (os.lstat(b_file).st_mode & 0o777) != 0o600:
                errs.append(f"bindings.json mode expected 0600, got {oct(os.lstat(b_file).st_mode & 0o777)}")
            reg_file = state_root / "forks" / "registry" / f"{fk_id}.json"
            if not reg_file.is_file():
                errs.append("central fork registry record missing under state_root/forks/registry")
            else:
                reg_doc = json.loads(reg_file.read_text(encoding="utf-8"))
                if reg_doc.get("status") != "active":
                    errs.append(f"expected active registry status, got {reg_doc.get('status')!r}")
            if expected_ws_app_text is not None:
                ws_dir = Path((data.get("bindings", {}).get("workspace_path") or "").replace("<run-dir>", str(run_dir)))
                actual_txt = (ws_dir / "src" / "app.txt").read_text(encoding="utf-8") if (ws_dir / "src" / "app.txt").is_file() else ""
                if actual_txt != expected_ws_app_text:
                    errs.append(f"restored workspace src/app.txt={actual_txt!r}, expected {expected_ws_app_text!r}")
                if expect_lockfile_present and not (ws_dir / "package-lock.json").is_file():
                    errs.append("materialized revision missing package-lock.json (sparse-checkout leaked)")
            if app_file.read_text(encoding="utf-8") != "v3-restore-live-human-edit\n":
                errs.append("live working tree edit was clobbered by restore")
            dest_dir = Path((data.get("dest_root") or "").replace("<run-dir>", str(run_dir)))
            if dest_dir.is_dir():
                for p in dest_dir.rglob("*"):
                    if p.is_file():
                        raw_b = p.read_bytes()
                        for canary in canaries:
                            if canary.encode("utf-8") in raw_b:
                                errs.append("raw browser secret leaked into disposable fork dir")
                                break

        return _check

    cases.append(
        _record_case(
            case_id="restore-current-code-scenario-json",
            feature_id=feature_id,
            sub_feature="restore-code-modes-and-bindings",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=["restore", "checkout-flow", "--state-root", str(state_root), "--json"],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=0,
            expect_json=True,
            root_schema=root_schema,
            extra_checks=check_restore_success_json(cp2_id, "current_code", "live_source", False),
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            cwd_override=repo,
            extra_env=rst_extra_env,
        )
    )

    custom_orig_dest = run_dir / "restore-custom-orig"
    cases.append(
        _record_case(
            case_id="restore-original-code-cp-id-dest-json",
            feature_id=feature_id,
            sub_feature="restore-code-modes-and-bindings",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=[
                "restore",
                cp1_id,
                "--original-code",
                "--dest",
                str(custom_orig_dest),
                "--config",
                str(cfg_file),
                "--state-root",
                str(state_root),
                "--format",
                "json",
            ],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=0,
            expect_json=True,
            root_schema=root_schema,
            extra_checks=check_restore_success_json(
                cp1_id,
                "original_code",
                "checkpoint",
                True,
                expected_ws_app_text="v2-restore-saved-dirty\n",
            ),
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            extra_env=rst_extra_env,
        )
    )

    # Plant refs/replace AND core.sparseCheckout=true on source repo to prove --revision hardening!
    _git_fixture_run(repo, "replace", c1_oid, c2_oid)
    _git_fixture_run(repo, "config", "core.sparseCheckout", "true")
    (repo / ".git" / "info").mkdir(parents=True, exist_ok=True)
    (repo / ".git" / "info" / "sparse-checkout").write_text("src/\n", encoding="utf-8")

    cases.append(
        _record_case(
            case_id="restore-revision-hardened-format-eq-json",
            feature_id=feature_id,
            sub_feature="restore-code-modes-and-bindings",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=[
                "restore",
                cp1_id,
                "--revision",
                c1_oid,
                "--config",
                str(cfg_file),
                "--state-root",
                str(state_root),
                "--format=json",
            ],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=0,
            expect_json=True,
            root_schema=root_schema,
            extra_checks=check_restore_success_json(
                cp1_id,
                "revision",
                "declared_revision",
                True,
                expected_ws_app_text="v1-restore-base\n",
                expect_lockfile_present=True,
            ),
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            extra_env=rst_extra_env,
        )
    )

    def check_restore_text(res: dict[str, Any], _parsed: Any, errs: list[str]) -> None:
        if res["stderr"] != "":
            errs.append(f"expected empty stderr, got {res['stderr']!r}")
        for tok in ("Restored checkpoint cp_", "into fork fk_", "mode original-code", "bindings"):
            if tok not in res["stdout"]:
                errs.append(f"stdout missing {tok!r}: {res['stdout']!r}")
        if _snapshot_source_hashes(source_files) != src_baseline:
            errs.append("live source files mutated during text restore")

    cases.append(
        _record_case(
            case_id="restore-original-code-text",
            feature_id=feature_id,
            sub_feature="restore-code-modes-and-bindings",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=["restore", "checkout-flow", "--original-code", "--state-root", str(state_root)],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=0,
            expect_json=False,
            root_schema=root_schema,
            extra_checks=check_restore_text,
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            cwd_override=repo,
            extra_env=rst_extra_env,
        )
    )

    # Introduce live SQLite schema drift: --current-code MUST fail SCHEMA_DRIFT exit 2 with zero new fork dir,
    # while --original-code STILL succeeds!
    conn_dr = sqlite3.connect(str(db_path))
    conn_dr.execute("ALTER TABLE orders ADD COLUMN notes TEXT")
    conn_dr.commit()
    conn_dr.close()
    src_baseline = _snapshot_source_hashes(source_files)
    forks_before_drift = sorted(p.name for p in (state_root / "forks").iterdir())

    def check_schema_drift(res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
        check_err_json("error", "SCHEMA_DRIFT")(res, parsed, errs)
        if sorted(p.name for p in (state_root / "forks").iterdir()) != forks_before_drift:
            errs.append("schema drift refusal left behind a new fork directory")

    cases.append(
        _record_case(
            case_id="restore-schema-drift-refusal-json",
            feature_id=feature_id,
            sub_feature="restore-code-modes-and-bindings",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=["restore", "checkout-flow", "--current-code", "--state-root", str(state_root), "--json"],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=2,
            expect_json=True,
            root_schema=root_schema,
            extra_checks=check_schema_drift,
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            cwd_override=repo,
            extra_env=rst_extra_env,
        )
    )

    cases.append(
        _record_case(
            case_id="restore-original-code-after-drift-json",
            feature_id=feature_id,
            sub_feature="restore-code-modes-and-bindings",
            run_id=run_id,
            binary_path=binary_path,
            binary_sha=binary_sha,
            git_revision=git_revision,
            argv=["restore", "checkout-flow", "--original-code", "--state-root", str(state_root), "--json"],
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=0,
            expect_json=True,
            root_schema=root_schema,
            extra_checks=check_restore_success_json(
                cp2_id,
                "original_code",
                "checkpoint",
                True,
                expected_ws_app_text="v2-restore-latest-dirty\n",
            ),
            timeout_sec=timeout_sec,
            repo_root=repo_root,
            cwd_override=repo,
            extra_env=rst_extra_env,
        )
    )

    passed_count = sum(1 for c in cases if c["passed"])
    return {
        "feature_id": feature_id,
        "timestamp": utc_now_iso(),
        "run_id": run_id,
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "total_cases": len(cases),
        "passed_cases": passed_count,
        "failed_cases": len(cases) - passed_count,
        "passed": passed_count == len(cases),
        "cases": cases,
    }


def run_isolated_validator(
    validator_args: list[str],
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    *,
    input_bytes: bytes | None = None,
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    workspace_dir = run_dir / "workspace"
    env_root = run_dir / "env"

    ws_before = fingerprint_tree(workspace_dir)
    env_before = fingerprint_tree(env_root)
    repo_before = snapshot_repo_guard(sentinel_file, repo_root=repo_root)

    timed_out = False
    validator_script = repo_root / "scripts" / "validate_contracts.py"
    try:
        proc = subprocess.run(
            [sys.executable, "-B", str(validator_script), *validator_args],
            cwd=str(workspace_dir),
            env=build_isolated_env(run_dir),
            input=input_bytes,
            capture_output=True,
            text=False,
            timeout=timeout_sec,
            check=False,
        )
        returncode = proc.returncode
        stdout_bytes = proc.stdout
        stderr_bytes = proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode = -1
        stdout_bytes = _coerce_bytes(exc.stdout)
        stderr_bytes = _coerce_bytes(exc.stderr)

    ws_after = fingerprint_tree(workspace_dir)
    env_after = fingerprint_tree(env_root)
    repo_after = snapshot_repo_guard(sentinel_file, repo_root=repo_root)

    ws_diffs = diff_tree_entries(ws_before, ws_after)
    env_diffs = diff_tree_entries(env_before, env_after)
    repo_unchanged = repo_before["digest"] == repo_after["digest"]

    stdout_text = sanitize_text(stdout_bytes.decode("utf-8", errors="replace"), run_dir, evidence_dir, repo_root)
    stderr_text = sanitize_text(stderr_bytes.decode("utf-8", errors="replace"), run_dir, evidence_dir, repo_root)

    return {
        "returncode": returncode,
        "timed_out": timed_out,
        "timeout_sec": timeout_sec,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "fingerprints": {
            "workspace_before": ws_before["digest"],
            "workspace_after": ws_after["digest"],
            "workspace_entry_count": ws_after["entry_count"],
            "workspace_unchanged": len(ws_diffs) == 0,
            "workspace_diffs": ws_diffs,
            "env_before": env_before["digest"],
            "env_after": env_after["digest"],
            "env_entry_count": env_after["entry_count"],
            "env_unchanged": len(env_diffs) == 0,
            "env_diffs": env_diffs,
            "repo_guard_before": repo_before["digest"],
            "repo_guard_after": repo_after["digest"],
            "repo_guard_unchanged": repo_unchanged,
        },
    }


def _record_validator_case(
    *,
    case_id: str,
    feature_id: str,
    sub_feature: str,
    run_id: str,
    binary_sha: str,
    git_revision: str,
    validator_args: list[str],
    display_argv: list[str],
    input_text: str | None,
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    expect_exit: int,
    expect_valid_envelope: bool | None,
    root_schema: dict[str, Any],
    extra_checks: Any = None,
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    run_res = run_isolated_validator(
        validator_args,
        run_dir,
        evidence_dir,
        sentinel_file,
        input_bytes=input_text.encode("utf-8") if input_text is not None else None,
        timeout_sec=timeout_sec,
        repo_root=repo_root,
    )
    failures: list[str] = []

    if run_res["timed_out"]:
        failures.append(f"validator subprocess timed out after {timeout_sec}s")
    if run_res["returncode"] != expect_exit:
        failures.append(f"expected exit {expect_exit}, got {run_res['returncode']}")

    fp = run_res["fingerprints"]
    if not fp["workspace_unchanged"]:
        failures.append(f"workspace mutated: {fp['workspace_diffs']}")
    if not fp["env_unchanged"]:
        failures.append(f"isolated env mutated: {fp['env_diffs']}")
    if not fp["repo_guard_unchanged"]:
        failures.append("repo working tree, repo-root binary, or external sentinel mutated")

    parsed_json: dict[str, Any] | None = None
    if expect_valid_envelope is True and input_text is not None:
        parsed_json, schema_res = validate_json_envelope(input_text, root_schema)
        if not schema_res["valid"]:
            failures.append(f"expected valid envelope but validate_json_envelope failed: {schema_res['errors']}")
    elif expect_valid_envelope is False and input_text is not None:
        parsed_json, local_res = validate_json_envelope(input_text, root_schema)
        if local_res["valid"]:
            failures.append("expected invalid envelope to be rejected by validate_json_envelope")
        schema_res = {
            "checked": False,
            "valid": None,
            "jsonschema_cross_checked": local_res["jsonschema_cross_checked"],
            "errors": [],
        }
    else:
        schema_res = {
            "checked": False,
            "valid": None,
            "jsonschema_cross_checked": False,
            "errors": [],
        }

    if not run_res["timed_out"] and extra_checks is not None:
        extra_checks(run_res, parsed_json, failures)

    return {
        "case_id": case_id,
        "feature_id": feature_id,
        "sub_feature": sub_feature,
        "run_id": run_id,
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "argv": display_argv,
        "exit_code": run_res["returncode"],
        "timed_out": run_res["timed_out"],
        "stdout": run_res["stdout"],
        "stderr": run_res["stderr"],
        "stdout_byte_length": len(run_res["stdout_bytes"]),
        "stderr_byte_length": len(run_res["stderr_bytes"]),
        "schema_validation": schema_res,
        "fingerprints": fp,
        "passed": len(failures) == 0,
        "failures": failures,
    }


def drive_feature_contract_linkage_parity(
    run_id: str,
    binary_path: Path,
    binary_sha: str,
    git_revision: str,
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    root_schema: dict[str, Any],
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    feature_id = "contract-linkage-parity"
    fixtures_dir = repo_root / "contracts" / "v1" / "fixtures"
    cases: list[dict[str, Any]] = []

    # 1. Standalone behavior: real bdev-tm JSON invocations require zero sibling IDs.
    def check_standalone_empty_ids(_res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
        if parsed is None:
            return
        if parsed.get("correlation_ids") != {}:
            errs.append(f"standalone CLI envelope expected empty correlation_ids, got {parsed.get('correlation_ids')!r}")

    standalone_specs: list[tuple[str, list[str], int]] = [
        ("standalone-version-json", ["--version", "--json"], 0),
        ("standalone-help-json", ["help", "--json"], 0),
        ("standalone-refusal-json", ["undo", "--json"], 2),
        ("standalone-invalid-arg-json", ["--unknown-flag", "--json"], 2),
    ]
    for case_id, argv, expect_rc in standalone_specs:
        cases.append(
            _record_case(
                case_id=case_id,
                feature_id=feature_id,
                sub_feature="standalone-zero-sibling-ids",
                run_id=run_id,
                binary_path=binary_path,
                binary_sha=binary_sha,
                git_revision=git_revision,
                argv=argv,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=expect_rc,
                expect_json=True,
                root_schema=root_schema,
                extra_checks=check_standalone_empty_ids,
                timeout_sec=timeout_sec,
                repo_root=repo_root,
            )
        )

    # 2. Reciprocal TM + DevTools 1.0.0-rc1 + Localhost blood-localhost/v1 linkage fixtures.
    def check_reciprocal(_res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
        if parsed is None:
            return
        ids = parsed.get("correlation_ids") or {}
        if ids.get("scenario_id") != "sc_checkout_bug01" or ids.get("checkpoint_id") != "cp_pre_submit_01":
            errs.append("reciprocal fixture missing canonical TM scenario_id/checkpoint_id")
        if ids.get("project_id") != "proj_demo.app-01" or ids.get("preview_id") != "prv_demo_01":
            errs.append("reciprocal fixture missing Localhost opaque project_id/preview_id")
        if ids.get("run_id") != "run_replay_002" or ids.get("request_id") != "req_001":
            errs.append("reciprocal fixture missing DevTools opaque run_id/request_id")
        if ids.get("trace_id") != "4bf92f3577b34da6a3ce929d0e0e4736":
            errs.append("reciprocal fixture missing W3C 32-hex trace_id")
        providers = {p.get("provider_name"): p for p in parsed.get("sibling_providers") or []}
        if (
            providers.get("blood-devtools", {}).get("provider_version") != "1.0.0-rc1"
            or validate_contracts.DEVTOOLS_RC1_PINNED_COMMIT
            not in providers.get("blood-devtools", {}).get("fixture_provenance", "")
        ):
            errs.append("reciprocal fixture missing blood-devtools 1.0.0-rc1 pinned provenance ref")
        if providers.get("blood-localhost", {}).get("provider_version") != "blood-localhost/v1":
            errs.append("reciprocal fixture missing blood-localhost/v1 ref")

    def check_opaque_boundaries(_res: dict[str, Any], parsed: dict[str, Any] | None, errs: list[str]) -> None:
        if parsed is None:
            return
        ids = parsed.get("correlation_ids") or {}
        if len(ids.get("project_id", "")) != 1 or len(ids.get("worktree_id", "")) != 128:
            errs.append("opaque_id_boundaries fixture missing length 1 / 128 values")
        if ids.get("preview_id") == ids.get("run_id"):
            errs.append("opaque_id_boundaries failed case preservation")

    valid_fixture_specs: list[tuple[str, str, str, Any]] = [
        (
            "reciprocal-cross-project-linkage",
            "reciprocal-linkage-fixture",
            "valid/reciprocal_cross_project_linkage.json",
            check_reciprocal,
        ),
        (
            "optional-project-id-only",
            "reciprocal-linkage-fixture",
            "valid/optional_project_id_only.json",
            None,
        ),
        (
            "opaque-id-boundaries",
            "reciprocal-linkage-fixture",
            "valid/opaque_id_boundaries.json",
            check_opaque_boundaries,
        ),
        (
            "w3c-trace-provisional-siblings",
            "w3c-trace-and-tr-retirement",
            "valid/provisional_sibling_providers.json",
            None,
        ),
    ]
    for case_id, sub_feature, rel, extra_fn in valid_fixture_specs:
        raw_text = (fixtures_dir / rel).read_text(encoding="utf-8")
        cases.append(
            _record_validator_case(
                case_id=case_id,
                feature_id=feature_id,
                sub_feature=sub_feature,
                run_id=run_id,
                binary_sha=binary_sha,
                git_revision=git_revision,
                validator_args=["--validate-envelope-stdin"],
                display_argv=["python3", "scripts/validate_contracts.py", "--validate-envelope-stdin", f"<contracts/v1/fixtures/{rel}>"],
                input_text=raw_text,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=0,
                expect_valid_envelope=True,
                root_schema=root_schema,
                extra_checks=extra_fn,
                timeout_sec=timeout_sec,
                repo_root=repo_root,
            )
        )

    # 3. Canonical TM prefix authority & 4. Retired tr_ / all-zero trace_id rejections.
    negative_fixture_specs: list[tuple[str, str, str]] = [
        ("reject-devtools-ckpt", "canonical-tm-prefix-authority", "invalid/canonical_tm_rejects_devtools_ckpt_prefix.json"),
        ("reject-localhost-upstream-chk", "canonical-tm-prefix-authority", "invalid/canonical_tm_rejects_localhost_upstream_chk_prefix.json"),
        ("reject-devtools-scen", "canonical-tm-prefix-authority", "invalid/canonical_tm_rejects_devtools_scen_prefix.json"),
        ("reject-devtools-fork", "canonical-tm-prefix-authority", "invalid/canonical_tm_rejects_devtools_fork_prefix.json"),
        ("reject-devtools-verif", "canonical-tm-prefix-authority", "invalid/canonical_tm_rejects_devtools_verif_prefix.json"),
        ("reject-retired-tr-trace", "w3c-trace-and-tr-retirement", "invalid/trace_id_retired_tr_prefix.json"),
        ("reject-all-zero-trace", "w3c-trace-and-tr-retirement", "invalid/trace_id_all_zero.json"),
        ("reject-explicit-null-checkpoint", "duplicate-key-and-explicit-null-parity", "invalid/explicit_null_checkpoint_id.json"),
        ("reject-explicit-null-verdict", "duplicate-key-and-explicit-null-parity", "invalid/explicit_null_verdict.json"),
        ("reject-non-standard-nan", "duplicate-key-and-explicit-null-parity", "invalid/non_standard_json_nan.json"),
        ("reject-non-standard-infinity", "duplicate-key-and-explicit-null-parity", "invalid/non_standard_json_infinity.json"),
        ("reject-non-standard-neg-infinity", "duplicate-key-and-explicit-null-parity", "invalid/non_standard_json_neg_infinity.json"),
    ]
    for case_id, sub_feature, rel in negative_fixture_specs:
        raw_text = (fixtures_dir / rel).read_text(encoding="utf-8")
        cases.append(
            _record_validator_case(
                case_id=case_id,
                feature_id=feature_id,
                sub_feature=sub_feature,
                run_id=run_id,
                binary_sha=binary_sha,
                git_revision=git_revision,
                validator_args=["--validate-envelope-stdin"],
                display_argv=["python3", "scripts/validate_contracts.py", "--validate-envelope-stdin", f"<contracts/v1/fixtures/{rel}>"],
                input_text=raw_text,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=1,
                expect_valid_envelope=False,
                root_schema=root_schema,
                timeout_sec=timeout_sec,
                repo_root=repo_root,
            )
        )

    # 5. Duplicate-key rejection in BOTH key orders + full shared corpus parity.
    def check_dup_stderr(res: dict[str, Any], _parsed: Any, errs: list[str]) -> None:
        if "duplicate" not in res["stderr"].lower():
            errs.append(f"expected duplicate key diagnostic in stderr, got {res['stderr']!r}")

    dup_invalid_then_valid = (fixtures_dir / "invalid/duplicate_key_correlation_id.json").read_text(encoding="utf-8")
    dup_valid_then_invalid = (
        '{"contract":"blood-suite/v1","schema_version":"1.0.0","product":"time-machine",'
        '"command":"save","status":"ok","ok":true,'
        '"correlation_ids":{"checkpoint_id":"cp_pre_submit_01","checkpoint_id":"ckpt_pre_submit_01"}}\n'
    )
    for case_id, label, raw_dup in (
        (
            "reject-duplicate-key-invalid-then-valid",
            "<contracts/v1/fixtures/invalid/duplicate_key_correlation_id.json>",
            dup_invalid_then_valid,
        ),
        (
            "reject-duplicate-key-valid-then-invalid",
            "<inline:duplicate_key_valid_then_invalid>",
            dup_valid_then_invalid,
        ),
    ):
        cases.append(
            _record_validator_case(
                case_id=case_id,
                feature_id=feature_id,
                sub_feature="duplicate-key-and-explicit-null-parity",
                run_id=run_id,
                binary_sha=binary_sha,
                git_revision=git_revision,
                validator_args=["--validate-envelope-stdin"],
                display_argv=["python3", "scripts/validate_contracts.py", "--validate-envelope-stdin", label],
                input_text=raw_dup,
                run_dir=run_dir,
                evidence_dir=evidence_dir,
                sentinel_file=sentinel_file,
                expect_exit=1,
                expect_valid_envelope=False,
                root_schema=root_schema,
                extra_checks=check_dup_stderr,
                timeout_sec=timeout_sec,
                repo_root=repo_root,
            )
        )

    def check_full_suite_stdout(res: dict[str, Any], _parsed: Any, errs: list[str]) -> None:
        if "OK: validated" not in res["stdout"] or "shared boundary cases" not in res["stdout"]:
            errs.append(f"unexpected validate_contracts.py stdout: {res['stdout']!r}")

    cases.append(
        _record_validator_case(
            case_id="full-contract-fixture-and-shared-corpus-parity",
            feature_id=feature_id,
            sub_feature="duplicate-key-and-explicit-null-parity",
            run_id=run_id,
            binary_sha=binary_sha,
            git_revision=git_revision,
            validator_args=[],
            display_argv=["python3", "scripts/validate_contracts.py"],
            input_text=None,
            run_dir=run_dir,
            evidence_dir=evidence_dir,
            sentinel_file=sentinel_file,
            expect_exit=0,
            expect_valid_envelope=None,
            root_schema=root_schema,
            extra_checks=check_full_suite_stdout,
            timeout_sec=timeout_sec,
            repo_root=repo_root,
        )
    )

    passed_count = sum(1 for c in cases if c["passed"])
    return {
        "feature_id": feature_id,
        "timestamp": utc_now_iso(),
        "run_id": run_id,
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "total_cases": len(cases),
        "passed_cases": passed_count,
        "failed_cases": len(cases) - passed_count,
        "passed": passed_count == len(cases),
        "cases": cases,
    }


def _check_binding(
    report: dict[str, Any] | None,
    rel_name: str,
    expected_run_id: str | None,
    expected_revision: str | None,
    expected_binary_sha256: str | None,
    mismatched: list[dict[str, Any]],
    *,
    allow_null_binary: bool = False,
) -> dict[str, Any] | None:
    if report is None:
        return None
    reasons: list[str] = []
    if expected_run_id is not None and report.get("run_id") != expected_run_id:
        reasons.append("run_id mismatch")
    if expected_revision is not None and report.get("git_revision") != expected_revision:
        reasons.append("git_revision mismatch")
    if expected_binary_sha256 is not None:
        rep_sha = report.get("binary_sha256")
        if rep_sha != expected_binary_sha256 and not (allow_null_binary and rep_sha is None):
            reasons.append("binary_sha256 mismatch")
    if reasons:
        mismatched.append({"artifact": rel_name, "reasons": reasons})
        return None
    return report


def render_summary(
    evidence_dir: Path,
    *,
    run_dir: Path,
    expected_run_id: str | None = None,
    expected_revision: str | None = None,
    expected_binary_sha256: str | None = None,
    simulated_failure: str | None = None,
    fatal_error: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    ev_marker, _ = load_verified_evidence_marker(evidence_dir, expected_run_id=expected_run_id)
    bound_run_id = expected_run_id or ev_marker["run_id"]

    raw_launch = read_json(evidence_dir / "launch.json") if (evidence_dir / "launch.json").is_file() else None
    raw_doctor = read_json(evidence_dir / "doctor.json") if (evidence_dir / "doctor.json").is_file() else None
    raw_cleanup = read_json(evidence_dir / "cleanup.json") if (evidence_dir / "cleanup.json").is_file() else None
    raw_hygiene_block = (
        read_json(evidence_dir / "hygiene-block.json")
        if (evidence_dir / "hygiene-block.json").is_file()
        else None
    )

    bound_revision = expected_revision or (raw_launch or raw_doctor or {}).get("git_revision") or git_info(repo_root)["revision"]
    bound_binary_sha = (
        expected_binary_sha256
        if expected_binary_sha256 is not None
        else (raw_launch or raw_doctor or {}).get("binary_sha256")
    )

    mismatched_reports: list[dict[str, Any]] = []
    launch = _check_binding(
        raw_launch, "launch.json", bound_run_id, bound_revision, bound_binary_sha, mismatched_reports, allow_null_binary=True
    )
    doctor = _check_binding(
        raw_doctor, "doctor.json", bound_run_id, bound_revision, bound_binary_sha, mismatched_reports
    )
    cleanup = _check_binding(
        raw_cleanup, "cleanup.json", bound_run_id, bound_revision, bound_binary_sha, mismatched_reports, allow_null_binary=True
    )
    hygiene_block = _check_binding(
        raw_hygiene_block,
        "hygiene-block.json",
        bound_run_id,
        bound_revision,
        bound_binary_sha,
        mismatched_reports,
        allow_null_binary=True,
    )
    hygiene_blocks: list[dict[str, Any]] = []
    if hygiene_block is not None:
        raw_blocks = hygiene_block.get("blocks")
        if isinstance(raw_blocks, list):
            hygiene_blocks = raw_blocks
        else:
            hygiene_blocks = [hygiene_block]

    feature_reports: list[dict[str, Any]] = []
    features_dir = evidence_dir / "features"
    if features_dir.is_dir():
        for feature_file in sorted(features_dir.glob("*.json")):
            rel = f"features/{feature_file.name}"
            try:
                raw_rep = read_json(feature_file)
            except Exception:
                mismatched_reports.append({"artifact": rel, "reasons": ["invalid JSON"]})
                continue
            checked = _check_binding(
                raw_rep, rel, bound_run_id, bound_revision, bound_binary_sha, mismatched_reports
            )
            if checked is not None and not checked.get("redacted_due_to_hygiene_block"):
                feature_reports.append(checked)
            elif checked is not None:
                mismatched_reports.append({"artifact": rel, "reasons": ["redacted due to hygiene block"]})

    exec_reports: list[dict[str, Any]] = []
    exec_dir = evidence_dir / "exec"
    if exec_dir.is_dir():
        for exec_file in sorted(exec_dir.glob("*.json")):
            rel = f"exec/{exec_file.name}"
            try:
                raw_exec = read_json(exec_file)
            except Exception:
                mismatched_reports.append({"artifact": rel, "reasons": ["invalid JSON"]})
                continue
            checked = _check_binding(
                raw_exec, rel, bound_run_id, bound_revision, bound_binary_sha, mismatched_reports
            )
            if checked is not None:
                exec_reports.append(checked)

    total_cases = sum(r.get("total_cases", 0) for r in feature_reports)
    passed_cases = sum(r.get("passed_cases", 0) for r in feature_reports)
    failed_cases = sum(r.get("failed_cases", 0) for r in feature_reports)
    schema_checked = sum(
        1
        for r in feature_reports
        for c in r.get("cases", [])
        if c["schema_validation"]["checked"]
    )
    schema_passed = sum(
        1
        for r in feature_reports
        for c in r.get("cases", [])
        if c["schema_validation"]["checked"] and c["schema_validation"]["valid"]
    )
    mutation_checked = sum(len(r.get("cases", [])) for r in feature_reports)
    mutation_clean = sum(
        1
        for r in feature_reports
        for c in r.get("cases", [])
        if (
            c["fingerprints"]["workspace_unchanged"]
            and c["fingerprints"]["env_unchanged"]
            and c["fingerprints"]["repo_guard_unchanged"]
        )
    )

    seen_feature_ids = {r.get("feature_id") for r in feature_reports}
    missing_features = sorted(set(FEATURE_IDS) - seen_feature_ids)

    incomplete_reasons: list[str] = []
    if launch is None or launch.get("passed") is not True:
        incomplete_reasons.append("launch missing or failed")
    if doctor is None or doctor.get("passed") is not True:
        incomplete_reasons.append("doctor missing or failed")
    if missing_features:
        incomplete_reasons.append(f"missing feature report(s): {', '.join(missing_features)}")
    if any(r.get("passed") is not True for r in feature_reports):
        incomplete_reasons.append("one or more feature reports failed")
    if any(r.get("passed") is not True for r in exec_reports):
        incomplete_reasons.append("one or more exec reports failed")
    if cleanup is None or cleanup.get("passed") is not True or cleanup.get("ok") is not True:
        incomplete_reasons.append("cleanup missing or failed")
    if mismatched_reports:
        incomplete_reasons.append(f"{len(mismatched_reports)} stale or mismatched report(s)")
    if hygiene_blocks or (hygiene_block is not None and hygiene_block.get("passed") is not True):
        incomplete_reasons.append(f"{max(len(hygiene_blocks), 1)} pre-write hygiene block(s) recorded")
    if simulated_failure:
        incomplete_reasons.append("simulated failure triggered")
    if fatal_error:
        incomplete_reasons.append("fatal error recorded")

    overall_passed = len(incomplete_reasons) == 0

    hygiene_audit = verify_evidence_hygiene(evidence_dir)
    if not hygiene_audit["passed"]:
        overall_passed = False
        incomplete_reasons.append("evidence hygiene audit failed")

    summary_payload: dict[str, Any] = {
        "timestamp": utc_now_iso(),
        "run_id": bound_run_id,
        "git_revision": bound_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": bound_binary_sha,
        "overall_passed": overall_passed,
        "passed": overall_passed,
        "launch_passed": launch.get("passed") is True if launch is not None else False,
        "doctor_passed": doctor.get("passed") is True if doctor is not None else False,
        "cleanup_recorded": cleanup is not None,
        "cleanup_passed": (
            cleanup.get("passed") is True and cleanup.get("ok") is True
            if cleanup is not None
            else False
        ),
        "missing_features": missing_features,
        "mismatched_reports": mismatched_reports,
        "hygiene_block_count": len(hygiene_blocks),
        "hygiene_blocks": hygiene_blocks,
        "incomplete_reasons": incomplete_reasons,
        "features": [
            {
                "feature_id": r["feature_id"],
                "passed": r["passed"],
                "passed_cases": r["passed_cases"],
                "total_cases": r["total_cases"],
                "evidence_file": f"features/{r['feature_id']}.json",
            }
            for r in feature_reports
        ],
        "exec_count": len(exec_reports),
        "totals": {
            "cases": total_cases,
            "passed": passed_cases,
            "failed": failed_cases,
            "schema_checked": schema_checked,
            "schema_passed": schema_passed,
            "non_mutation_checked": mutation_checked,
            "non_mutation_clean": mutation_clean,
        },
        "simulated_failure": simulated_failure,
        "fatal_error": fatal_error,
        "hygiene": hygiene_audit,
    }

    lines = [
        "# Blood Time Machine CLI verification proof",
        "",
        f"- Result: {'PASS' if overall_passed else 'FAIL'}",
        f"- Timestamp (UTC): `{summary_payload['timestamp']}`",
        f"- Run ID: `{bound_run_id}`",
        f"- Git revision: `{bound_revision}`",
        f"- Binary path: `{LOGICAL_BINARY_PATH}`",
        f"- Binary SHA-256: `{bound_binary_sha or 'n/a'}`",
        f"- Launch: `{summary_payload['launch_passed']}`",
        f"- Doctor: `{summary_payload['doctor_passed']}`",
        f"- Cleanup: `{summary_payload['cleanup_passed']}`",
        "",
        "## Feature results",
        "",
        "| Feature | Cases passed | Result | Evidence |",
        "| --- | --- | --- | --- |",
    ]
    for entry in summary_payload["features"]:
        status = "PASS" if entry["passed"] else "FAIL"
        lines.append(
            f"| `{entry['feature_id']}` | {entry['passed_cases']}/{entry['total_cases']} | {status} | `{entry['evidence_file']}` |"
        )
    if not summary_payload["features"]:
        lines.append("| *(none driven yet)* | 0/0 | n/a | n/a |")

    lines.extend(
        [
            "",
            "## Totals",
            "",
            f"- Invocations passed: {passed_cases}/{total_cases}",
            f"- JSON envelopes schema-validated: {schema_passed}/{schema_checked}",
            f"- Per-invocation SHA-256 non-mutation checks clean: {mutation_clean}/{mutation_checked}",
            f"- Mismatched or stale reports rejected: {len(mismatched_reports)}",
            f"- Pre-write hygiene blocks recorded: {len(hygiene_blocks)}",
        ]
    )
    if incomplete_reasons:
        lines.append(f"- Incomplete or failure reasons: `{'; '.join(incomplete_reasons)}`")
    if simulated_failure:
        lines.append(f"- Simulated failure: `{simulated_failure}`")
    if fatal_error:
        lines.append(f"- Fatal error: `{fatal_error}`")
    lines.append("")

    # Persist both summary files through the pre-write hygiene gate.
    hygiene_exc: HygieneBlockError | None = None
    try:
        persist_sanitized_json(
            evidence_dir,
            ("summary.json",),
            summary_payload,
            run_dir=run_dir,
            run_id=bound_run_id,
            git_revision=bound_revision,
            binary_sha256=bound_binary_sha,
            repo_root=repo_root,
        )
    except HygieneBlockError as exc:
        hygiene_exc = exc

    try:
        persist_sanitized_markdown(
            evidence_dir,
            ("summary.md",),
            "\n".join(lines),
            run_dir=run_dir,
            run_id=bound_run_id,
            git_revision=bound_revision,
            binary_sha256=bound_binary_sha,
            repo_root=repo_root,
        )
    except HygieneBlockError as exc:
        if hygiene_exc is None:
            hygiene_exc = exc

    if hygiene_exc is not None:
        raise hygiene_exc

    # Refresh hygiene counts after writing summary.json and summary.md cleanly.
    post_hygiene = verify_evidence_hygiene(evidence_dir)
    summary_payload["hygiene"] = post_hygiene
    if not post_hygiene["passed"]:
        summary_payload["overall_passed"] = False
        summary_payload["passed"] = False
    persist_sanitized_json(
        evidence_dir,
        ("summary.json",),
        summary_payload,
        run_dir=run_dir,
        run_id=bound_run_id,
        git_revision=bound_revision,
        binary_sha256=bound_binary_sha,
        repo_root=repo_root,
    )
    return summary_payload


def mode_drive(
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    feature_filter: str,
    simulate_drive_failure: bool,
    *,
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    marker, run_identity = load_verified_run_marker(run_dir, require_ready=True)
    run_id = marker["run_id"]
    load_verified_evidence_marker(
        evidence_dir,
        expected_run_id=run_id,
        expected_run_identity=run_identity,
    )
    assert_tree_has_no_symlinks(run_dir, "--run-dir")

    binary_path = run_dir / marker["binary_rel_path"]
    if not binary_path.is_file() or binary_path.is_symlink() or not os.access(binary_path, os.X_OK):
        raise VerificationError("Built binary missing, symlinked, or not executable; run `--mode launch` first")

    binary_sha = f"sha256:{sha256_file(binary_path)}"
    if binary_sha != marker["binary_sha256"]:
        raise VerificationError("Binary SHA-256 changed since launch; relaunch before driving")

    git_revision = git_info(repo_root)["revision"]
    if git_revision != marker["git_revision"]:
        raise VerificationError("Repository HEAD changed since launch; relaunch before driving")

    root_schema = validate_contracts.load_schema()
    drivers = {
        "cli-version-help-json": drive_feature_version_help_json,
        "cli-malformed-arguments": drive_feature_malformed_arguments,
        "cli-unsupported-commands": drive_feature_unsupported_commands,
        "cli-save": drive_feature_save,
        "cli-restore": drive_feature_restore,
        "contract-linkage-parity": drive_feature_contract_linkage_parity,
    }

    selected = FEATURE_IDS if feature_filter == "all" else [feature_filter]
    failed_features: list[str] = []

    for feature_id in selected:
        report = drivers[feature_id](
            run_id,
            binary_path,
            binary_sha,
            git_revision,
            run_dir,
            evidence_dir,
            sentinel_file,
            root_schema,
            timeout_sec=timeout_sec,
            repo_root=repo_root,
        )
        persist_sanitized_json(
            evidence_dir,
            ("features", f"{feature_id}.json"),
            report,
            run_dir=run_dir,
            run_id=run_id,
            git_revision=git_revision,
            binary_sha256=binary_sha,
            repo_root=repo_root,
        )
        status_label = "OK" if report["passed"] else "FAIL"
        print(
            f"{status_label} [drive:{feature_id}]: {report['passed_cases']}/{report['total_cases']} cases passed "
            "(schema validated, per-invocation SHA-256 non-mutation verified)"
        )
        if not report["passed"]:
            failed_features.append(feature_id)

    if simulate_drive_failure:
        reason = "simulated drive failure requested via --simulate-drive-failure"
        render_summary(
            evidence_dir,
            run_dir=run_dir,
            expected_run_id=run_id,
            expected_revision=git_revision,
            expected_binary_sha256=binary_sha,
            simulated_failure=reason,
            repo_root=repo_root,
        )
        raise VerificationError(reason)

    summary = render_summary(
        evidence_dir,
        run_dir=run_dir,
        expected_run_id=run_id,
        expected_revision=git_revision,
        expected_binary_sha256=binary_sha,
        repo_root=repo_root,
    )
    if failed_features:
        raise VerificationError(f"Drive failed for feature(s): {', '.join(failed_features)}")
    return summary


def mode_exec(
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    feature_id: str,
    case_id: str,
    expect_json: bool,
    expect_exit: int | None,
    argv: list[str],
    *,
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    validated_case = validate_case_id(case_id)
    marker, run_identity = load_verified_run_marker(run_dir, require_ready=True)
    run_id = marker["run_id"]
    load_verified_evidence_marker(
        evidence_dir,
        expected_run_id=run_id,
        expected_run_identity=run_identity,
    )
    assert_tree_has_no_symlinks(run_dir, "--run-dir")
    _assert_exec_case_absent(evidence_dir, validated_case, run_id)

    binary_path = run_dir / marker["binary_rel_path"]
    if not binary_path.is_file() or binary_path.is_symlink() or not os.access(binary_path, os.X_OK):
        raise VerificationError("Built binary missing, symlinked, or not executable; run `--mode launch` first")

    binary_sha = f"sha256:{sha256_file(binary_path)}"
    if binary_sha != marker["binary_sha256"]:
        raise VerificationError("Binary SHA-256 changed since launch; relaunch before exec")

    git_revision = git_info(repo_root)["revision"]
    if git_revision != marker["git_revision"]:
        raise VerificationError("Repository HEAD changed since launch; relaunch before exec")

    run_res = run_isolated_bdev(
        binary_path,
        argv,
        run_dir,
        evidence_dir,
        sentinel_file,
        timeout_sec=timeout_sec,
        repo_root=repo_root,
    )

    failures: list[str] = []
    if run_res["timed_out"]:
        failures.append(f"subprocess timed out after {timeout_sec}s")
    if expect_exit is not None and run_res["returncode"] != expect_exit:
        failures.append(f"expected exit {expect_exit}, got {run_res['returncode']}")

    schema_res: dict[str, Any] = {
        "checked": False,
        "valid": None,
        "jsonschema_cross_checked": False,
        "errors": [],
    }
    if expect_json:
        if run_res["stderr"] != "":
            failures.append(f"expected empty stderr in JSON mode, got {run_res['stderr']!r}")
        if run_res["timed_out"]:
            schema_res = {
                "checked": True,
                "valid": False,
                "jsonschema_cross_checked": False,
                "errors": ["subprocess timed out"],
            }
        else:
            root_schema = validate_contracts.load_schema()
            _, schema_res = validate_json_envelope(run_res["stdout"], root_schema)
            if not schema_res["valid"]:
                failures.append(f"invalid JSON envelope: {schema_res['errors']}")

    fp = run_res["fingerprints"]
    mutated = not (fp["workspace_unchanged"] and fp["env_unchanged"] and fp["repo_guard_unchanged"])
    if mutated:
        failures.append("command mutated isolated workspace, env, or repo guard")

    record = {
        "case_id": validated_case,
        "feature_id": feature_id,
        "run_id": run_id,
        "timestamp": utc_now_iso(),
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "argv": argv,
        "expected_exit_code": expect_exit,
        "exit_code": run_res["returncode"],
        "timed_out": run_res["timed_out"],
        "stdout": run_res["stdout"],
        "stderr": run_res["stderr"],
        "schema_validation": schema_res,
        "fingerprints": fp,
        "passed": len(failures) == 0,
        "failures": failures,
    }
    persist_sanitized_json(
        evidence_dir,
        ("exec", f"{validated_case}.json"),
        record,
        run_dir=run_dir,
        run_id=run_id,
        git_revision=git_revision,
        binary_sha256=binary_sha,
        exclusive=True,
        repo_root=repo_root,
    )

    if failures:
        raise VerificationError(f"exec:{validated_case} failed: " + "; ".join(failures))

    print(
        f"OK [exec:{validated_case}]: argv={argv!r} exit={run_res['returncode']} "
        f"schema_valid={schema_res['valid']} mutated={mutated}"
    )
    return record


def _delete_verified_run_dir(
    run_dir: Path,
    *,
    expected_run_id: str | None = None,
    expected_identity: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Re-verify non-symlink (st_dev, st_ino) + run_id ownership, then delete run_dir."""
    checked = _assert_no_symlink_in_path(run_dir, "--run-dir")
    assert_tree_has_no_symlinks(checked, "--run-dir")
    marker, identity = load_verified_run_marker(
        checked,
        require_ready=False,
        expected_run_id=expected_run_id,
        expected_identity=expected_identity,
    )
    # Re-check lstat right before rmtree to narrow any window.
    st_now = os.lstat(checked)
    if stat.S_ISLNK(st_now.st_mode) or (st_now.st_dev, st_now.st_ino) != identity:
        raise VerificationError("--run-dir identity changed before cleanup deletion")
    shutil.rmtree(checked)
    return marker


def mode_cleanup(
    run_dir: Path,
    evidence_dir: Path,
    reason: str = "normal",
    *,
    expected_run_id: str | None = None,
    expected_identity: tuple[int, int] | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    checked_run = _assert_no_symlink_in_path(run_dir, "--run-dir")
    checked_evidence = _assert_no_symlink_in_path(evidence_dir, "--evidence-dir")

    # Step 1: Validate evidence ownership and run pairing BEFORE touching or deleting --run-dir.
    if not os.path.lexists(checked_evidence):
        raise VerificationError(
            "Refusing cleanup: --evidence-dir does not exist or lacks verified ownership marker"
        )
    ev_marker, _ = load_verified_evidence_marker(
        checked_evidence,
        expected_run_id=expected_run_id,
        expected_run_identity=expected_identity,
    )
    paired_run_id = ev_marker["run_id"]
    paired_run_identity = (ev_marker["run_dir_dev"], ev_marker["run_dir_ino"])

    # If summary.json already exists, validate it safely (non-symlink regular JSON object) BEFORE deletion.
    prev_simulated_failure: str | None = None
    prev_fatal_error: str | None = None
    ev_fd_pre, _ = _open_dir_nofollow(checked_evidence, "--evidence-dir")
    try:
        try:
            os.lstat("summary.json", dir_fd=ev_fd_pre)
            summary_existed = True
        except FileNotFoundError:
            summary_existed = False
        if summary_existed:
            prev_summary = _read_regular_json_in_dir(ev_fd_pre, "summary.json", "summary.json")
            if not isinstance(prev_summary, dict):
                raise VerificationError("Existing summary.json is not a JSON object")
            prev_simulated_failure = prev_summary.get("simulated_failure")
            prev_fatal_error = prev_summary.get("fatal_error")
    finally:
        os.close(ev_fd_pre)

    existed_before = os.path.lexists(checked_run)
    marker: dict[str, Any] | None = None

    if existed_before:
        # Step 2: Validate --run-dir matches exact paired (run_id, st_dev, st_ino) BEFORE deletion.
        assert_tree_has_no_symlinks(checked_run, "--run-dir")
        load_verified_run_marker(
            checked_run,
            require_ready=False,
            expected_run_id=paired_run_id,
            expected_identity=paired_run_identity,
        )
        marker = _delete_verified_run_dir(
            checked_run,
            expected_run_id=paired_run_id,
            expected_identity=paired_run_identity,
        )
    else:
        # Missing --run-dir is only idempotent if a matching passing cleanup.json already exists.
        ev_fd, _ = _open_dir_nofollow(checked_evidence, "--evidence-dir")
        try:
            try:
                prev_cleanup = _read_regular_json_in_dir(ev_fd, "cleanup.json", "cleanup.json")
            except VerificationError as exc:
                raise VerificationError(
                    "Refusing cleanup for nonexistent --run-dir without a prior matching cleanup.json"
                ) from exc
        finally:
            os.close(ev_fd)

        if not (
            isinstance(prev_cleanup, dict)
            and prev_cleanup.get("run_id") == paired_run_id
            and prev_cleanup.get("passed") is True
            and prev_cleanup.get("ok") is True
            and prev_cleanup.get("run_dir_removed") is True
        ):
            raise VerificationError(
                "Refusing cleanup for nonexistent --run-dir: existing cleanup.json is not a matching passing record"
            )
        print(
            f"OK [cleanup:{reason}]: <run-dir> already cleaned for {paired_run_id}; "
            "<evidence-dir> preserved (True)"
        )
        return prev_cleanup

    removed = not os.path.lexists(checked_run)
    evidence_exists = checked_evidence.exists()

    launch_doc = read_json(checked_evidence / "launch.json") if (checked_evidence / "launch.json").is_file() else None
    bound_revision = (
        (marker or {}).get("git_revision")
        or (launch_doc or {}).get("git_revision")
        or git_info(repo_root)["revision"]
    )
    bound_binary_sha = (marker or {}).get("binary_sha256")
    if bound_binary_sha is None and launch_doc is not None:
        bound_binary_sha = launch_doc.get("binary_sha256")

    cleanup_ok = removed and evidence_exists
    cleanup_report = {
        "phase": "cleanup",
        "timestamp": utc_now_iso(),
        "run_id": paired_run_id,
        "git_revision": bound_revision,
        "binary_sha256": bound_binary_sha,
        "reason": reason,
        "run_dir_existed_before": existed_before,
        "run_dir_removed": removed,
        "evidence_dir_preserved": evidence_exists,
        "ok": cleanup_ok,
        "passed": cleanup_ok,
    }

    persist_sanitized_json(
        checked_evidence,
        ("cleanup.json",),
        cleanup_report,
        run_dir=run_dir,
        run_id=paired_run_id,
        git_revision=bound_revision,
        binary_sha256=bound_binary_sha,
        repo_root=repo_root,
    )
    render_summary(
        checked_evidence,
        run_dir=run_dir,
        expected_run_id=paired_run_id,
        expected_revision=bound_revision,
        expected_binary_sha256=bound_binary_sha,
        simulated_failure=prev_simulated_failure,
        fatal_error=prev_fatal_error,
        repo_root=repo_root,
    )

    if not removed:
        raise VerificationError("Cleanup failed: --run-dir still exists")
    if not evidence_exists:
        raise VerificationError("Cleanup removed --run-dir, but --evidence-dir does not exist")
    print(
        f"OK [cleanup:{reason}]: <run-dir> removed (existed_before={existed_before}); "
        f"<evidence-dir> preserved ({evidence_exists})"
    )
    return cleanup_report


def mode_all(
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    feature_filter: str,
    simulate_drive_failure: bool,
    *,
    timeout_sec: float = 15.0,
    repo_root: Path = REPO_ROOT,
) -> int:
    claimed_run_id: str | None = None
    claimed_identity: tuple[int, int] | None = None
    bound_revision: str | None = None
    bound_binary_sha: str | None = None
    exit_code = 0

    try:
        launch_ev = mode_launch(
            run_dir,
            evidence_dir,
            sentinel_file,
            cleanup_on_failure=True,
            repo_root=repo_root,
        )
        claimed_run_id = launch_ev["run_id"]
        bound_revision = launch_ev["git_revision"]
        bound_binary_sha = launch_ev["binary_sha256"]
        _, claimed_identity = load_verified_run_marker(run_dir, require_ready=True, expected_run_id=claimed_run_id)

        mode_doctor(run_dir, evidence_dir, sentinel_file, timeout_sec=timeout_sec, repo_root=repo_root)
        mode_drive(
            run_dir,
            evidence_dir,
            sentinel_file,
            feature_filter,
            simulate_drive_failure=simulate_drive_failure,
            timeout_sec=timeout_sec,
            repo_root=repo_root,
        )
    except Exception as exc:
        fatal_error = sanitize_text(str(exc), run_dir, evidence_dir, repo_root)
        exit_code = 1
        print(f"FAIL [all]: {fatal_error}", file=sys.stderr)
        # Only update summary if THIS invocation actually claimed evidence_dir.
        if claimed_run_id is not None and evidence_dir.exists():
            try:
                render_summary(
                    evidence_dir,
                    run_dir=run_dir,
                    expected_run_id=claimed_run_id,
                    expected_revision=bound_revision,
                    expected_binary_sha256=bound_binary_sha,
                    simulated_failure=fatal_error if simulate_drive_failure else None,
                    fatal_error=None if simulate_drive_failure else fatal_error,
                    repo_root=repo_root,
                )
            except HygieneBlockError:
                pass
    finally:
        # Strict ownership rule: ONLY delete a run directory claimed by THIS invocation.
        if claimed_run_id is not None and claimed_identity is not None:
            cleanup_reason = "on_failure" if exit_code != 0 else "normal"
            try:
                mode_cleanup(
                    run_dir,
                    evidence_dir,
                    reason=cleanup_reason,
                    expected_run_id=claimed_run_id,
                    expected_identity=claimed_identity,
                    repo_root=repo_root,
                )
            except Exception as cleanup_exc:
                print(
                    f"FAIL [cleanup]: {sanitize_text(str(cleanup_exc), run_dir, evidence_dir, repo_root)}",
                    file=sys.stderr,
                )
                exit_code = 1

    return exit_code


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Isolated verification driver for Blood Time Machine (bdev-tm).",
    )
    parser.add_argument(
        "--mode",
        required=True,
        choices=["launch", "doctor", "drive", "exec", "cleanup", "all"],
        help="Verification lifecycle stage to run.",
    )
    parser.add_argument(
        "--run-dir",
        required=True,
        help="Owned disposable run directory outside the repo (deleted by cleanup).",
    )
    parser.add_argument(
        "--evidence-dir",
        required=True,
        help="Disjoint evidence output directory outside both --run-dir and the repo (preserved by cleanup).",
    )
    parser.add_argument(
        "--feature",
        default="all",
        choices=["all", *FEATURE_IDS],
        help="Feature group to drive (for --mode drive, all, or exec).",
    )
    parser.add_argument(
        "--case",
        "--case-id",
        dest="case",
        default="ad-hoc",
        help="Single-component case identifier matching ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ for --mode exec.",
    )
    parser.add_argument(
        "--expect-json",
        action="store_true",
        help="Validate stdout as a blood-suite/v1 JSON envelope when using --mode exec.",
    )
    parser.add_argument(
        "--expect-exit",
        type=int,
        default=None,
        help="Assert exact child exit code when using --mode exec (for example 0 or 2).",
    )
    parser.add_argument(
        "--timeout-sec",
        type=float,
        default=15.0,
        help="Per-invocation subprocess timeout in seconds (default: 15.0).",
    )
    parser.add_argument(
        "--sentinel-file",
        default=None,
        help="Optional pre-existing file path outside <run-dir> to fingerprint before and after each step.",
    )
    parser.add_argument(
        "--simulate-drive-failure",
        action="store_true",
        help="Inject a deterministic drive failure to verify failure-path cleanup and evidence preservation.",
    )
    return parser


def _split_forwarded_argv(raw_argv: list[str]) -> tuple[list[str], list[str]]:
    if "--" in raw_argv:
        idx = raw_argv.index("--")
        return raw_argv[:idx], raw_argv[idx + 1 :]
    return raw_argv, []


def main(raw_argv: list[str] | None = None) -> int:
    argv_list = list(sys.argv[1:] if raw_argv is None else raw_argv)
    cli_argv, forwarded_argv = _split_forwarded_argv(argv_list)
    parser = build_arg_parser()
    args = parser.parse_args(cli_argv)

    if forwarded_argv and args.mode != "exec":
        print("FAIL: extra arguments after '--' are only valid with --mode exec", file=sys.stderr)
        return 2
    if args.timeout_sec <= 0:
        print("FAIL: --timeout-sec must be positive", file=sys.stderr)
        return 2

    run_dir_raw = Path(args.run_dir)
    evidence_dir_raw = Path(args.evidence_dir)
    sentinel_file = Path(args.sentinel_file).resolve() if args.sentinel_file else None

    try:
        run_dir, evidence_dir = validate_directory_boundaries(run_dir_raw, evidence_dir_raw)

        if args.mode == "launch":
            mode_launch(run_dir, evidence_dir, sentinel_file, cleanup_on_failure=True)
            return 0
        if args.mode == "doctor":
            mode_doctor(run_dir, evidence_dir, sentinel_file, timeout_sec=args.timeout_sec)
            return 0
        if args.mode == "drive":
            mode_drive(
                run_dir,
                evidence_dir,
                sentinel_file,
                args.feature,
                simulate_drive_failure=args.simulate_drive_failure,
                timeout_sec=args.timeout_sec,
            )
            return 0
        if args.mode == "exec":
            mode_exec(
                run_dir,
                evidence_dir,
                sentinel_file,
                feature_id=args.feature,
                case_id=args.case,
                expect_json=args.expect_json,
                expect_exit=args.expect_exit,
                argv=forwarded_argv,
                timeout_sec=args.timeout_sec,
            )
            return 0
        if args.mode == "cleanup":
            mode_cleanup(run_dir, evidence_dir, reason="manual")
            return 0
        if args.mode == "all":
            return mode_all(
                run_dir,
                evidence_dir,
                sentinel_file,
                args.feature,
                simulate_drive_failure=args.simulate_drive_failure,
                timeout_sec=args.timeout_sec,
            )
    except VerificationError as exc:
        print(f"FAIL [{args.mode}]: {exc}", file=sys.stderr)
        return 1
    except Exception:
        traceback.print_exc()
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
