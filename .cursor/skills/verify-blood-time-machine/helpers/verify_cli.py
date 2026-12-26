#!/usr/bin/env python3
"""Isolated end-to-end verification helper for Blood Time Machine (bdev-tm).

Implements the pstack verification lifecycle for the bdev-tm CLI:
  - launch:  Build bdev-tm into an owned <run-dir>/bin/bdev-tm without touching
             any developer ./bdev-tm binary or working-tree files at repo root.
  - doctor:  Read-only readiness check verifying revision, binary SHA-256,
             version JSON contract conformance, and zero mutations.
  - drive:   Exercise mapped CLI feature groups in text and --json modes with
             per-invocation SHA-256 content fingerprinting and independent
             JSON Schema Draft 2020-12 validation.
  - exec:    Run a single isolated bdev-tm command with full fingerprinting and
             sanitized proof capture.
  - cleanup: Remove <run-dir> safely (requiring its run ownership marker) while
             preserving --evidence-dir untouched.
  - all:     Run launch -> doctor -> drive inside try/finally so cleanup always
             removes <run-dir> on both success and failure while preserving proof.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import traceback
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
LOGICAL_BINARY_PATH = "<run-dir>/bin/bdev-tm"

PLANNED_COMMANDS = [
    "save",
    "restore",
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

ALL_COMMANDS = [*PLANNED_COMMANDS, "version", "help"]

FEATURE_IDS = [
    "cli-version-help-json",
    "cli-malformed-arguments",
    "cli-unsupported-commands",
]


class VerificationError(RuntimeError):
    """Raised when a verification lifecycle check fails."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    for candidate in ("/tmp", "/var/tmp", "/private/tmp"):
        p = Path(candidate)
        if p.exists():
            roots.add(p.resolve())
    return roots


def validate_directory_boundaries(run_dir: Path, evidence_dir: Path) -> tuple[Path, Path]:
    """Fail-closed validation ensuring run_dir and evidence_dir are safe and disjoint."""
    if os.path.lexists(run_dir) and run_dir.is_symlink():
        raise VerificationError("Refusing to use a symlink as --run-dir")
    if os.path.lexists(evidence_dir) and evidence_dir.is_symlink():
        raise VerificationError("Refusing to use a symlink as --evidence-dir")

    resolved_run = run_dir.resolve()
    resolved_evidence = evidence_dir.resolve()
    forbidden = _forbidden_roots()

    if resolved_run in forbidden:
        raise VerificationError("Refusing unsafe top-level directory as --run-dir")
    if resolved_evidence in forbidden:
        raise VerificationError("Refusing unsafe top-level directory as --evidence-dir")

    if is_same_or_child(resolved_run, REPO_ROOT) or is_same_or_child(REPO_ROOT, resolved_run):
        raise VerificationError("--run-dir must be outside the repository working tree")
    if is_same_or_child(resolved_evidence, REPO_ROOT) or is_same_or_child(REPO_ROOT, resolved_evidence):
        raise VerificationError("--evidence-dir must be outside the repository working tree")

    if is_same_or_child(resolved_evidence, resolved_run) or is_same_or_child(resolved_run, resolved_evidence):
        raise VerificationError("--evidence-dir and --run-dir must be strictly disjoint")

    return resolved_run, resolved_evidence


def sanitize_text(text: str, run_dir: Path, evidence_dir: Path) -> str:
    """Replace local filesystem paths with logical placeholders so evidence stays sanitized."""
    replacements: list[tuple[str, str]] = []
    candidates = [
        (str(run_dir), "<run-dir>"),
        (str(run_dir.resolve()), "<run-dir>"),
        (str(evidence_dir), "<evidence-dir>"),
        (str(evidence_dir.resolve()), "<evidence-dir>"),
        (str(REPO_ROOT), "<repo-root>"),
        (str(REPO_ROOT.resolve()), "<repo-root>"),
        (str(Path.home()), "<home>"),
        (str(Path.home().resolve()), "<home>"),
    ]
    seen: set[str] = set()
    for raw, label in sorted(candidates, key=lambda item: len(item[0]), reverse=True):
        if raw and raw not in seen:
            seen.add(raw)
            replacements.append((raw, label))

    out = text
    for raw, label in replacements:
        out = out.replace(raw, label)
    return out


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    path.write_text(rendered, encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_evidence_hygiene(evidence_dir: Path) -> dict[str, Any]:
    """Scan every file written under --evidence-dir with scripts/check_hygiene.py rules."""
    findings: list[dict[str, str]] = []
    scanned_files = 0
    if evidence_dir.exists():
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


def git_info() -> dict[str, Any]:
    rev = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "status", "--porcelain=v1", "-uall"],
        cwd=str(REPO_ROOT),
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
    """Capture deterministic SHA-256 fingerprint of every path, mode, and byte content."""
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
                entries.append(
                    {
                        "path": rel,
                        "kind": "symlink",
                        "mode": mode,
                        "target": os.readlink(child.path),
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


def _describe_file_state(path: Path) -> dict[str, Any]:
    if not os.path.lexists(path):
        return {"exists": False}
    st = os.lstat(path)
    mode = oct(stat.S_IMODE(st.st_mode))
    if stat.S_ISLNK(st.st_mode):
        return {"exists": True, "kind": "symlink", "mode": mode, "target": os.readlink(path)}
    if stat.S_ISREG(st.st_mode):
        return {
            "exists": True,
            "kind": "file",
            "mode": mode,
            "size": st.st_size,
            "sha256": f"sha256:{sha256_file(path)}",
        }
    return {"exists": True, "kind": "dir" if stat.S_ISDIR(st.st_mode) else "other", "mode": mode}


def snapshot_repo_guard(sentinel_file: Path | None) -> dict[str, Any]:
    """Snapshot repo working-tree status, repo-root ./bdev-tm binary, and optional sentinel file."""
    ginfo = git_info()
    state: dict[str, Any] = {
        "git_status_sha256": ginfo["status_sha256"],
        "repo_root_binary": _describe_file_state(REPO_ROOT / EXPECTED_BINARY_NAME),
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


def run_isolated_bdev(
    binary_path: Path,
    argv: list[str],
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    timeout_sec: int = 15,
) -> dict[str, Any]:
    workspace_dir = run_dir / "workspace"
    env_root = run_dir / "env"

    ws_before = fingerprint_tree(workspace_dir)
    env_before = fingerprint_tree(env_root)
    repo_before = snapshot_repo_guard(sentinel_file)

    proc = subprocess.run(
        [str(binary_path), *argv],
        cwd=str(workspace_dir),
        env=build_isolated_env(run_dir),
        capture_output=True,
        text=False,
        timeout=timeout_sec,
        check=False,
    )

    ws_after = fingerprint_tree(workspace_dir)
    env_after = fingerprint_tree(env_root)
    repo_after = snapshot_repo_guard(sentinel_file)

    ws_diffs = diff_tree_entries(ws_before, ws_after)
    env_diffs = diff_tree_entries(env_before, env_after)
    repo_unchanged = repo_before["digest"] == repo_after["digest"]

    stdout_bytes = proc.stdout
    stderr_bytes = proc.stderr
    stdout_text = sanitize_text(stdout_bytes.decode("utf-8", errors="replace"), run_dir, evidence_dir)
    stderr_text = sanitize_text(stderr_bytes.decode("utf-8", errors="replace"), run_dir, evidence_dir)

    return {
        "returncode": proc.returncode,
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
        parsed = json.loads(raw_stdout)
    except json.JSONDecodeError as exc:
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


def load_run_marker(run_dir: Path, require_ready: bool = True) -> dict[str, Any]:
    marker_path = run_dir / RUN_MARKER_FILENAME
    if not marker_path.is_file():
        raise VerificationError(
            "Run ownership marker missing in --run-dir; run `--mode launch` first"
        )
    marker = read_json(marker_path)
    if marker.get("marker_kind") != "blood-time-machine-verify-run":
        raise VerificationError("Invalid run ownership marker in --run-dir")
    if require_ready and marker.get("state") != "ready":
        raise VerificationError(
            f"Run directory is not ready (state={marker.get('state')!r}); clean up and re-run `--mode launch`"
        )
    return marker


def mode_launch(run_dir: Path, evidence_dir: Path, sentinel_file: Path | None) -> dict[str, Any]:
    if run_dir.exists():
        existing_entries = list(run_dir.iterdir())
        if existing_entries and not (run_dir / RUN_MARKER_FILENAME).is_file():
            raise VerificationError(
                f"Refusing to launch into non-empty unowned --run-dir (missing {RUN_MARKER_FILENAME})"
            )

    blood_bin = find_blood_executable()
    blood_ver_proc = subprocess.run(
        [blood_bin, "--version"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    blood_version_line = blood_ver_proc.stdout.strip()

    run_dir.mkdir(parents=True, exist_ok=True)
    # Record ownership before populating subdirs or building so cleanup can always remove partial runs.
    write_json(
        run_dir / RUN_MARKER_FILENAME,
        {
            "marker_kind": "blood-time-machine-verify-run",
            "state": "launching",
            "created_at": utc_now_iso(),
        },
    )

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

    # Seed disposable workspace sentinels to prove content and permission invariance.
    sentinel_a = workspace_dir / "sentinel.txt"
    sentinel_a.write_text("blood-time-machine verification sentinel\n", encoding="utf-8")
    os.chmod(sentinel_a, 0o644)
    sentinel_b = workspace_dir / "nested" / "keep.txt"
    sentinel_b.write_text("nested immutable content 0123456789\n", encoding="utf-8")
    os.chmod(sentinel_b, 0o640)

    repo_before = snapshot_repo_guard(sentinel_file)
    binary_path = bin_dir / EXPECTED_BINARY_NAME

    build_proc = subprocess.run(
        [blood_bin, "build", "bdev.main", "-o", str(binary_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if build_proc.returncode != 0:
        detail = sanitize_text(build_proc.stderr or build_proc.stdout, run_dir, evidence_dir)
        raise VerificationError(f"blood build failed (exit {build_proc.returncode}): {detail.strip()}")

    if not binary_path.is_file() or not os.access(binary_path, os.X_OK):
        raise VerificationError("Built bdev-tm binary is missing or not executable")

    repo_after = snapshot_repo_guard(sentinel_file)
    if repo_before["digest"] != repo_after["digest"]:
        raise VerificationError(
            "Launch build mutated repository working tree or pre-existing repo-root ./bdev-tm binary"
        )

    binary_sha = f"sha256:{sha256_file(binary_path)}"
    ginfo = git_info()
    ws_fp = fingerprint_tree(workspace_dir)
    env_fp = fingerprint_tree(env_root)

    marker = {
        "marker_kind": "blood-time-machine-verify-run",
        "state": "ready",
        "created_at": utc_now_iso(),
        "git_revision": ginfo["revision"],
        "git_dirty": ginfo["dirty"],
        "blood_version": blood_version_line,
        "binary_rel_path": f"bin/{EXPECTED_BINARY_NAME}",
        "binary_logical_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
    }
    write_json(run_dir / RUN_MARKER_FILENAME, marker)

    evidence = {
        "phase": "launch",
        "timestamp": utc_now_iso(),
        "passed": True,
        "git_revision": ginfo["revision"],
        "git_dirty": ginfo["dirty"],
        "blood_version": blood_version_line,
        "build_command": ["blood", "build", "bdev.main", "-o", LOGICAL_BINARY_PATH],
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "repo_guard_unchanged": True,
        "repo_root_binary_state": repo_after["state"]["repo_root_binary"],
        "workspace_fingerprint": ws_fp["digest"],
        "workspace_entry_count": ws_fp["entry_count"],
        "env_fingerprint": env_fp["digest"],
        "env_entry_count": env_fp["entry_count"],
    }
    write_json(evidence_dir / "launch.json", evidence)

    hygiene = verify_evidence_hygiene(evidence_dir)
    if not hygiene["passed"]:
        raise VerificationError(f"Launch evidence failed hygiene scan: {hygiene['findings']}")

    print(
        f"OK [launch]: built {LOGICAL_BINARY_PATH} ({binary_sha[:23]}...) at rev {ginfo['revision'][:12]}; "
        "repo root untouched"
    )
    return evidence


def mode_doctor(run_dir: Path, evidence_dir: Path, sentinel_file: Path | None) -> dict[str, Any]:
    marker = load_run_marker(run_dir)
    binary_path = run_dir / marker["binary_rel_path"]
    failures: list[str] = []

    current_git = git_info()
    if marker["git_revision"] != current_git["revision"]:
        failures.append(
            f"revision mismatch: run binary built at {marker['git_revision']}, repo HEAD is {current_git['revision']}"
        )

    if not binary_path.is_file():
        failures.append("built binary is missing from <run-dir>/bin/bdev-tm")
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
        if not required_dir.is_dir():
            rel = required_dir.relative_to(run_dir).as_posix()
            failures.append(f"missing isolated directory <run-dir>/{rel}")

    probe_record: dict[str, Any] = {}
    if not failures:
        root_schema = validate_contracts.load_schema()
        run_res = run_isolated_bdev(
            binary_path,
            ["--version", "--json"],
            run_dir,
            evidence_dir,
            sentinel_file,
        )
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
            "stdout": run_res["stdout"],
            "stderr": run_res["stderr"],
            "schema_validation": schema_res,
            "fingerprints": fp,
        }

    evidence = {
        "phase": "doctor",
        "timestamp": utc_now_iso(),
        "passed": len(failures) == 0,
        "git_revision": current_git["revision"],
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": actual_sha,
        "expected_cli_version": EXPECTED_CLI_VERSION,
        "expected_toolchain_version": EXPECTED_TOOLCHAIN_VERSION,
        "probe": probe_record,
        "failures": failures,
    }
    write_json(evidence_dir / "doctor.json", evidence)

    hygiene = verify_evidence_hygiene(evidence_dir)
    if not hygiene["passed"]:
        raise VerificationError(f"Doctor evidence failed hygiene scan: {hygiene['findings']}")

    if failures:
        raise VerificationError("Doctor check failed: " + "; ".join(failures))

    print(
        f"OK [doctor]: {LOGICAL_BINARY_PATH} verified ({EXPECTED_CLI_VERSION}, blood {EXPECTED_TOOLCHAIN_VERSION}, "
        f"rev {current_git['revision'][:12]}, schema valid, 0 mutations)"
    )
    return evidence


def _record_case(
    *,
    case_id: str,
    feature_id: str,
    sub_feature: str,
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
) -> dict[str, Any]:
    run_res = run_isolated_bdev(binary_path, argv, run_dir, evidence_dir, sentinel_file)
    failures: list[str] = []

    if run_res["returncode"] != expect_exit:
        failures.append(f"expected exit {expect_exit}, got {run_res['returncode']}")

    fp = run_res["fingerprints"]
    if not fp["workspace_unchanged"]:
        failures.append(f"workspace mutated: {fp['workspace_diffs']}")
    if not fp["env_unchanged"]:
        failures.append(f"isolated env mutated: {fp['env_diffs']}")
    if not fp["repo_guard_unchanged"]:
        failures.append("repo root or external sentinel mutated")

    parsed_json: dict[str, Any] | None = None
    if expect_json:
        if run_res["stderr"] != "":
            failures.append(f"expected empty stderr in JSON mode, got {run_res['stderr']!r}")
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

    if extra_checks is not None:
        extra_checks(run_res, parsed_json, failures)

    return {
        "case_id": case_id,
        "feature_id": feature_id,
        "sub_feature": sub_feature,
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "argv": argv,
        "exit_code": run_res["returncode"],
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
    binary_path: Path,
    binary_sha: str,
    git_revision: str,
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    root_schema: dict[str, Any],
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
        cases.append(
            _record_case(
                case_id=f"version-text-{idx}",
                feature_id=feature_id,
                sub_feature="version-text",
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
            )
        )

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
    ]
    for idx, (argv, topic) in enumerate(help_text_invocations, start=1):
        cases.append(
            _record_case(
                case_id=f"help-text-{idx}",
                feature_id=feature_id,
                sub_feature="help-text",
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
            expected_impl = cmd in {"version", "help"}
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
    ]
    for idx, argv in enumerate(help_json_invocations, start=1):
        cases.append(
            _record_case(
                case_id=f"help-json-{idx}",
                feature_id=feature_id,
                sub_feature="help-json",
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
            )
        )

    passed_count = sum(1 for c in cases if c["passed"])
    return {
        "feature_id": feature_id,
        "timestamp": utc_now_iso(),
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
    binary_path: Path,
    binary_sha: str,
    git_revision: str,
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    root_schema: dict[str, Any],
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
            errs.append(f"expected status='error' and ok=false, got status={parsed.get('status')!r} ok={parsed.get('ok')!r}")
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
            )
        )

        for order_tag, json_argv in (("before", ["--json", bad_arg]), ("after", [bad_arg, "--json"])):
            cases.append(
                _record_case(
                    case_id=f"control-json-{label}-{order_tag}",
                    feature_id=feature_id,
                    sub_feature="control-char-sanitization",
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
                )
            )

    passed_count = sum(1 for c in cases if c["passed"])
    return {
        "feature_id": feature_id,
        "timestamp": utc_now_iso(),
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
    binary_path: Path,
    binary_sha: str,
    git_revision: str,
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    root_schema: dict[str, Any],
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
            )
        )

        json_variants = [
            ("after", [cmd, "--json"]),
            ("before", ["--json", cmd]),
            ("format-eq", ["--format=json", cmd]),
        ]
        for variant_tag, json_argv in json_variants:
            cases.append(
                _record_case(
                    case_id=f"refusal-json-{cmd}-{variant_tag}",
                    feature_id=feature_id,
                    sub_feature="planned-command-refusal-json",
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
                )
            )

    passed_count = sum(1 for c in cases if c["passed"])
    return {
        "feature_id": feature_id,
        "timestamp": utc_now_iso(),
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "total_cases": len(cases),
        "passed_cases": passed_count,
        "failed_cases": len(cases) - passed_count,
        "passed": passed_count == len(cases),
        "cases": cases,
    }


def render_summary(
    evidence_dir: Path,
    *,
    simulated_failure: str | None = None,
    fatal_error: str | None = None,
) -> dict[str, Any]:
    launch = read_json(evidence_dir / "launch.json") if (evidence_dir / "launch.json").is_file() else None
    doctor = read_json(evidence_dir / "doctor.json") if (evidence_dir / "doctor.json").is_file() else None
    cleanup = read_json(evidence_dir / "cleanup.json") if (evidence_dir / "cleanup.json").is_file() else None

    feature_reports: list[dict[str, Any]] = []
    features_dir = evidence_dir / "features"
    if features_dir.is_dir():
        for feature_file in sorted(features_dir.glob("*.json")):
            feature_reports.append(read_json(feature_file))

    total_cases = sum(r["total_cases"] for r in feature_reports)
    passed_cases = sum(r["passed_cases"] for r in feature_reports)
    failed_cases = sum(r["failed_cases"] for r in feature_reports)
    schema_checked = sum(
        1
        for r in feature_reports
        for c in r["cases"]
        if c["schema_validation"]["checked"]
    )
    schema_passed = sum(
        1
        for r in feature_reports
        for c in r["cases"]
        if c["schema_validation"]["checked"] and c["schema_validation"]["valid"]
    )
    mutation_checked = sum(len(r["cases"]) for r in feature_reports)
    mutation_clean = sum(
        1
        for r in feature_reports
        for c in r["cases"]
        if (
            c["fingerprints"]["workspace_unchanged"]
            and c["fingerprints"]["env_unchanged"]
            and c["fingerprints"]["repo_guard_unchanged"]
        )
    )

    overall_passed = (
        fatal_error is None
        and simulated_failure is None
        and (launch is None or launch.get("passed", False))
        and (doctor is None or doctor.get("passed", False))
        and all(r.get("passed", False) for r in feature_reports)
    )

    summary_payload: dict[str, Any] = {
        "timestamp": utc_now_iso(),
        "passed": overall_passed,
        "git_revision": (launch or doctor or {}).get("git_revision", git_info()["revision"]),
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": (launch or doctor or {}).get("binary_sha256"),
        "launch_passed": launch.get("passed") if launch else None,
        "doctor_passed": doctor.get("passed") if doctor else None,
        "cleanup_recorded": cleanup is not None,
        "cleanup_passed": cleanup.get("passed") if cleanup else None,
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
    }

    write_json(evidence_dir / "summary.json", summary_payload)

    lines = [
        "# Blood Time Machine CLI verification proof",
        "",
        f"- Result: {'PASS' if overall_passed else 'FAIL'}",
        f"- Timestamp (UTC): `{summary_payload['timestamp']}`",
        f"- Git revision: `{summary_payload['git_revision']}`",
        f"- Binary path: `{summary_payload['binary_path']}`",
        f"- Binary SHA-256: `{summary_payload['binary_sha256'] or 'n/a'}`",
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
        ]
    )
    if simulated_failure:
        lines.append(f"- Simulated failure: `{simulated_failure}`")
    if fatal_error:
        lines.append(f"- Fatal error: `{fatal_error}`")
    lines.append("")

    (evidence_dir / "summary.md").write_text("\n".join(lines), encoding="utf-8")

    hygiene = verify_evidence_hygiene(evidence_dir)
    summary_payload["hygiene"] = hygiene
    write_json(evidence_dir / "summary.json", summary_payload)
    if not hygiene["passed"]:
        raise VerificationError(f"Evidence directory failed hygiene scan: {hygiene['findings']}")

    return summary_payload


def mode_drive(
    run_dir: Path,
    evidence_dir: Path,
    sentinel_file: Path | None,
    feature_filter: str,
    simulate_drive_failure: bool,
) -> dict[str, Any]:
    marker = load_run_marker(run_dir)
    binary_path = run_dir / marker["binary_rel_path"]
    if not binary_path.is_file() or not os.access(binary_path, os.X_OK):
        raise VerificationError("Built binary missing or not executable; run `--mode launch` first")

    binary_sha = f"sha256:{sha256_file(binary_path)}"
    if binary_sha != marker["binary_sha256"]:
        raise VerificationError("Binary SHA-256 changed since launch; relaunch before driving")

    git_revision = git_info()["revision"]
    if git_revision != marker["git_revision"]:
        raise VerificationError("Repository HEAD changed since launch; relaunch before driving")

    root_schema = validate_contracts.load_schema()
    drivers = {
        "cli-version-help-json": drive_feature_version_help_json,
        "cli-malformed-arguments": drive_feature_malformed_arguments,
        "cli-unsupported-commands": drive_feature_unsupported_commands,
    }

    selected = FEATURE_IDS if feature_filter == "all" else [feature_filter]
    failed_features: list[str] = []

    for feature_id in selected:
        report = drivers[feature_id](
            binary_path,
            binary_sha,
            git_revision,
            run_dir,
            evidence_dir,
            sentinel_file,
            root_schema,
        )
        write_json(evidence_dir / "features" / f"{feature_id}.json", report)
        status_label = "OK" if report["passed"] else "FAIL"
        print(
            f"{status_label} [drive:{feature_id}]: {report['passed_cases']}/{report['total_cases']} cases passed "
            "(schema validated, per-invocation SHA-256 non-mutation verified)"
        )
        if not report["passed"]:
            failed_features.append(feature_id)

    if simulate_drive_failure:
        reason = "simulated drive failure requested via --simulate-drive-failure"
        render_summary(evidence_dir, simulated_failure=reason)
        raise VerificationError(reason)

    summary = render_summary(evidence_dir)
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
    argv: list[str],
) -> dict[str, Any]:
    marker = load_run_marker(run_dir)
    binary_path = run_dir / marker["binary_rel_path"]
    if not binary_path.is_file() or not os.access(binary_path, os.X_OK):
        raise VerificationError("Built binary missing or not executable; run `--mode launch` first")

    binary_sha = f"sha256:{sha256_file(binary_path)}"
    if binary_sha != marker["binary_sha256"]:
        raise VerificationError("Binary SHA-256 changed since launch; relaunch before exec")

    git_revision = git_info()["revision"]
    run_res = run_isolated_bdev(binary_path, argv, run_dir, evidence_dir, sentinel_file)

    schema_res: dict[str, Any] = {
        "checked": False,
        "valid": None,
        "jsonschema_cross_checked": False,
        "errors": [],
    }
    if expect_json:
        root_schema = validate_contracts.load_schema()
        _, schema_res = validate_json_envelope(run_res["stdout"], root_schema)

    fp = run_res["fingerprints"]
    mutated = not (fp["workspace_unchanged"] and fp["env_unchanged"] and fp["repo_guard_unchanged"])

    record = {
        "case_id": case_id,
        "feature_id": feature_id,
        "timestamp": utc_now_iso(),
        "git_revision": git_revision,
        "binary_path": LOGICAL_BINARY_PATH,
        "binary_sha256": binary_sha,
        "argv": argv,
        "exit_code": run_res["returncode"],
        "stdout": run_res["stdout"],
        "stderr": run_res["stderr"],
        "schema_validation": schema_res,
        "fingerprints": fp,
    }
    out_path = evidence_dir / "ad-hoc" / f"{case_id}.json"
    write_json(out_path, record)

    hygiene = verify_evidence_hygiene(evidence_dir)
    if not hygiene["passed"]:
        raise VerificationError(f"Ad-hoc evidence failed hygiene scan: {hygiene['findings']}")

    print(
        f"OK [exec:{case_id}]: argv={argv!r} exit={run_res['returncode']} "
        f"schema_valid={schema_res['valid']} mutated={mutated}"
    )
    if mutated:
        raise VerificationError(f"Command {argv!r} mutated isolated workspace, env, or repo guard")
    if expect_json and not schema_res["valid"]:
        raise VerificationError(f"Command {argv!r} emitted invalid JSON envelope: {schema_res['errors']}")
    return record


def mode_cleanup(run_dir: Path, evidence_dir: Path, reason: str = "normal") -> dict[str, Any]:
    existed_before = run_dir.exists()
    if existed_before:
        marker_path = run_dir / RUN_MARKER_FILENAME
        if not marker_path.is_file():
            raise VerificationError(
                f"Refusing to remove --run-dir without {RUN_MARKER_FILENAME} ownership marker"
            )
        marker = read_json(marker_path)
        if marker.get("marker_kind") != "blood-time-machine-verify-run":
            raise VerificationError("Refusing to remove --run-dir with invalid ownership marker")
        shutil.rmtree(run_dir)

    removed = not run_dir.exists()
    evidence_exists = evidence_dir.exists()
    cleanup_report = {
        "phase": "cleanup",
        "timestamp": utc_now_iso(),
        "reason": reason,
        "run_dir_existed_before": existed_before,
        "run_dir_removed": removed,
        "evidence_dir_preserved": evidence_exists,
        "passed": removed and evidence_exists,
    }
    evidence_dir.mkdir(parents=True, exist_ok=True)
    write_json(evidence_dir / "cleanup.json", cleanup_report)
    if (evidence_dir / "summary.json").is_file():
        prev_summary = read_json(evidence_dir / "summary.json")
        render_summary(
            evidence_dir,
            simulated_failure=prev_summary.get("simulated_failure"),
            fatal_error=prev_summary.get("fatal_error"),
        )
    else:
        hygiene = verify_evidence_hygiene(evidence_dir)
        if not hygiene["passed"]:
            raise VerificationError(f"Cleanup evidence failed hygiene scan: {hygiene['findings']}")

    if not removed:
        raise VerificationError("Cleanup failed: --run-dir still exists")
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
) -> int:
    fatal_error: str | None = None
    exit_code = 0
    try:
        mode_launch(run_dir, evidence_dir, sentinel_file)
        mode_doctor(run_dir, evidence_dir, sentinel_file)
        mode_drive(
            run_dir,
            evidence_dir,
            sentinel_file,
            feature_filter,
            simulate_drive_failure=simulate_drive_failure,
        )
    except Exception as exc:
        fatal_error = sanitize_text(str(exc), run_dir, evidence_dir)
        exit_code = 1
        print(f"FAIL [all]: {fatal_error}", file=sys.stderr)
        if evidence_dir.exists() or run_dir.exists():
            evidence_dir.mkdir(parents=True, exist_ok=True)
            render_summary(
                evidence_dir,
                simulated_failure=fatal_error if simulate_drive_failure else None,
                fatal_error=None if simulate_drive_failure else fatal_error,
            )
    finally:
        cleanup_reason = "on_failure" if exit_code != 0 else "normal"
        try:
            if run_dir.exists() and (run_dir / RUN_MARKER_FILENAME).is_file():
                mode_cleanup(run_dir, evidence_dir, reason=cleanup_reason)
            else:
                mode_cleanup(run_dir, evidence_dir, reason=f"{cleanup_reason}_no_run_dir")
        except Exception as cleanup_exc:
            print(
                f"FAIL [cleanup]: {sanitize_text(str(cleanup_exc), run_dir, evidence_dir)}",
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
        default="ad-hoc",
        help="Case identifier label when using --mode exec.",
    )
    parser.add_argument(
        "--expect-json",
        action="store_true",
        help="Validate stdout as a blood-suite/v1 JSON envelope when using --mode exec.",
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

    run_dir_raw = Path(args.run_dir)
    evidence_dir_raw = Path(args.evidence_dir)
    sentinel_file = Path(args.sentinel_file).resolve() if args.sentinel_file else None

    try:
        run_dir, evidence_dir = validate_directory_boundaries(run_dir_raw, evidence_dir_raw)

        if args.mode == "launch":
            mode_launch(run_dir, evidence_dir, sentinel_file)
            return 0
        if args.mode == "doctor":
            mode_doctor(run_dir, evidence_dir, sentinel_file)
            return 0
        if args.mode == "drive":
            mode_drive(
                run_dir,
                evidence_dir,
                sentinel_file,
                args.feature,
                simulate_drive_failure=args.simulate_drive_failure,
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
                argv=forwarded_argv,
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
