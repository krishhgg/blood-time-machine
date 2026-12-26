#!/usr/bin/env python3
"""Self-test proving cleanup and safety boundaries on both success and failure paths.

Verifies four guarantees of verify_cli.py:
1. Normal `--mode all` removes <run-dir> completely while keeping sanitized evidence
   intact under <evidence-dir> and leaving pre-existing sentinel files untouched.
2. Simulated failure (`--mode all --simulate-drive-failure`) exits non-zero, STILL
   removes <run-dir> completely via try/finally, preserves failure evidence under
   <evidence-dir>, and passes hygiene scanning.
3. Fail-closed boundary guards reject overlapping <run-dir>/<evidence-dir> paths
   and in-repo paths before modifying disk.
4. `--mode cleanup` refuses to delete any directory lacking the run ownership marker.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


HELPER_DIR = Path(__file__).resolve().parent
VERIFY_CLI = HELPER_DIR / "verify_cli.py"
REPO_ROOT = HELPER_DIR.parents[3]

if not (REPO_ROOT / "workspace.blood").is_file():
    raise RuntimeError("test_cleanup_on_failure.py could not locate repository root (missing workspace.blood)")

sys.dont_write_bytecode = True
sys.path.insert(0, str(HELPER_DIR))
import verify_cli  # noqa: E402


def run_helper(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFY_CLI), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_fingerprint_sensitivity(base: Path) -> list[str]:
    """Prove fingerprint_tree catches equal-length content edits, mode changes, and add/remove."""
    errors: list[str] = []
    probe = base / "fingerprint-canary"
    probe.mkdir()
    sample = probe / "data.txt"
    sample.write_text("aaaa\n", encoding="utf-8")
    os.chmod(sample, 0o644)

    fp_initial = verify_cli.fingerprint_tree(probe)

    # Same-length byte mutation must change digest.
    sample.write_text("aaab\n", encoding="utf-8")
    fp_byte = verify_cli.fingerprint_tree(probe)
    if verify_cli.diff_tree_entries(fp_initial, fp_byte) != ["modified:data.txt"]:
        errors.append("fingerprint_tree missed equal-length byte content mutation")

    # Permission-only mutation must change digest.
    os.chmod(sample, 0o600)
    fp_mode = verify_cli.fingerprint_tree(probe)
    if verify_cli.diff_tree_entries(fp_byte, fp_mode) != ["modified:data.txt"]:
        errors.append("fingerprint_tree missed file permission mutation")

    # File addition and removal must be caught.
    added = probe / "extra.txt"
    added.write_text("x", encoding="utf-8")
    fp_add = verify_cli.fingerprint_tree(probe)
    if verify_cli.diff_tree_entries(fp_mode, fp_add) != ["added:extra.txt"]:
        errors.append("fingerprint_tree missed file addition")

    added.unlink()
    fp_rm = verify_cli.fingerprint_tree(probe)
    if verify_cli.diff_tree_entries(fp_add, fp_rm) != ["removed:extra.txt"]:
        errors.append("fingerprint_tree missed file removal")

    return errors


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="btm-cleanup-proof-") as tmp:
        base = Path(tmp)

        fp_errors = verify_fingerprint_sensitivity(base)
        if fp_errors:
            for err in fp_errors:
                print(f"FAIL: {err}", file=sys.stderr)
            return 1

        repo_guard_before = verify_cli.snapshot_repo_guard(None)

        # Seed a pre-existing sentinel file outside <run-dir> to prove zero side effects.
        external_sentinel = base / "developer-sentinel.txt"
        external_sentinel.write_text("developer local edit must survive\n", encoding="utf-8")
        sentinel_sha_before = sha256_file(external_sentinel)

        # 1. Normal success run: <run-dir> deleted, <evidence-dir> preserved and clean.
        ok_run = base / "run-ok"
        ok_evidence = base / "evidence-ok"
        proc_ok = run_helper(
            [
                "--mode",
                "all",
                "--run-dir",
                str(ok_run),
                "--evidence-dir",
                str(ok_evidence),
                "--sentinel-file",
                str(external_sentinel),
            ]
        )
        if proc_ok.returncode != 0:
            print(
                f"FAIL: normal --mode all exited {proc_ok.returncode}\nstdout={proc_ok.stdout}\nstderr={proc_ok.stderr}",
                file=sys.stderr,
            )
            return 1
        if ok_run.exists():
            print("FAIL: normal --mode all left <run-dir> behind", file=sys.stderr)
            return 1
        for expected in (
            "launch.json",
            "doctor.json",
            "cleanup.json",
            "summary.json",
            "summary.md",
            "features/cli-version-help-json.json",
            "features/cli-malformed-arguments.json",
            "features/cli-unsupported-commands.json",
        ):
            if not (ok_evidence / expected).is_file():
                print(f"FAIL: normal run missing preserved evidence file {expected}", file=sys.stderr)
                return 1
        ok_summary = json.loads((ok_evidence / "summary.json").read_text(encoding="utf-8"))
        if not ok_summary["passed"] or not ok_summary["hygiene"]["passed"]:
            print(f"FAIL: normal run summary or hygiene not passing: {ok_summary}", file=sys.stderr)
            return 1

        # 2. Simulated failure run: exits non-zero, STILL removes <run-dir>, keeps evidence.
        fail_run = base / "run-fail"
        fail_evidence = base / "evidence-fail"
        proc_fail = run_helper(
            [
                "--mode",
                "all",
                "--run-dir",
                str(fail_run),
                "--evidence-dir",
                str(fail_evidence),
                "--sentinel-file",
                str(external_sentinel),
                "--simulate-drive-failure",
            ]
        )
        if proc_fail.returncode == 0:
            print("FAIL: simulated failure unexpectedly exited 0", file=sys.stderr)
            return 1
        if fail_run.exists():
            print("FAIL: simulated failure leaked <run-dir> after try/finally cleanup", file=sys.stderr)
            return 1
        for expected in ("launch.json", "doctor.json", "cleanup.json", "summary.json", "summary.md"):
            if not (fail_evidence / expected).is_file():
                print(f"FAIL: simulated failure missing preserved evidence file {expected}", file=sys.stderr)
                return 1
        fail_cleanup = json.loads((fail_evidence / "cleanup.json").read_text(encoding="utf-8"))
        fail_summary = json.loads((fail_evidence / "summary.json").read_text(encoding="utf-8"))
        if not (
            fail_cleanup["reason"] == "on_failure"
            and fail_cleanup["run_dir_removed"] is True
            and fail_cleanup["evidence_dir_preserved"] is True
            and fail_summary["passed"] is False
            and fail_summary["hygiene"]["passed"] is True
        ):
            print(
                f"FAIL: unexpected failure-cleanup records: cleanup={fail_cleanup} summary={fail_summary}",
                file=sys.stderr,
            )
            return 1

        # 3. Fail-closed boundary guards: nested evidence-dir and in-repo run-dir must be rejected.
        nested_run = base / "nested-run"
        nested_ev = nested_run / "evidence"
        proc_nested = run_helper(
            ["--mode", "launch", "--run-dir", str(nested_run), "--evidence-dir", str(nested_ev)]
        )
        if proc_nested.returncode == 0 or nested_run.exists():
            print("FAIL: nested --evidence-dir inside --run-dir was not rejected", file=sys.stderr)
            return 1

        in_repo_run = REPO_ROOT / "tmp-verify-should-not-create"
        proc_in_repo = run_helper(
            ["--mode", "launch", "--run-dir", str(in_repo_run), "--evidence-dir", str(base / "ev-reject")]
        )
        if proc_in_repo.returncode == 0 or in_repo_run.exists():
            print("FAIL: in-repo --run-dir was not rejected", file=sys.stderr)
            return 1

        # 4. Ownership guards: launch and cleanup refuse unowned non-empty directories.
        unowned_dir = base / "unowned-user-dir"
        unowned_dir.mkdir()
        keep_file = unowned_dir / "important.txt"
        keep_file.write_text("do not delete\n", encoding="utf-8")
        proc_unowned_launch = run_helper(
            ["--mode", "launch", "--run-dir", str(unowned_dir), "--evidence-dir", str(base / "ev-unowned-launch")]
        )
        if proc_unowned_launch.returncode == 0 or (unowned_dir / verify_cli.RUN_MARKER_FILENAME).exists():
            print("FAIL: launch did not refuse non-empty unowned directory", file=sys.stderr)
            return 1
        proc_unowned = run_helper(
            ["--mode", "cleanup", "--run-dir", str(unowned_dir), "--evidence-dir", str(base / "ev-unowned")]
        )
        if proc_unowned.returncode == 0 or not keep_file.is_file():
            print("FAIL: cleanup did not refuse to delete unowned directory", file=sys.stderr)
            return 1

        if sha256_file(external_sentinel) != sentinel_sha_before:
            print("FAIL: external sentinel file was modified", file=sys.stderr)
            return 1

        repo_guard_after = verify_cli.snapshot_repo_guard(None)
        if repo_guard_before["digest"] != repo_guard_after["digest"]:
            print("FAIL: repository working tree or repo-root binary changed during tests", file=sys.stderr)
            return 1

    print(
        "OK: cleanup self-test proved fingerprint sensitivity (same-length byte/mode/add/remove), "
        "normal cleanup, simulated-failure cleanup, evidence preservation, hygiene pass, "
        "boundary guards, ownership guard, and repo/sentinel invariance"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
