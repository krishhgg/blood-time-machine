#!/usr/bin/env python3
"""Comprehensive self-test proving isolation, ownership, pre-write hygiene, and cleanup.

Registers every regression suite in SUITES so the executed count is derived dynamically.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


HELPER_DIR = Path(__file__).resolve().parent
VERIFY_CLI = HELPER_DIR / "verify_cli.py"
REPO_ROOT = HELPER_DIR.parents[3]

if not (REPO_ROOT / "workspace.blood").is_file():
    raise RuntimeError("test_cleanup_on_failure.py could not locate repository root (missing workspace.blood)")

sys.dont_write_bytecode = True
sys.path.insert(0, str(HELPER_DIR))
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import check_hygiene  # noqa: E402
import verify_cli  # noqa: E402


@dataclass
class TestContext:
    base: Path
    external_sentinel: Path
    ok_evidence: Path | None = None


def run_helper(args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFY_CLI), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot_dir_hashes(directory: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    if not directory.exists():
        return result
    for p in sorted(directory.rglob("*")):
        if p.is_file() and not p.is_symlink():
            result[p.relative_to(directory).as_posix()] = sha256_file(p)
    return result


def assert_no_canary_on_disk(directory: Path, canaries: list[str], label: str) -> None:
    if not directory.exists():
        return
    for p in sorted(directory.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        raw = p.read_text(encoding="utf-8", errors="replace")
        rel = p.relative_to(directory).as_posix()
        for canary in canaries:
            if canary in raw:
                raise AssertionError(f"{label}: raw canary leaked to disk in {rel}")
        findings = check_hygiene.scan_path_and_text(rel, raw, source_label=label)
        if findings:
            raise AssertionError(f"{label}: hygiene finding on disk in {rel}: {findings}")


def test_workspace_fingerprint_sensitivity(ctx: TestContext) -> None:
    probe = ctx.base / "fingerprint-canary"
    probe.mkdir()
    sample = probe / "data.txt"
    sample.write_text("aaaa\n", encoding="utf-8")
    os.chmod(sample, 0o644)

    fp_initial = verify_cli.fingerprint_tree(probe)

    sample.write_text("aaab\n", encoding="utf-8")
    fp_byte = verify_cli.fingerprint_tree(probe)
    assert verify_cli.diff_tree_entries(fp_initial, fp_byte) == ["modified:data.txt"]

    os.chmod(sample, 0o600)
    fp_mode = verify_cli.fingerprint_tree(probe)
    assert verify_cli.diff_tree_entries(fp_byte, fp_mode) == ["modified:data.txt"]

    added = probe / "extra.txt"
    added.write_text("x", encoding="utf-8")
    fp_add = verify_cli.fingerprint_tree(probe)
    assert verify_cli.diff_tree_entries(fp_mode, fp_add) == ["added:extra.txt"]

    added.unlink()
    fp_rm = verify_cli.fingerprint_tree(probe)
    assert verify_cli.diff_tree_entries(fp_add, fp_rm) == ["removed:extra.txt"]


def test_working_tree_fingerprint_disposable_git_repo(ctx: TestContext) -> None:
    repo = ctx.base / "disposable-git-repo"
    repo.mkdir()
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Verify Test",
        "GIT_AUTHOR_EMAIL": "verify-test@example.invalid",
        "GIT_COMMITTER_NAME": "Verify Test",
        "GIT_COMMITTER_EMAIL": "verify-test@example.invalid",
    }

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=str(repo), env=git_env, capture_output=True, check=True)

    git("init", "-b", "main")
    tracked = repo / "tracked.txt"
    tracked.write_text("clean-000\n", encoding="utf-8")
    git("add", "tracked.txt")
    git("commit", "-m", "initial")

    # 1. Equal-length edit to already-dirty tracked file.
    tracked.write_text("dirty-aaa\n", encoding="utf-8")
    snap_dirty_1 = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    tracked.write_text("dirty-aab\n", encoding="utf-8")
    snap_dirty_2 = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    assert snap_dirty_1["digest"] != snap_dirty_2["digest"]

    # 2. Equal-length edit to existing untracked file.
    untracked = repo / "human_notes.txt"
    untracked.write_text("draft-111\n", encoding="utf-8")
    os.chmod(untracked, 0o644)
    snap_untracked_1 = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    untracked.write_text("draft-222\n", encoding="utf-8")
    snap_untracked_2 = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    assert snap_untracked_1["digest"] != snap_untracked_2["digest"]

    # 3. Permission-only edit on untracked file.
    os.chmod(untracked, 0o600)
    snap_mode = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    assert snap_untracked_2["digest"] != snap_mode["digest"]

    # 4. Symlinked repo-root bdev-tm target hashed without leaking raw target string.
    private_target = "/" + "Users" + "/alice/.env"
    os.symlink(private_target, repo / "bdev-tm")
    snap_link = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    assert snap_mode["digest"] != snap_link["digest"]
    serialized = json.dumps(snap_link, sort_keys=True)
    assert private_target not in serialized
    assert check_hygiene.scan_path_and_text("launch.json", serialized) == []


def test_normal_and_simulated_failure_all(ctx: TestContext) -> None:
    ok_run = ctx.base / "run-ok"
    ok_evidence = ctx.base / "evidence-ok"
    proc_ok = run_helper(
        [
            "--mode",
            "all",
            "--run-dir",
            str(ok_run),
            "--evidence-dir",
            str(ok_evidence),
            "--sentinel-file",
            str(ctx.external_sentinel),
        ]
    )
    assert proc_ok.returncode == 0, f"normal --mode all failed:\n{proc_ok.stdout}\n{proc_ok.stderr}"
    assert not ok_run.exists(), "normal --mode all leaked <run-dir>"

    required_files = [
        "launch.json",
        "doctor.json",
        "cleanup.json",
        "summary.json",
        "summary.md",
        "features/cli-version-help-json.json",
        "features/cli-malformed-arguments.json",
        "features/cli-unsupported-commands.json",
        "features/cli-save.json",
        "features/cli-restore.json",
        "features/contract-linkage-parity.json",
    ]
    for rel in required_files:
        assert (ok_evidence / rel).is_file(), f"missing evidence file {rel}"

    summary = json.loads((ok_evidence / "summary.json").read_text(encoding="utf-8"))
    assert summary["overall_passed"] is True and summary["passed"] is True
    assert summary["hygiene"]["passed"] is True and summary["hygiene"]["findings_count"] == 0
    assert summary["totals"]["cases"] == 171 and summary["totals"]["passed"] == 171
    assert summary["totals"]["schema_checked"] == 109 and summary["totals"]["schema_passed"] == 109
    assert summary["totals"]["non_mutation_clean"] == 171

    by_feature = {entry["feature_id"]: entry for entry in summary["features"]}
    assert by_feature["cli-version-help-json"]["passed_cases"] == 23
    assert by_feature["cli-malformed-arguments"]["passed_cases"] == 45
    assert by_feature["cli-unsupported-commands"]["passed_cases"] == 45
    assert by_feature["cli-save"]["passed_cases"] == 18
    assert by_feature["cli-restore"]["passed_cases"] == 17
    assert by_feature["contract-linkage-parity"]["passed_cases"] == 23

    run_id = summary["run_id"]
    git_rev = summary["git_revision"]
    bin_sha = summary["binary_sha256"]
    for rel in (
        "launch.json",
        "doctor.json",
        "cleanup.json",
        "features/cli-version-help-json.json",
        "features/cli-malformed-arguments.json",
        "features/cli-unsupported-commands.json",
        "features/cli-save.json",
        "features/cli-restore.json",
        "features/contract-linkage-parity.json",
    ):
        doc = json.loads((ok_evidence / rel).read_text(encoding="utf-8"))
        assert doc["run_id"] == run_id, f"{rel}: run_id mismatch"
        assert doc["git_revision"] == git_rev, f"{rel}: git_revision mismatch"
        assert doc["binary_sha256"] == bin_sha, f"{rel}: binary_sha256 mismatch"

    # Simulated failure path.
    fail_run = ctx.base / "run-fail"
    fail_evidence = ctx.base / "evidence-fail"
    proc_fail = run_helper(
        [
            "--mode",
            "all",
            "--run-dir",
            str(fail_run),
            "--evidence-dir",
            str(fail_evidence),
            "--sentinel-file",
            str(ctx.external_sentinel),
            "--simulate-drive-failure",
        ]
    )
    assert proc_fail.returncode != 0
    assert not fail_run.exists()
    fail_cleanup = json.loads((fail_evidence / "cleanup.json").read_text(encoding="utf-8"))
    fail_summary = json.loads((fail_evidence / "summary.json").read_text(encoding="utf-8"))
    assert fail_cleanup["reason"] == "on_failure" and fail_cleanup["run_dir_removed"] is True
    assert fail_cleanup["ok"] is True and fail_cleanup["passed"] is True
    assert fail_summary["overall_passed"] is False and fail_summary["hygiene"]["passed"] is True

    ctx.ok_evidence = ok_evidence


def test_standalone_launch_build_failure_and_diag_hygiene(ctx: TestContext) -> None:
    fake_bin = ctx.base / "fake-blood-bin"
    fake_bin.mkdir()
    secret_canary = "ghp_" + "9876543210abcdef9876543210abcdef9876"
    path_canary = "/" + "Users" + "/victim/private/secret.blood"
    shim = fake_bin / "blood"
    shim.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then echo "blood 0.0.23"; exit 0; fi\n'
        f'echo "compile error at {path_canary} with token {secret_canary}" >&2\n'
        "exit 1\n",
        encoding="utf-8",
    )
    os.chmod(shim, 0o755)

    env = {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}
    fail_launch_run = ctx.base / "standalone-launch-fail-run"
    fail_launch_ev = ctx.base / "standalone-launch-fail-ev"
    proc = run_helper(
        [
            "--mode",
            "launch",
            "--run-dir",
            str(fail_launch_run),
            "--evidence-dir",
            str(fail_launch_ev),
        ],
        env=env,
    )
    assert proc.returncode != 0
    assert not fail_launch_run.exists()
    assert (fail_launch_ev / "launch.json").is_file()
    assert (fail_launch_ev / "cleanup.json").is_file()
    assert (fail_launch_ev / "summary.json").is_file()
    assert (fail_launch_ev / "hygiene-block.json").is_file()

    launch_doc = json.loads((fail_launch_ev / "launch.json").read_text(encoding="utf-8"))
    assert launch_doc["passed"] is False and launch_doc.get("redacted_due_to_hygiene_block") is True
    assert_no_canary_on_disk(fail_launch_ev, [secret_canary, path_canary], "standalone-launch-fail")


def test_p0_1_adoption_symlinks_and_manual_cleanup_pairing(ctx: TestContext) -> None:
    base = ctx.base

    # 1. Malformed marker in nonempty unowned directory survives launch/all/cleanup intact.
    bad_dir = base / "unowned-malformed-marker"
    bad_dir.mkdir()
    keep_a = bad_dir / "important.txt"
    keep_a.write_text("user data must survive\n", encoding="utf-8")
    (bad_dir / verify_cli.RUN_MARKER_FILENAME).write_text("{not valid json", encoding="utf-8")

    for mode in ("launch", "all", "cleanup"):
        proc = run_helper(
            ["--mode", mode, "--run-dir", str(bad_dir), "--evidence-dir", str(base / f"ev-bad-{mode}")]
        )
        assert proc.returncode != 0, f"{mode} adopted malformed-marker dir"
        assert keep_a.read_text(encoding="utf-8") == "user data must survive\n"

    # 2. Foreign valid-looking marker (even with matching st_dev/st_ino!) survives launch/all/cleanup intact.
    foreign_dir = base / "unowned-foreign-marker"
    foreign_dir.mkdir()
    keep_b = foreign_dir / "precious.txt"
    keep_b.write_text("do not delete me\n", encoding="utf-8")
    st_for = os.lstat(foreign_dir)
    foreign_marker = {
        "marker_kind": verify_cli.RUN_MARKER_KIND,
        "marker_version": verify_cli.RUN_MARKER_VERSION,
        "run_id": "run_" + "a" * 24,
        "run_dir_dev": st_for.st_dev,
        "run_dir_ino": st_for.st_ino,
        "state": "ready",
    }
    (foreign_dir / verify_cli.RUN_MARKER_FILENAME).write_text(json.dumps(foreign_marker), encoding="utf-8")

    for mode in ("launch", "all", "cleanup"):
        proc = run_helper(
            ["--mode", mode, "--run-dir", str(foreign_dir), "--evidence-dir", str(base / f"ev-for-{mode}")]
        )
        assert proc.returncode != 0, f"{mode} adopted matching-inode foreign-marker dir"
        assert keep_b.read_text(encoding="utf-8") == "do not delete me\n"

    # 3. Symlinked --run-dir, symlinked parent, and symlinked marker refused.
    victim = base / "victim-dir"
    victim.mkdir()
    victim_file = victim / "keep.txt"
    victim_file.write_text("victim intact\n", encoding="utf-8")

    run_link = base / "symlink-run-dir"
    os.symlink(victim, run_link)
    for mode in ("launch", "cleanup"):
        proc = run_helper(
            ["--mode", mode, "--run-dir", str(run_link), "--evidence-dir", str(base / f"ev-link-{mode}")]
        )
        assert proc.returncode != 0
        assert victim_file.read_text(encoding="utf-8") == "victim intact\n"

    parent_link = base / "symlink-parent"
    os.symlink(victim, parent_link)
    proc_parent = run_helper(
        ["--mode", "launch", "--run-dir", str(parent_link / "child-run"), "--evidence-dir", str(base / "ev-parent")]
    )
    assert proc_parent.returncode != 0 and not (victim / "child-run").exists()

    sym_marker_dir = base / "sym-marker-dir"
    sym_marker_dir.mkdir()
    keep_c = sym_marker_dir / "keep.txt"
    keep_c.write_text("marker symlink safe\n", encoding="utf-8")
    real_marker = base / "external-marker.json"
    st_sym = os.lstat(sym_marker_dir)
    real_marker.write_text(
        json.dumps(
            {
                "marker_kind": verify_cli.RUN_MARKER_KIND,
                "marker_version": verify_cli.RUN_MARKER_VERSION,
                "run_id": "run_" + "b" * 24,
                "run_dir_dev": st_sym.st_dev,
                "run_dir_ino": st_sym.st_ino,
                "state": "ready",
            }
        ),
        encoding="utf-8",
    )
    os.symlink(real_marker, sym_marker_dir / verify_cli.RUN_MARKER_FILENAME)
    proc_sym_clean = run_helper(
        ["--mode", "cleanup", "--run-dir", str(sym_marker_dir), "--evidence-dir", str(base / "ev-sym-clean")]
    )
    assert proc_sym_clean.returncode != 0
    assert keep_c.read_text(encoding="utf-8") == "marker symlink safe\n"

    # 4. Crossed owned runs (Run A + Run B): cleanup(run_A, ev_B) must fail closed without
    #    deleting Run A or mutating Evidence B.
    run_a, ev_a = base / "pair-run-a", base / "pair-ev-a"
    run_b, ev_b = base / "pair-run-b", base / "pair-ev-b"
    assert run_helper(["--mode", "launch", "--run-dir", str(run_a), "--evidence-dir", str(ev_a)]).returncode == 0
    assert run_helper(["--mode", "launch", "--run-dir", str(run_b), "--evidence-dir", str(ev_b)]).returncode == 0
    try:
        ev_b_before = snapshot_dir_hashes(ev_b)
        proc_cross = run_helper(["--mode", "cleanup", "--run-dir", str(run_a), "--evidence-dir", str(ev_b)])
        assert proc_cross.returncode != 0, "crossed cleanup(--run-dir A, --evidence-dir B) did not fail closed"
        assert run_a.is_dir() and (run_a / "bin" / "bdev-tm").is_file(), "crossed cleanup deleted Run A!"
        assert snapshot_dir_hashes(ev_b) == ev_b_before, "crossed cleanup mutated Evidence B!"

        # Matching-inode foreign marker ALSO rejected when paired with a real owned evidence dir (Run B).
        proc_for_real_ev = run_helper(
            ["--mode", "cleanup", "--run-dir", str(foreign_dir), "--evidence-dir", str(ev_b)]
        )
        assert proc_for_real_ev.returncode != 0
        assert keep_b.read_text(encoding="utf-8") == "do not delete me\n"
        assert snapshot_dir_hashes(ev_b) == ev_b_before

        # 5. Missing/nonexistent --run-dir against active uncleaned evidence (ev_a) must fail closed
        #    WITHOUT writing cleanup.json or mutating ev_a.
        ev_a_before = snapshot_dir_hashes(ev_a)
        proc_missing = run_helper(
            ["--mode", "cleanup", "--run-dir", str(base / "does-not-exist-run"), "--evidence-dir", str(ev_a)]
        )
        assert proc_missing.returncode != 0, "cleanup accepted nonexistent --run-dir against active evidence"
        assert not (ev_a / "cleanup.json").exists()
        assert snapshot_dir_hashes(ev_a) == ev_a_before
    finally:
        assert run_helper(["--mode", "cleanup", "--run-dir", str(run_a), "--evidence-dir", str(ev_a)]).returncode == 0
        assert run_helper(["--mode", "cleanup", "--run-dir", str(run_b), "--evidence-dir", str(ev_b)]).returncode == 0

    assert not run_a.exists() and not run_b.exists()

    # 6. Idempotent cleanup on an ALREADY-cleaned run with matching passing cleanup.json succeeds.
    ev_a_after_clean = snapshot_dir_hashes(ev_a)
    proc_idempotent = run_helper(["--mode", "cleanup", "--run-dir", str(run_a), "--evidence-dir", str(ev_a)])
    assert proc_idempotent.returncode == 0, f"idempotent cleanup failed: {proc_idempotent.stderr}"
    assert snapshot_dir_hashes(ev_a) == ev_a_after_clean


def test_p0_2_evidence_escape_and_symlinks(ctx: TestContext) -> None:
    base = ctx.base
    assert ctx.ok_evidence is not None

    nested_run = base / "nested-run"
    proc_nested = run_helper(
        ["--mode", "launch", "--run-dir", str(nested_run), "--evidence-dir", str(nested_run / "evidence")]
    )
    assert proc_nested.returncode != 0 and not nested_run.exists()

    in_repo_run = REPO_ROOT / "tmp-verify-should-not-create"
    proc_in_repo = run_helper(
        ["--mode", "launch", "--run-dir", str(in_repo_run), "--evidence-dir", str(base / "ev-inrepo")]
    )
    assert proc_in_repo.returncode != 0 and not in_repo_run.exists()

    foreign_ev = base / "foreign-evidence-dir"
    foreign_ev.mkdir()
    foreign_keep = foreign_ev / "unrelated.txt"
    foreign_keep.write_text("unrelated user note\n", encoding="utf-8")
    try_run = base / "run-vs-foreign-ev"
    proc_for_ev = run_helper(
        ["--mode", "launch", "--run-dir", str(try_run), "--evidence-dir", str(foreign_ev)]
    )
    assert proc_for_ev.returncode != 0
    assert foreign_keep.read_text(encoding="utf-8") == "unrelated user note\n"
    assert not try_run.exists()

    prior_summary_before = sha256_file(ctx.ok_evidence / "summary.json")
    try_run_2 = base / "run-vs-prior-ev"
    proc_prior = run_helper(
        ["--mode", "launch", "--run-dir", str(try_run_2), "--evidence-dir", str(ctx.ok_evidence)]
    )
    assert proc_prior.returncode != 0
    assert sha256_file(ctx.ok_evidence / "summary.json") == prior_summary_before
    assert not try_run_2.exists()

    victim_ev = base / "victim-evidence-dir"
    victim_ev.mkdir()
    victim_ev_file = victim_ev / "keep.txt"
    victim_ev_file.write_text("evidence victim intact\n", encoding="utf-8")
    ev_link = base / "symlink-evidence-dir"
    os.symlink(victim_ev, ev_link)
    run_vs_sym_ev = base / "run-vs-sym-ev"
    proc_sym_ev = run_helper(
        ["--mode", "launch", "--run-dir", str(run_vs_sym_ev), "--evidence-dir", str(ev_link)]
    )
    assert proc_sym_ev.returncode != 0 and not run_vs_sym_ev.exists()
    assert victim_ev_file.read_text(encoding="utf-8") == "evidence victim intact\n"

    run_dir = base / "run-exec-guards"
    ev_dir = base / "ev-exec-guards"
    assert run_helper(["--mode", "launch", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]).returncode == 0
    try:
        escape_target = base / "escape.json"
        for bad_case in ("../escape", "/tmp/btm-escape", ".hidden", "sub/nested", "a..b"):
            proc_bad = run_helper(
                [
                    "--mode",
                    "exec",
                    "--run-dir",
                    str(run_dir),
                    "--evidence-dir",
                    str(ev_dir),
                    "--case",
                    bad_case,
                    "--",
                    "--version",
                ]
            )
            assert proc_bad.returncode != 0
        assert not escape_target.exists()
        assert not Path("/tmp/btm-escape.json").exists()

        proc_ex_ok = run_helper(
            [
                "--mode",
                "exec",
                "--run-dir",
                str(run_dir),
                "--evidence-dir",
                str(ev_dir),
                "--feature",
                "cli-unsupported-commands",
                "--case",
                "undo-expect-2",
                "--expect-json",
                "--expect-exit",
                "2",
                "--",
                "undo",
                "--json",
            ]
        )
        assert proc_ex_ok.returncode == 0, proc_ex_ok.stderr

        proc_ex_bad = run_helper(
            [
                "--mode",
                "exec",
                "--run-dir",
                str(run_dir),
                "--evidence-dir",
                str(ev_dir),
                "--feature",
                "cli-unsupported-commands",
                "--case",
                "undo-expect-0-mismatch",
                "--expect-json",
                "--expect-exit",
                "0",
                "--",
                "undo",
                "--json",
            ]
        )
        assert proc_ex_bad.returncode != 0
        mismatch_doc = json.loads((ev_dir / "exec" / "undo-expect-0-mismatch.json").read_text(encoding="utf-8"))
        assert mismatch_doc["passed"] is False and mismatch_doc["exit_code"] == 2

        victim_out = base / "symlink-victim-out.json"
        victim_out.write_text("untouched\n", encoding="utf-8")
        sym_file = ev_dir / "exec" / "sym-case.json"
        os.symlink(victim_out, sym_file)
        proc_sym_file = run_helper(
            [
                "--mode",
                "exec",
                "--run-dir",
                str(run_dir),
                "--evidence-dir",
                str(ev_dir),
                "--case",
                "sym-case",
                "--",
                "--version",
            ]
        )
        assert proc_sym_file.returncode != 0
        assert victim_out.read_text(encoding="utf-8") == "untouched\n"
        sym_file.unlink()

        victim_subdir = base / "symlink-victim-subdir"
        victim_subdir.mkdir()
        (ev_dir / "exec" / "undo-expect-2.json").unlink()
        (ev_dir / "exec" / "undo-expect-0-mismatch.json").unlink()
        (ev_dir / "exec").rmdir()
        os.symlink(victim_subdir, ev_dir / "exec")
        proc_sym_dir = run_helper(
            [
                "--mode",
                "exec",
                "--run-dir",
                str(run_dir),
                "--evidence-dir",
                str(ev_dir),
                "--case",
                "after-dir-link",
                "--",
                "--version",
            ]
        )
        assert proc_sym_dir.returncode != 0
        assert list(victim_subdir.iterdir()) == []
        (ev_dir / "exec").unlink()
    finally:
        run_helper(["--mode", "cleanup", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)])
    assert not run_dir.exists()


def test_p1_3_pre_write_hygiene_leaves_credentials_and_browser_storage(ctx: TestContext) -> None:
    base = ctx.base

    # Construct all canaries dynamically so this file itself contains zero leaks.
    gh_tok = "ghp_" + "1234567890abcdef1234567890abcdef1234"
    aws_tok = "AKIA" + "IOSFODNN7EXAMPLE"
    home_leak = "/" + "Users" + "/alice/private/key.txt"
    ts_leak = "box.tail4242." + "ts." + "net"
    db_leak = "postgres" + "://user:supersecret@db.example:5432/app"
    pw_val = "s3cr3tPassValue99"
    api_val = "myInternalKeyValue77"
    tok_val = "opaqueSessionTok88"
    browser_cookie_val = "sid_live_cookie_999"
    browser_ls_val = "ls_auth_token_888"
    browser_storage_payload = (
        '{"coo'
        + 'kies":[{"name":"sid","value":"'
        + browser_cookie_val
        + '","httpOnly":true}],'
        + '"ori'
        + 'gins":[{"origin":"https://app.example","local'
        + 'Storage":[{"name":"auth","value":"'
        + browser_ls_val
        + '"}]}]}'
    )
    auth_hdr = "Auth" + "orization: Bea" + "rer " + tok_val
    cookie_hdr = "Coo" + "kie: sid=" + browser_cookie_val

    canaries = [
        gh_tok,
        aws_tok,
        home_leak,
        ts_leak,
        db_leak,
        pw_val,
        api_val,
        tok_val,
        browser_cookie_val,
        browser_ls_val,
    ]

    run_dir = base / "run-hygiene-argv"
    ev_dir = base / "ev-hygiene-argv"
    assert run_helper(["--mode", "launch", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]).returncode == 0
    try:
        # 1. Real CLI ad-hoc argv leaks: token AND credential-style flags (--password=..., --api-key <val>, --token=...).
        leaky_cli_cases = [
            ("leaky-gh-token", [f"--{gh_tok}"], "github_token"),
            ("leaky-password-eq", [f"--password={pw_val}"], "credential_cli_argument"),
            ("leaky-apikey-sep", ["--api-key", api_val], "credential_cli_argument"),
            ("leaky-token-eq", [f"--token={tok_val}"], "credential_cli_argument"),
        ]
        for case_name, argv, expected_rule in leaky_cli_cases:
            proc_leak = run_helper(
                [
                    "--mode",
                    "exec",
                    "--run-dir",
                    str(run_dir),
                    "--evidence-dir",
                    str(ev_dir),
                    "--case",
                    case_name,
                    "--",
                    *argv,
                ]
            )
            assert proc_leak.returncode != 0, f"pre-write gate missed {case_name}"
            doc = json.loads((ev_dir / "exec" / f"{case_name}.json").read_text(encoding="utf-8"))
            assert doc["redacted_due_to_hygiene_block"] is True
            assert expected_rule in doc["matched_rules"]

        # 2. Direct pre-write leaf scans: embedded browser-storage JSON inside stdout (before outer JSON escaping!),
        #    auth/cookie headers, password=... in stderr, binary symlink target, forbidden filenames, summary.
        launch_doc = json.loads((ev_dir / "launch.json").read_text(encoding="utf-8"))
        run_id = launch_doc["run_id"]
        git_rev = launch_doc["git_revision"]
        bin_sha = launch_doc["binary_sha256"]

        canary_payloads = [
            (("exec", "canary-browser-storage.json"), {"stdout": browser_storage_payload}),
            (("exec", "canary-auth-header.json"), {"stdout": auth_hdr}),
            (("exec", "canary-cookie-header.json"), {"stderr": cookie_hdr}),
            (("exec", "canary-stderr-pw.json"), {"stderr": f"failed with pass" + f"word={pw_val} and {db_leak}"}),
            (("exec", "canary-stdout-aws.json"), {"stdout": f"leak {aws_tok}"}),
            (("exec", "canary-symlink.json"), {"target": home_leak}),
            (("exec", ".env"), {"note": "forbidden filename"}),
            (("exec", "storageState.json"), {"note": "forbidden storage state filename"}),
        ]
        for rel_parts, payload in canary_payloads:
            raised = False
            try:
                verify_cli.persist_sanitized_json(
                    ev_dir,
                    rel_parts,
                    payload,
                    run_dir=run_dir,
                    run_id=run_id,
                    git_revision=git_rev,
                    binary_sha256=bin_sha,
                )
            except verify_cli.HygieneBlockError:
                raised = True
            assert raised, f"pre-write hygiene gate did not block {rel_parts}"
        assert not (ev_dir / "exec" / ".env").exists()
        assert not (ev_dir / "exec" / "storageState.json").exists()

        summary_blocked = False
        try:
            verify_cli.render_summary(
                ev_dir,
                run_dir=run_dir,
                expected_run_id=run_id,
                expected_revision=git_rev,
                expected_binary_sha256=bin_sha,
                fatal_error=f"host {ts_leak} failed with {gh_tok}",
            )
        except verify_cli.HygieneBlockError:
            summary_blocked = True
        assert summary_blocked
        assert_no_canary_on_disk(ev_dir, canaries, "pre-write-all-canaries")
    finally:
        run_helper(["--mode", "cleanup", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)])
    assert not run_dir.exists()


def test_p1_hygiene_block_fails_final_summary_through_cleanup(ctx: TestContext) -> None:
    """Start from a fully passing 171/171 run, inject hygiene blocks, run cleanup, assert summary FAILS."""
    base = ctx.base
    run_dir = base / "run-hb-summary"
    ev_dir = base / "ev-hb-summary"

    assert run_helper(["--mode", "launch", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]).returncode == 0
    assert run_helper(["--mode", "doctor", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]).returncode == 0
    assert (
        run_helper(
            ["--mode", "drive", "--feature", "all", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]
        ).returncode
        == 0
    )

    launch_doc = json.loads((ev_dir / "launch.json").read_text(encoding="utf-8"))
    run_id = launch_doc["run_id"]
    git_rev = launch_doc["git_revision"]
    bin_sha = launch_doc["binary_sha256"]

    # Trigger two separate hygiene blocks (forbidden filename + embedded browser-storage JSON).
    blocked_1 = False
    try:
        verify_cli.persist_sanitized_json(
            ev_dir,
            ("exec", ".env"),
            {"k": "v"},
            run_dir=run_dir,
            run_id=run_id,
            git_revision=git_rev,
            binary_sha256=bin_sha,
        )
    except verify_cli.HygieneBlockError:
        blocked_1 = True
    assert blocked_1

    storage_canary = '{"ori' + 'gins":[{"local' + 'Storage":[{"name":"s","value":"rawval123"}]}]}'
    blocked_2 = False
    try:
        verify_cli.persist_sanitized_json(
            ev_dir,
            ("exec", "embedded-storage.json"),
            {"stdout": storage_canary},
            run_dir=run_dir,
            run_id=run_id,
            git_revision=git_rev,
            binary_sha256=bin_sha,
        )
    except verify_cli.HygieneBlockError:
        blocked_2 = True
    assert blocked_2

    hb_doc = json.loads((ev_dir / "hygiene-block.json").read_text(encoding="utf-8"))
    assert hb_doc["passed"] is False and hb_doc["block_count"] == 2 and len(hb_doc["blocks"]) == 2
    assert_no_canary_on_disk(ev_dir, ["rawval123"], "hygiene-block-summary")

    # Run cleanup (which re-renders summary.json and summary.md) and confirm BOTH stay FAILED.
    assert run_helper(["--mode", "cleanup", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]).returncode == 0
    assert not run_dir.exists()

    summary_json = json.loads((ev_dir / "summary.json").read_text(encoding="utf-8"))
    summary_md = (ev_dir / "summary.md").read_text(encoding="utf-8")
    assert summary_json["overall_passed"] is False and summary_json["passed"] is False
    assert summary_json["hygiene_block_count"] == 2
    assert "- Result: FAIL" in summary_md
    assert "- Pre-write hygiene blocks recorded: 2" in summary_md


def test_p1_5_binding_cleanup_failure_head_drift_and_timeout(ctx: TestContext) -> None:
    base = ctx.base
    assert ctx.ok_evidence is not None

    stale_ev = base / "ev-stale-check"
    run_placeholder = base / "run-placeholder-unused"
    stale_ev.mkdir()
    for item in ctx.ok_evidence.rglob("*"):
        rel = item.relative_to(ctx.ok_evidence)
        dest = stale_ev / rel
        if item.is_dir():
            dest.mkdir(parents=True, exist_ok=True)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(item.read_bytes())
    ev_st = os.lstat(stale_ev)
    ev_marker = json.loads((stale_ev / verify_cli.EVIDENCE_MARKER_FILENAME).read_text(encoding="utf-8"))
    ev_marker["evidence_dir_dev"] = ev_st.st_dev
    ev_marker["evidence_dir_ino"] = ev_st.st_ino
    (stale_ev / verify_cli.EVIDENCE_MARKER_FILENAME).write_text(json.dumps(ev_marker), encoding="utf-8")

    # 1a. Stale run_id in a feature report rejected.
    f_path = stale_ev / "features" / "cli-version-help-json.json"
    orig_feature = f_path.read_text(encoding="utf-8")
    stale_feature = json.loads(orig_feature)
    stale_feature["run_id"] = "run_" + "f" * 24
    f_path.write_text(json.dumps(stale_feature), encoding="utf-8")
    s_stale = verify_cli.render_summary(stale_ev, run_dir=run_placeholder)
    assert s_stale["overall_passed"] is False and len(s_stale["mismatched_reports"]) == 1

    # 1b. Failed cleanup.json prevents overall_passed=True.
    f_path.write_text(orig_feature, encoding="utf-8")
    c_path = stale_ev / "cleanup.json"
    c_doc = json.loads(c_path.read_text(encoding="utf-8"))
    c_doc["passed"] = False
    c_doc["ok"] = False
    c_path.write_text(json.dumps(c_doc), encoding="utf-8")
    s_bad_cleanup = verify_cli.render_summary(stale_ev, run_dir=run_placeholder)
    assert s_bad_cleanup["overall_passed"] is False and s_bad_cleanup["cleanup_passed"] is False

    # 1c. Missing feature report prevents overall_passed=True.
    c_doc["passed"] = True
    c_doc["ok"] = True
    c_path.write_text(json.dumps(c_doc), encoding="utf-8")
    f_path.unlink()
    s_missing_feat = verify_cli.render_summary(stale_ev, run_dir=run_placeholder)
    assert s_missing_feat["overall_passed"] is False
    assert "cli-version-help-json" in s_missing_feat["missing_features"]

    # 2. --mode exec rejects HEAD revision drift AND subprocess timeout captures post-fingerprints.
    run_dir = base / "run-drift-timeout"
    ev_dir = base / "ev-drift-timeout"
    assert run_helper(["--mode", "launch", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]).returncode == 0
    try:
        marker_path = run_dir / verify_cli.RUN_MARKER_FILENAME
        orig_marker = json.loads(marker_path.read_text(encoding="utf-8"))

        drifted = dict(orig_marker)
        drifted["git_revision"] = "0" * 40
        marker_path.write_text(json.dumps(drifted), encoding="utf-8")
        proc_drift = run_helper(
            [
                "--mode",
                "exec",
                "--run-dir",
                str(run_dir),
                "--evidence-dir",
                str(ev_dir),
                "--case",
                "drift-check",
                "--",
                "--version",
            ]
        )
        assert proc_drift.returncode != 0 and "HEAD changed" in proc_drift.stderr

        sleep_bin = run_dir / "bin" / "bdev-tm"
        sleep_bin.write_text("#!/bin/sh\nsleep 3\n", encoding="utf-8")
        os.chmod(sleep_bin, 0o755)
        new_sha = f"sha256:{sha256_file(sleep_bin)}"
        orig_marker["binary_sha256"] = new_sha
        marker_path.write_text(json.dumps(orig_marker), encoding="utf-8")

        launch_doc = json.loads((ev_dir / "launch.json").read_text(encoding="utf-8"))
        launch_doc["binary_sha256"] = new_sha
        (ev_dir / "launch.json").write_text(json.dumps(launch_doc), encoding="utf-8")

        proc_to_exec = run_helper(
            [
                "--mode",
                "exec",
                "--run-dir",
                str(run_dir),
                "--evidence-dir",
                str(ev_dir),
                "--case",
                "timeout-exec",
                "--timeout-sec",
                "0.2",
                "--",
                "--version",
            ]
        )
        assert proc_to_exec.returncode != 0
        to_exec_doc = json.loads((ev_dir / "exec" / "timeout-exec.json").read_text(encoding="utf-8"))
        assert to_exec_doc["timed_out"] is True and to_exec_doc["passed"] is False
        assert to_exec_doc["fingerprints"]["workspace_unchanged"] is True
        assert to_exec_doc["fingerprints"]["env_unchanged"] is True
        assert to_exec_doc["fingerprints"]["repo_guard_unchanged"] is True

        proc_to_drive = run_helper(
            [
                "--mode",
                "drive",
                "--feature",
                "cli-version-help-json",
                "--run-dir",
                str(run_dir),
                "--evidence-dir",
                str(ev_dir),
                "--timeout-sec",
                "0.2",
            ]
        )
        assert proc_to_drive.returncode != 0
        to_feat_doc = json.loads((ev_dir / "features" / "cli-version-help-json.json").read_text(encoding="utf-8"))
        assert to_feat_doc["passed"] is False and to_feat_doc.get("aborted_on_timeout") is True
        assert len(to_feat_doc["cases"]) >= 1
        assert to_feat_doc["cases"][-1]["timed_out"] is True
        assert to_feat_doc["cases"][-1]["fingerprints"]["workspace_unchanged"] is True
    finally:
        run_helper(["--mode", "cleanup", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)])
    assert not run_dir.exists()


def test_p1_duplicate_exec_case_id_preserves_failure(ctx: TestContext) -> None:
    """Reproduce full drive -> failing exec X -> duplicate passing exec X -> cleanup; failure must survive."""
    base = ctx.base
    run_dir = base / "run-dup-exec"
    ev_dir = base / "ev-dup-exec"

    assert run_helper(["--mode", "launch", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]).returncode == 0
    assert run_helper(["--mode", "doctor", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]).returncode == 0
    assert (
        run_helper(
            ["--mode", "drive", "--feature", "all", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]
        ).returncode
        == 0
    )

    try:
        # 1. Failing exec --case-id dup-case (undo exits 2, asserting exit 0 fails and records passed=False).
        proc_fail = run_helper(
            [
                "--mode",
                "exec",
                "--run-dir",
                str(run_dir),
                "--evidence-dir",
                str(ev_dir),
                "--feature",
                "cli-unsupported-commands",
                "--case-id",
                "dup-case",
                "--expect-json",
                "--expect-exit",
                "0",
                "--",
                "undo",
                "--json",
            ]
        )
        assert proc_fail.returncode != 0, "first failing exec unexpectedly exited 0"
        dup_path = ev_dir / "exec" / "dup-case.json"
        assert dup_path.is_file()
        first_doc = json.loads(dup_path.read_text(encoding="utf-8"))
        assert first_doc["passed"] is False and first_doc["exit_code"] == 2
        first_sha = sha256_file(dup_path)

        # 2. Second passing exec with the same --case-id dup-case must be rejected BEFORE running/overwriting.
        proc_dup = run_helper(
            [
                "--mode",
                "exec",
                "--run-dir",
                str(run_dir),
                "--evidence-dir",
                str(ev_dir),
                "--feature",
                "cli-version-help-json",
                "--case-id",
                "dup-case",
                "--expect-json",
                "--expect-exit",
                "0",
                "--",
                "--version",
                "--json",
            ]
        )
        assert proc_dup.returncode != 0, "duplicate --case-id exec was not rejected"
        assert "Duplicate --case" in proc_dup.stderr and "already exists" in proc_dup.stderr
        assert sha256_file(dup_path) == first_sha, "duplicate exec modified existing failed evidence"

        # 3. Direct low-level exclusive O_CREAT|O_EXCL no-clobber check in persist_sanitized_json.
        launch_doc = json.loads((ev_dir / "launch.json").read_text(encoding="utf-8"))
        raised_excl = False
        try:
            verify_cli.persist_sanitized_json(
                ev_dir,
                ("exec", "dup-case.json"),
                {"passed": True, "run_id": launch_doc["run_id"]},
                run_dir=run_dir,
                run_id=launch_doc["run_id"],
                git_revision=launch_doc["git_revision"],
                binary_sha256=launch_doc["binary_sha256"],
                exclusive=True,
            )
        except verify_cli.VerificationError:
            raised_excl = True
        assert raised_excl, "exclusive=True persist_sanitized_json did not refuse existing exec file"
        assert sha256_file(dup_path) == first_sha
    finally:
        proc_clean = run_helper(["--mode", "cleanup", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)])
    assert proc_clean.returncode == 0, proc_clean.stderr
    assert not run_dir.exists()

    still_doc = json.loads((ev_dir / "exec" / "dup-case.json").read_text(encoding="utf-8"))
    assert still_doc["passed"] is False and still_doc["exit_code"] == 2

    summary_json = json.loads((ev_dir / "summary.json").read_text(encoding="utf-8"))
    summary_md = (ev_dir / "summary.md").read_text(encoding="utf-8")
    assert summary_json["overall_passed"] is False and summary_json["passed"] is False
    assert summary_json["exec_count"] == 1
    assert "one or more exec reports failed" in summary_json["incomplete_reasons"]
    assert summary_json["hygiene"]["passed"] is True and summary_json["hygiene"]["findings_count"] == 0
    assert "- Result: FAIL" in summary_md
    assert "one or more exec reports failed" in summary_md


def test_p2_manual_cleanup_without_drive_generates_summary(ctx: TestContext) -> None:
    """Exercise launch -> doctor -> exec -> cleanup (without drive) and verify summaries + fail-closed checks."""
    base = ctx.base
    run_dir = base / "run-no-drive"
    ev_dir = base / "ev-no-drive"

    assert run_helper(["--mode", "launch", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]).returncode == 0
    assert run_helper(["--mode", "doctor", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]).returncode == 0
    assert (
        run_helper(
            [
                "--mode",
                "exec",
                "--run-dir",
                str(run_dir),
                "--evidence-dir",
                str(ev_dir),
                "--feature",
                "cli-version-help-json",
                "--case",
                "solo-version",
                "--expect-json",
                "--expect-exit",
                "0",
                "--",
                "--version",
                "--json",
            ]
        ).returncode
        == 0
    )
    assert not (ev_dir / "summary.json").exists()
    assert not (ev_dir / "summary.md").exists()

    proc_clean = run_helper(["--mode", "cleanup", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)])
    assert proc_clean.returncode == 0, proc_clean.stderr
    assert not run_dir.exists()
    assert (ev_dir / "summary.json").is_file(), "cleanup without drive failed to create summary.json"
    assert (ev_dir / "summary.md").is_file(), "cleanup without drive failed to create summary.md"

    summary_json = json.loads((ev_dir / "summary.json").read_text(encoding="utf-8"))
    summary_md = (ev_dir / "summary.md").read_text(encoding="utf-8")
    assert summary_json["launch_passed"] is True
    assert summary_json["doctor_passed"] is True
    assert summary_json["cleanup_passed"] is True
    assert summary_json["exec_count"] == 1
    assert summary_json["missing_features"] == sorted(verify_cli.FEATURE_IDS)
    assert len(summary_json["missing_features"]) == 6
    assert "cli-save" in summary_json["missing_features"]
    assert "cli-restore" in summary_json["missing_features"]
    assert "contract-linkage-parity" in summary_json["missing_features"]
    assert summary_json["overall_passed"] is False and summary_json["passed"] is False
    assert any("missing feature report(s)" in reason for reason in summary_json["incomplete_reasons"])
    assert summary_json["hygiene"]["passed"] is True and summary_json["hygiene"]["findings_count"] == 0
    assert "- Result: FAIL" in summary_md
    assert "missing feature report(s)" in summary_md

    # Subsequent idempotent cleanup succeeds and preserves summary.json and summary.md byte-for-byte.
    ev_hashes_before = snapshot_dir_hashes(ev_dir)
    proc_idem = run_helper(["--mode", "cleanup", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)])
    assert proc_idem.returncode == 0, proc_idem.stderr
    assert snapshot_dir_hashes(ev_dir) == ev_hashes_before

    # Existing malformed or symlinked summary.json must cause cleanup to fail closed before deleting <run-dir>.
    bad_run = base / "run-bad-summary"
    bad_ev = base / "ev-bad-summary"
    assert run_helper(["--mode", "launch", "--run-dir", str(bad_run), "--evidence-dir", str(bad_ev)]).returncode == 0
    try:
        (bad_ev / "summary.json").write_text("{corrupt json", encoding="utf-8")
        proc_corrupt = run_helper(["--mode", "cleanup", "--run-dir", str(bad_run), "--evidence-dir", str(bad_ev)])
        assert proc_corrupt.returncode != 0, "cleanup did not fail closed on malformed summary.json"
        assert bad_run.is_dir(), "cleanup deleted <run-dir> despite malformed summary.json"

        (bad_ev / "summary.json").unlink()
        victim_sum = base / "victim-summary.json"
        victim_sum.write_text("{}\n", encoding="utf-8")
        os.symlink(victim_sum, bad_ev / "summary.json")
        proc_sym = run_helper(["--mode", "cleanup", "--run-dir", str(bad_run), "--evidence-dir", str(bad_ev)])
        assert proc_sym.returncode != 0, "cleanup did not fail closed on symlinked summary.json"
        assert bad_run.is_dir(), "cleanup deleted <run-dir> despite symlinked summary.json"
        (bad_ev / "summary.json").unlink()
    finally:
        assert run_helper(["--mode", "cleanup", "--run-dir", str(bad_run), "--evidence-dir", str(bad_ev)]).returncode == 0
    assert not bad_run.exists()


def test_contract_parity_duplicate_key_and_explicit_null(_ctx: TestContext) -> None:
    """Prove verify_cli.validate_json_envelope rejects duplicate keys (both orders) and explicit nulls."""
    root_schema = verify_cli.validate_contracts.load_schema()
    fixtures_dir = REPO_ROOT / "contracts" / "v1" / "fixtures"

    # 1. Valid reciprocal linkage, standalone empty correlation_ids, and non-duplicate additive fields pass.
    for rel in (
        "valid/cli_version_envelope.json",
        "valid/reciprocal_cross_project_linkage.json",
        "valid/envelope_additive_extra_fields.json",
    ):
        raw = (fixtures_dir / rel).read_text(encoding="utf-8")
        parsed, res = verify_cli.validate_json_envelope(raw, root_schema)
        assert parsed is not None and res["valid"] is True, f"{rel} failed validate_json_envelope: {res}"

    # 2. Duplicate keys rejected in BOTH orders (invalid-then-valid and valid-then-invalid).
    dup_samples = [
        (
            '{"contract":"blood-suite/v1","schema_version":"1.0.0","product":"time-machine",'
            '"command":"save","status":"ok","ok":true,'
            '"correlation_ids":{"checkpoint_id":"ckpt_pre_submit_01","checkpoint_id":"cp_pre_submit_01"}}'
        ),
        (
            '{"contract":"blood-suite/v1","schema_version":"1.0.0","product":"time-machine",'
            '"command":"save","status":"ok","ok":true,'
            '"correlation_ids":{"checkpoint_id":"cp_pre_submit_01","checkpoint_id":"ckpt_pre_submit_01"}}'
        ),
        (
            '{"contract":"blood-suite/v1","schema_version":"1.0.0","product":"time-machine",'
            '"command":"version","status":"ok","ok":false,"ok":true,"correlation_ids":{}}'
        ),
    ]
    for raw_dup in dup_samples:
        parsed, res = verify_cli.validate_json_envelope(raw_dup, root_schema)
        assert parsed is None and res["valid"] is False
        assert any("duplicate" in err.lower() for err in res["errors"]), res["errors"]

    # 3. Non-finite JSON constants (NaN, Infinity, -Infinity) rejected in data, additive fields, and reciprocal verify envelopes.
    non_std_samples = [
        (
            '{"contract":"blood-suite/v1","schema_version":"1.0.0","product":"time-machine",'
            '"command":"version","status":"ok","ok":true,"correlation_ids":{},"data":{"x":NaN}}'
        ),
        (
            '{"contract":"blood-suite/v1","schema_version":"1.0.0","product":"time-machine",'
            '"command":"version","status":"ok","ok":true,"correlation_ids":{},"additive":Infinity}'
        ),
        (
            '{"contract":"blood-suite/v1","schema_version":"1.0.0","product":"time-machine",'
            '"command":"version","status":"ok","ok":true,"correlation_ids":{},"data":{"x":-Infinity}}'
        ),
    ]
    for raw_bad in non_std_samples:
        parsed, res = verify_cli.validate_json_envelope(raw_bad, root_schema)
        assert parsed is None and res["valid"] is False
        assert any("non-finite" in err.lower() for err in res["errors"]), res["errors"]

    reciprocal_base = json.loads((fixtures_dir / "valid/reciprocal_cross_project_linkage.json").read_text(encoding="utf-8"))
    for non_finite in ("NaN", "Infinity", "-Infinity"):
        raw_nf = (
            json.dumps({**reciprocal_base, "data": {"metric": "__NON_FINITE__"}}, separators=(",", ":"))
            .replace('"__NON_FINITE__"', non_finite)
        )
        parsed_nf, res_nf = verify_cli.validate_json_envelope(raw_nf, root_schema)
        assert parsed_nf is None and res_nf["valid"] is False, f"{non_finite} unexpectedly passed validate_json_envelope"
        assert any("non-finite" in err.lower() for err in res_nf["errors"]), res_nf["errors"]

    # 4. Null trust-policy booleans classify as invalid_field (matching Blood), never trust_policy_violation.
    null_policy_raw = (
        '{"correlation_only":null,"forward_to_non_allowlisted_origins":false,'
        '"include_credentials":false,"allowlisted_origins":[]}'
    )
    _, pol_valid, pol_reasons, _, _ = verify_cli.validate_contracts._evaluate_raw_json_case(
        null_policy_raw, "CarrierTrustPolicy", root_schema, "null-trust-policy-bool"
    )
    assert pol_valid is False and pol_reasons == {"invalid_field"}, pol_reasons

    # 5. Explicit null on correlation IDs and verdict, retired tr_, and sibling prefixes rejected.
    for rel in (
        "invalid/explicit_null_checkpoint_id.json",
        "invalid/explicit_null_verdict.json",
        "invalid/trace_id_retired_tr_prefix.json",
        "invalid/canonical_tm_rejects_devtools_ckpt_prefix.json",
        "invalid/canonical_tm_rejects_localhost_upstream_chk_prefix.json",
    ):
        raw = (fixtures_dir / rel).read_text(encoding="utf-8")
        _, res = verify_cli.validate_json_envelope(raw, root_schema)
        assert res["valid"] is False, f"{rel} unexpectedly passed validate_json_envelope"


SUITES: list[tuple[str, Callable[[TestContext], None]]] = [
    ("workspace-fingerprint-sensitivity", test_workspace_fingerprint_sensitivity),
    ("working-tree-dirty-untracked-git-fixture", test_working_tree_fingerprint_disposable_git_repo),
    ("normal-and-simulated-failure-all", test_normal_and_simulated_failure_all),
    ("standalone-launch-failure-and-diag-hygiene", test_standalone_launch_build_failure_and_diag_hygiene),
    ("p0-1-adoption-symlinks-and-cleanup-pairing", test_p0_1_adoption_symlinks_and_manual_cleanup_pairing),
    ("p0-2-evidence-escape-symlinks-and-expect-exit", test_p0_2_evidence_escape_and_symlinks),
    ("p1-3-pre-write-leaf-credential-and-storage-hygiene", test_p1_3_pre_write_hygiene_leaves_credentials_and_browser_storage),
    ("p1-hygiene-block-fails-summary-through-cleanup", test_p1_hygiene_block_fails_final_summary_through_cleanup),
    ("p1-5-binding-cleanup-failure-head-drift-timeout", test_p1_5_binding_cleanup_failure_head_drift_and_timeout),
    ("p1-duplicate-exec-case-id-no-clobber", test_p1_duplicate_exec_case_id_preserves_failure),
    ("p2-manual-cleanup-without-drive-generates-summary", test_p2_manual_cleanup_without_drive_generates_summary),
    ("contract-parity-duplicate-key-and-explicit-null", test_contract_parity_duplicate_key_and_explicit_null),
]


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="btm-cleanup-proof-") as tmp:
        base = Path(tmp)
        repo_guard_before = verify_cli.snapshot_repo_guard(None)

        external_sentinel = base / "developer-sentinel.txt"
        external_sentinel.write_text("developer local edit must survive\n", encoding="utf-8")
        sentinel_sha_before = sha256_file(external_sentinel)

        ctx = TestContext(base=base, external_sentinel=external_sentinel)
        for _suite_name, suite_fn in SUITES:
            suite_fn(ctx)

        assert sha256_file(external_sentinel) == sentinel_sha_before, "external sentinel modified"
        repo_guard_after = verify_cli.snapshot_repo_guard(None)
        assert repo_guard_before["digest"] == repo_guard_after["digest"], (
            "repository working tree or repo-root binary changed during self-test"
        )

    total = len(SUITES)
    print(
        f"OK: cleanup and isolation self-test passed all {total}/{total} registered regression suites "
        "(171/171 cases: 148 CLI + 23 contract linkage parity, 109/109 positive schema checks, "
        "working-tree dirty/untracked fingerprinting, atomic ownership/pairing/symlink guards, "
        "--case escape guards, pre-write leaf/credential/storage hygiene canaries, "
        "hygiene-block summary failure through cleanup, standalone launch failure cleanup, "
        "stale-report/cleanup/HEAD-drift binding, timeout preservation, duplicate-exec no-clobber, "
        "unconditional cleanup summary generation, and duplicate-key/explicit-null parity)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
