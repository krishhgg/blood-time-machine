#!/usr/bin/env python3
"""Comprehensive self-test proving isolation, ownership, pre-write hygiene, and cleanup.

Exercises real disposable filesystem and git fixtures to verify:
1. Workspace tree fingerprint sensitivity (same-length byte edit, permission edit, add/remove).
2. Repository working-tree fingerprinting on a disposable git repo (same-length edit to an
   already-dirty tracked file, same-length edit to an existing untracked file, mode change,
   and symlink target hashing without leaking raw target paths).
3. Normal `--mode all` lifecycle (120/120 cases, 82/82 schema checks, run_id/revision/SHA
   binding, <run-dir> deleted, <evidence-dir> preserved and hygiene-clean).
4. Simulated drive failure (`--mode all --simulate-drive-failure`) cleanup via try/finally.
5. Standalone `--mode launch` build failure (partial <run-dir> cleaned up, sanitized failure
   evidence preserved, build-diagnostic secret canary blocked before disk write).
6. P0 #1 destructive adoption and symlink guards (malformed marker, foreign valid-looking
   marker, symlinked run-dir, symlinked parent, symlinked marker).
7. P0 #2 evidence escape and symlink guards (`--case ../escape`, `/tmp/escape`, `.hidden`,
   symlinked evidence dir/subdirectories/files, unowned nonempty evidence dir, prior proof).
8. P1 #3 pre-write hygiene gate blocking raw leaks BEFORE disk write across ad hoc argv,
   stdout, stderr, build diagnostics, binary symlink targets, forbidden filenames, and summaries.
9. P1 #5 + P2 #7 binding/integrity checks (stale report rejection, cleanup failure prevents
   green summary, `--mode exec` `--expect-exit` and HEAD drift refusal, and subprocess timeout
   fingerprint/evidence preservation).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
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
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import check_hygiene  # noqa: E402
import verify_cli  # noqa: E402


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


def test_workspace_fingerprint_sensitivity(base: Path) -> None:
    probe = base / "fingerprint-canary"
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


def test_working_tree_fingerprint_disposable_git_repo(base: Path) -> None:
    repo = base / "disposable-git-repo"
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

    # 1. Already-dirty tracked file mutated with an equal-length edit.
    tracked.write_text("dirty-aaa\n", encoding="utf-8")
    snap_dirty_1 = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    tracked.write_text("dirty-aab\n", encoding="utf-8")
    snap_dirty_2 = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    assert snap_dirty_1["digest"] != snap_dirty_2["digest"], (
        "working-tree fingerprint missed same-length edit to already-dirty tracked file"
    )

    # 2. Existing untracked file mutated with an equal-length edit.
    untracked = repo / "human_notes.txt"
    untracked.write_text("draft-111\n", encoding="utf-8")
    os.chmod(untracked, 0o644)
    snap_untracked_1 = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    untracked.write_text("draft-222\n", encoding="utf-8")
    snap_untracked_2 = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    assert snap_untracked_1["digest"] != snap_untracked_2["digest"], (
        "working-tree fingerprint missed same-length edit to existing untracked file"
    )

    # 3. Permission-only edit on untracked file.
    os.chmod(untracked, 0o600)
    snap_mode = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    assert snap_untracked_2["digest"] != snap_mode["digest"], (
        "working-tree fingerprint missed permission change on untracked file"
    )

    # 4. Symlinked repo-root bdev-tm target hashed without leaking raw target string.
    private_target = "/" + "Users" + "/alice/.env"
    os.symlink(private_target, repo / "bdev-tm")
    snap_link = verify_cli.snapshot_repo_guard(None, repo_root=repo)
    assert snap_mode["digest"] != snap_link["digest"]
    serialized = json.dumps(snap_link, sort_keys=True)
    assert private_target not in serialized, "raw symlink target leaked into snapshot_repo_guard"
    assert check_hygiene.scan_path_and_text("launch.json", serialized) == []


def test_normal_and_simulated_failure_all(base: Path, external_sentinel: Path) -> Path:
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
    ]
    for rel in required_files:
        assert (ok_evidence / rel).is_file(), f"missing evidence file {rel}"

    summary = json.loads((ok_evidence / "summary.json").read_text(encoding="utf-8"))
    assert summary["overall_passed"] is True and summary["passed"] is True
    assert summary["hygiene"]["passed"] is True and summary["hygiene"]["findings_count"] == 0
    assert summary["totals"]["cases"] == 120 and summary["totals"]["passed"] == 120
    assert summary["totals"]["schema_checked"] == 82 and summary["totals"]["schema_passed"] == 82
    assert summary["totals"]["non_mutation_clean"] == 120

    # Verify strict (run_id, git_revision, binary_sha256) binding across every JSON artifact.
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
    ):
        doc = json.loads((ok_evidence / rel).read_text(encoding="utf-8"))
        assert doc["run_id"] == run_id, f"{rel}: run_id mismatch"
        assert doc["git_revision"] == git_rev, f"{rel}: git_revision mismatch"
        assert doc["binary_sha256"] == bin_sha, f"{rel}: binary_sha256 mismatch"

    # Simulated failure path.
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
    assert proc_fail.returncode != 0, "simulated drive failure unexpectedly exited 0"
    assert not fail_run.exists(), "simulated drive failure leaked <run-dir>"
    fail_cleanup = json.loads((fail_evidence / "cleanup.json").read_text(encoding="utf-8"))
    fail_summary = json.loads((fail_evidence / "summary.json").read_text(encoding="utf-8"))
    assert fail_cleanup["reason"] == "on_failure" and fail_cleanup["run_dir_removed"] is True
    assert fail_summary["overall_passed"] is False and fail_summary["hygiene"]["passed"] is True

    return ok_evidence


def test_standalone_launch_build_failure_and_diag_hygiene(base: Path) -> None:
    fake_bin = base / "fake-blood-bin"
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
    fail_launch_run = base / "standalone-launch-fail-run"
    fail_launch_ev = base / "standalone-launch-fail-ev"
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
    assert proc.returncode != 0, "standalone failing launch unexpectedly exited 0"
    assert not fail_launch_run.exists(), "standalone failing launch leaked partial <run-dir>"
    assert (fail_launch_ev / "launch.json").is_file(), "standalone failing launch did not record launch.json"
    assert (fail_launch_ev / "cleanup.json").is_file(), "standalone failing launch did not record cleanup.json"
    assert (fail_launch_ev / "summary.json").is_file(), "standalone failing launch did not record summary.json"

    launch_doc = json.loads((fail_launch_ev / "launch.json").read_text(encoding="utf-8"))
    assert launch_doc["passed"] is False
    assert launch_doc.get("redacted_due_to_hygiene_block") is True
    assert_no_canary_on_disk(fail_launch_ev, [secret_canary, path_canary], "standalone-launch-fail")


def test_p0_1_adoption_and_symlink_guards(base: Path) -> None:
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

    # 2. Foreign valid-looking marker (even with matching marker_kind) survives launch/all/cleanup intact.
    foreign_dir = base / "unowned-foreign-marker"
    foreign_dir.mkdir()
    keep_b = foreign_dir / "precious.txt"
    keep_b.write_text("do not delete me\n", encoding="utf-8")
    foreign_marker = {
        "marker_kind": verify_cli.RUN_MARKER_KIND,
        "marker_version": verify_cli.RUN_MARKER_VERSION,
        "run_id": "run_" + "a" * 24,
        "run_dir_dev": 999999999,
        "run_dir_ino": 999999999,
        "state": "ready",
    }
    (foreign_dir / verify_cli.RUN_MARKER_FILENAME).write_text(json.dumps(foreign_marker), encoding="utf-8")

    for mode in ("launch", "all", "cleanup"):
        proc = run_helper(
            ["--mode", mode, "--run-dir", str(foreign_dir), "--evidence-dir", str(base / f"ev-for-{mode}")]
        )
        assert proc.returncode != 0, f"{mode} adopted foreign-marker dir"
        assert keep_b.read_text(encoding="utf-8") == "do not delete me\n"

    # Even if a foreign marker copied the exact (st_dev, st_ino) of a nonempty dir, launch/all must STILL refuse!
    st_for = os.lstat(foreign_dir)
    foreign_marker["run_dir_dev"] = st_for.st_dev
    foreign_marker["run_dir_ino"] = st_for.st_ino
    (foreign_dir / verify_cli.RUN_MARKER_FILENAME).write_text(json.dumps(foreign_marker), encoding="utf-8")
    for mode in ("launch", "all"):
        proc = run_helper(
            ["--mode", mode, "--run-dir", str(foreign_dir), "--evidence-dir", str(base / f"ev-sameino-{mode}")]
        )
        assert proc.returncode != 0, f"{mode} adopted nonempty dir with matching-inode foreign marker"
        assert keep_b.read_text(encoding="utf-8") == "do not delete me\n"

    # 3. Symlinked --run-dir, symlinked parent of --run-dir, and symlinked marker.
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
        assert proc.returncode != 0, f"{mode} accepted symlinked --run-dir"
        assert victim_file.read_text(encoding="utf-8") == "victim intact\n"

    parent_link = base / "symlink-parent"
    os.symlink(victim, parent_link)
    proc_parent = run_helper(
        ["--mode", "launch", "--run-dir", str(parent_link / "child-run"), "--evidence-dir", str(base / "ev-parent")]
    )
    assert proc_parent.returncode != 0, "launch accepted symlinked parent of --run-dir"
    assert not (victim / "child-run").exists()

    # Symlinked marker inside directory refused by cleanup.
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
    assert proc_sym_clean.returncode != 0, "cleanup followed symlinked marker"
    assert keep_c.read_text(encoding="utf-8") == "marker symlink safe\n"


def test_p0_2_evidence_escape_and_symlinks(base: Path, prior_owned_evidence: Path) -> None:
    # 1. Boundary checks: nested evidence-dir and in-repo run-dir rejected before disk writes.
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

    # 2. Pre-existing unowned nonempty --evidence-dir preserved untouched (and fresh run_dir cleaned up).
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
    assert not try_run.exists(), "failed launch against foreign evidence dir leaked <run-dir>"

    # 3. Prior owned evidence dir from an earlier run must not be overwritten by a new launch.
    prior_summary_before = sha256_file(prior_owned_evidence / "summary.json")
    try_run_2 = base / "run-vs-prior-ev"
    proc_prior = run_helper(
        ["--mode", "launch", "--run-dir", str(try_run_2), "--evidence-dir", str(prior_owned_evidence)]
    )
    assert proc_prior.returncode != 0
    assert sha256_file(prior_owned_evidence / "summary.json") == prior_summary_before
    assert not try_run_2.exists()

    # Symlinked --evidence-dir itself must be rejected without touching victim target.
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

    # 4. Launch a real run to test --case path traversal and symlinked evidence descendants.
    run_dir = base / "run-exec-guards"
    ev_dir = base / "ev-exec-guards"
    proc_launch = run_helper(["--mode", "launch", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)])
    assert proc_launch.returncode == 0, proc_launch.stderr
    try:
        # --case traversal/absolute/hidden injections must fail without writing outside ev_dir.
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
            assert proc_bad.returncode != 0, f"--case {bad_case!r} was not rejected"
        assert not escape_target.exists()
        assert not Path("/tmp/btm-escape.json").exists()

        # Verify --expect-exit works (pass on 2, fail on 0 for `save --json`).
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
                "save-expect-2",
                "--expect-json",
                "--expect-exit",
                "2",
                "--",
                "save",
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
                "save-expect-0-mismatch",
                "--expect-json",
                "--expect-exit",
                "0",
                "--",
                "save",
                "--json",
            ]
        )
        assert proc_ex_bad.returncode != 0, "--expect-exit 0 should have failed for exit-2 refusal"
        mismatch_doc = json.loads((ev_dir / "exec" / "save-expect-0-mismatch.json").read_text(encoding="utf-8"))
        assert mismatch_doc["passed"] is False and mismatch_doc["exit_code"] == 2

        # Symlinked descendant inside --evidence-dir must be rejected without writing through it.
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
        assert proc_sym_file.returncode != 0, "exec wrote through symlinked evidence file"
        assert victim_out.read_text(encoding="utf-8") == "untouched\n"
        sym_file.unlink()

        # Symlinked subdirectory inside --evidence-dir must be rejected.
        victim_subdir = base / "symlink-victim-subdir"
        victim_subdir.mkdir()
        (ev_dir / "exec" / "save-expect-2.json").unlink()
        (ev_dir / "exec" / "save-expect-0-mismatch.json").unlink()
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
        assert proc_sym_dir.returncode != 0, "exec wrote through symlinked exec subdirectory"
        assert list(victim_subdir.iterdir()) == []
        (ev_dir / "exec").unlink()
    finally:
        run_helper(["--mode", "cleanup", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)])
    assert not run_dir.exists()


def test_p1_3_pre_write_hygiene_canaries(base: Path) -> None:
    # Build every canary dynamically so this source file itself contains zero leaks.
    gh_tok = "ghp_" + "1234567890abcdef1234567890abcdef1234"
    aws_tok = "AKIA" + "IOSFODNN7EXAMPLE"
    home_leak = "/" + "Users" + "/alice/private/key.txt"
    ts_leak = "box.tail4242." + "ts." + "net"
    db_leak = "postgres" + "://user:supersecret@db.example:5432/app"
    canaries = [gh_tok, aws_tok, home_leak, ts_leak, db_leak]

    # 1. Real CLI ad-hoc argv canary via --mode exec must NEVER persist raw token to disk.
    run_dir = base / "run-hygiene-argv"
    ev_dir = base / "ev-hygiene-argv"
    assert run_helper(["--mode", "launch", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)]).returncode == 0
    try:
        proc_leak = run_helper(
            [
                "--mode",
                "exec",
                "--run-dir",
                str(run_dir),
                "--evidence-dir",
                str(ev_dir),
                "--case",
                "leaky-argv",
                "--",
                f"--{gh_tok}",
            ]
        )
        assert proc_leak.returncode != 0, "ad-hoc leaky argv was not blocked by pre-write hygiene gate"
        assert_no_canary_on_disk(ev_dir, canaries, "ad-hoc-argv")
        blocked_doc = json.loads((ev_dir / "exec" / "leaky-argv.json").read_text(encoding="utf-8"))
        assert blocked_doc["redacted_due_to_hygiene_block"] is True
        assert "github_token" in blocked_doc["matched_rules"]

        # 2. Direct pre-write gate checks for stdout, stderr, binary symlink target, forbidden filename, summary.
        launch_doc = json.loads((ev_dir / "launch.json").read_text(encoding="utf-8"))
        run_id = launch_doc["run_id"]
        git_rev = launch_doc["git_revision"]
        bin_sha = launch_doc["binary_sha256"]

        canary_payloads = [
            (("exec", "canary-stdout.json"), {"stdout": f"leak {aws_tok}"}),
            (("exec", "canary-stderr.json"), {"stderr": f"leak {db_leak}"}),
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

        # Summary canary must be blocked before writing summary.json AND summary.md.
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
        assert summary_blocked, "summary pre-write hygiene gate did not block leaky fatal_error"
        assert_no_canary_on_disk(ev_dir, canaries, "pre-write-all-canaries")
    finally:
        run_helper(["--mode", "cleanup", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)])
    assert not run_dir.exists()


def test_p1_5_binding_cleanup_failure_head_drift_and_timeout(base: Path, ok_evidence: Path) -> None:
    # 1. Stale report binding and failed cleanup must prevent overall_passed=True.
    stale_ev = base / "ev-stale-check"
    run_placeholder = base / "run-placeholder-unused"
    # Copy ok_evidence cleanly and claim with its own matching (st_dev, st_ino).
    stale_ev.mkdir()
    for item in ok_evidence.rglob("*"):
        rel = item.relative_to(ok_evidence)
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

    # 1a. Inject stale run_id into one feature report -> summary must reject it and mark overall_passed=False.
    f_path = stale_ev / "features" / "cli-version-help-json.json"
    orig_feature = f_path.read_text(encoding="utf-8")
    stale_feature = json.loads(orig_feature)
    stale_feature["run_id"] = "run_" + "f" * 24
    f_path.write_text(json.dumps(stale_feature), encoding="utf-8")
    s_stale = verify_cli.render_summary(stale_ev, run_dir=run_placeholder)
    assert s_stale["overall_passed"] is False and len(s_stale["mismatched_reports"]) == 1

    # Restore valid feature, then mark cleanup.json passed=False -> overall_passed must be False.
    f_path.write_text(orig_feature, encoding="utf-8")
    c_path = stale_ev / "cleanup.json"
    c_doc = json.loads(c_path.read_text(encoding="utf-8"))
    c_doc["passed"] = False
    c_path.write_text(json.dumps(c_doc), encoding="utf-8")
    s_bad_cleanup = verify_cli.render_summary(stale_ev, run_dir=run_placeholder)
    assert s_bad_cleanup["overall_passed"] is False and s_bad_cleanup["cleanup_passed"] is False

    # Restore valid cleanup, then remove one feature report -> missing feature must prevent overall_passed=True.
    c_doc["passed"] = True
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

        # Simulate HEAD drift by setting recorded git_revision to a different commit SHA.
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
        assert proc_drift.returncode != 0, "--mode exec did not fail closed on HEAD revision drift"
        assert "HEAD changed" in proc_drift.stderr

        # Restore marker, replace disposable binary with a sleeping script, update marker SHA, test timeout.
        sleep_bin = run_dir / "bin" / "bdev-tm"
        sleep_bin.write_text("#!/bin/sh\nsleep 3\n", encoding="utf-8")
        os.chmod(sleep_bin, 0o755)
        new_sha = f"sha256:{sha256_file(sleep_bin)}"
        orig_marker["binary_sha256"] = new_sha
        marker_path.write_text(json.dumps(orig_marker), encoding="utf-8")

        # Update launch.json binary_sha256 to match our disposable test binary for summary binding.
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
        assert proc_to_exec.returncode != 0, "timed-out exec unexpectedly exited 0"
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
        assert proc_to_drive.returncode != 0, "timed-out drive unexpectedly exited 0"
        to_feat_doc = json.loads((ev_dir / "features" / "cli-version-help-json.json").read_text(encoding="utf-8"))
        assert to_feat_doc["passed"] is False and to_feat_doc.get("aborted_on_timeout") is True
        assert len(to_feat_doc["cases"]) >= 1
        assert to_feat_doc["cases"][-1]["timed_out"] is True
        assert to_feat_doc["cases"][-1]["fingerprints"]["workspace_unchanged"] is True
    finally:
        run_helper(["--mode", "cleanup", "--run-dir", str(run_dir), "--evidence-dir", str(ev_dir)])
    assert not run_dir.exists()


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="btm-cleanup-proof-") as tmp:
        base = Path(tmp)

        repo_guard_before = verify_cli.snapshot_repo_guard(None)

        external_sentinel = base / "developer-sentinel.txt"
        external_sentinel.write_text("developer local edit must survive\n", encoding="utf-8")
        sentinel_sha_before = sha256_file(external_sentinel)

        test_workspace_fingerprint_sensitivity(base)
        test_working_tree_fingerprint_disposable_git_repo(base)
        ok_evidence = test_normal_and_simulated_failure_all(base, external_sentinel)
        test_standalone_launch_build_failure_and_diag_hygiene(base)
        test_p0_1_adoption_and_symlink_guards(base)
        test_p0_2_evidence_escape_and_symlinks(base, ok_evidence)
        test_p1_3_pre_write_hygiene_canaries(base)
        test_p1_5_binding_cleanup_failure_head_drift_and_timeout(base, ok_evidence)

        assert sha256_file(external_sentinel) == sentinel_sha_before, "external sentinel modified"
        repo_guard_after = verify_cli.snapshot_repo_guard(None)
        assert repo_guard_before["digest"] == repo_guard_after["digest"], (
            "repository working tree or repo-root binary changed during self-test"
        )

    print(
        "OK: cleanup and isolation self-test passed all 9 regression suites "
        "(120/120 CLI cases, 82/82 schema checks, working-tree dirty/untracked fingerprinting, "
        "atomic ownership & symlink guards, --case escape guards, pre-write hygiene canaries, "
        "standalone launch failure cleanup, stale-report/cleanup/HEAD-drift binding, and timeout preservation)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
