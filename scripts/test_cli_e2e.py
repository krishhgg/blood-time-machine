#!/usr/bin/env python3
"""End-to-end subprocess integration tests for the compiled bdev-tm binary.

Verifies real stdout, stderr, exit codes, JSON schema conformance, malformed
flags (including control characters and ANSI escapes), explicit non-mutating
refusals, real multi-domain `bdev-tm save` execution, Git commit pinning,
and absence of unexpected filesystem mutations.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import validate_contracts  # noqa: E402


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


def snapshot_dir(directory: Path) -> list[tuple[str, int]]:
    entries: list[tuple[str, int]] = []
    for p in sorted(directory.rglob("*")):
        rel = p.relative_to(directory).as_posix()
        size = p.stat().st_size if p.is_file() else -1
        entries.append((rel, size))
    return entries


def snapshot_files_sha256(paths: list[Path]) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in paths:
        out[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def run_bdev(
    binary: Path,
    args: list[str],
    cwd: Path,
    *,
    env: dict[str, str] | None = None,
    check_cwd_unchanged: bool = True,
) -> subprocess.CompletedProcess[str]:
    before = snapshot_dir(cwd) if check_cwd_unchanged else None
    proc = subprocess.run(
        [str(binary), *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if check_cwd_unchanged:
        after = snapshot_dir(cwd)
        if before != after:
            raise AssertionError(
                f"CLI mutated working directory for args {args!r}: before={before} after={after}"
            )
    return proc


def assert_valid_json_envelope(
    raw: str, root_schema: dict[str, Any], label: str
) -> dict[str, Any]:
    try:
        parsed = validate_contracts.loads_strict_json(raw)
    except (
        json.JSONDecodeError,
        validate_contracts.DuplicateKeyError,
        validate_contracts.NonFiniteJsonConstantError,
    ) as exc:
        raise AssertionError(f"{label}: stdout is not valid strict JSON ({exc}): {raw!r}") from exc
    errs = validate_contracts.validate_target(parsed, "Envelope", root_schema)
    if errs:
        raise AssertionError(f"{label}: envelope failed schema validation: {errs}\nraw={raw}")
    return parsed


def git_run(repo: Path, *args: str) -> str:
    git_env = {
        **os.environ,
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_AUTHOR_NAME": "BTM E2E",
        "GIT_AUTHOR_EMAIL": "btm-e2e@example.invalid",
        "GIT_COMMITTER_NAME": "BTM E2E",
        "GIT_COMMITTER_EMAIL": "btm-e2e@example.invalid",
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


def seed_five_domain_project(base: Path) -> dict[str, Any]:
    repo = base / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "subdir").mkdir(parents=True)
    sqlite_dir = base / "sqlite"
    sqlite_dir.mkdir(parents=True)
    uploads_dir = base / "uploads"
    (uploads_dir / "docs").mkdir(parents=True)
    jq_dir = base / "job_queue"
    for sub in ("pending", "delivered", "leases", "sentinels", ".tmp"):
        (jq_dir / sub).mkdir(parents=True)
    browser_dir = base / "browser"
    browser_dir.mkdir(parents=True)

    # 1. SQLite DB
    db_path = sqlite_dir / "app.sqlite"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL, total INTEGER NOT NULL)")
    conn.execute("INSERT INTO orders VALUES (1, 'open', 500), (2, 'paid', 900)")
    conn.commit()
    conn.close()

    # 2. Uploads
    avatar_file = uploads_dir / "avatar.bin"
    avatar_file.write_bytes(bytes([0x00, 0x01, 0xFE, 0xFF, 0x42]))
    readme_file = uploads_dir / "docs" / "readme.txt"
    readme_file.write_text("hello e2e uploads\n", encoding="utf-8")

    # 3. JobQueue
    meta_file = jq_dir / "meta.json"
    meta_file.write_text(
        json.dumps(
            {
                "version": 1,
                "queue_name": "emails",
                "namespace_identity": "queue:local:emails",
            }
        ),
        encoding="utf-8",
    )
    payload_str = '{"to":"e2e@example.invalid"}'
    payload_bytes = list(payload_str.encode("utf-8"))
    payload_digest = "sha256:" + hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
    job_file = jq_dir / "pending" / "job_welcome_01.json"
    job_file.write_text(
        json.dumps(
            {
                "job_id": "job_welcome_01",
                "job_type": "send_email",
                "payload_bytes": payload_bytes,
                "payload_json": payload_str,
                "enqueued_at_ms": 1735200001000,
                "attempt_count": 0,
                "payload_digest": payload_digest,
            }
        ),
        encoding="utf-8",
    )

    # 4. Standalone Playwright browser storage state (synthetic secrets built dynamically)
    cookie_canary = "syn_e2e_cookie_" + "987654321"
    ls_canary = "syn_e2e_local_" + "123456789"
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

    # 5. Git repository with committed btm.project.json
    git_run(repo, "init", "-b", "main")
    app_file = repo / "src" / "app.txt"
    app_file.write_text("v1-e2e-committed\n", encoding="utf-8")
    lock_file = repo / "package-lock.json"
    lock_file.write_text('{"lockfileVersion":3,"name":"e2e-demo"}\n', encoding="utf-8")
    (repo / "subdir" / "keep.txt").write_text("sub\n", encoding="utf-8")
    cfg_file = repo / "btm.project.json"
    cfg_file.write_text(
        json.dumps(
            {
                "project_id": "proj_e2e_demo",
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
    git_run(repo, "add", ".")
    git_run(repo, "commit", "-m", "initial e2e project")
    head_oid = git_run(repo, "rev-parse", "HEAD")

    return {
        "repo": repo,
        "subdir": repo / "subdir",
        "cfg_file": cfg_file,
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


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: test_cli_e2e.py <path-to-bdev-tm>", file=sys.stderr)
        return 2

    binary = Path(sys.argv[1]).resolve()
    if not binary.is_file():
        print(f"FAIL: binary not found: {binary}", file=sys.stderr)
        return 1

    root_schema = validate_contracts.load_schema()
    checks = 0

    with tempfile.TemporaryDirectory(prefix="btm-cli-e2e-") as tmp:
        root = Path(tmp)
        workdir = root / "empty-workdir"
        workdir.mkdir()
        # Seed one sentinel file to prove existing files are never modified or deleted.
        sentinel = workdir / "sentinel.txt"
        sentinel.write_text("unchanged\n", encoding="utf-8")

        # 1. Version commands (text & JSON in multiple flag orders)
        for args in (["--version"], ["-V"], ["version"]):
            proc = run_bdev(binary, args, workdir)
            assert proc.returncode == 0, f"{args}: expected exit 0, got {proc.returncode}"
            assert "bdev-tm" in proc.stdout and "0.0.23" in proc.stdout, f"{args}: bad stdout {proc.stdout!r}"
            assert proc.stderr == "", f"{args}: unexpected stderr {proc.stderr!r}"
            checks += 1

        for args in (
            ["--version", "--json"],
            ["--json", "--version"],
            ["version", "--json"],
            ["-V", "--format", "json"],
            ["--format=json", "version"],
        ):
            proc = run_bdev(binary, args, workdir)
            assert proc.returncode == 0, f"{args}: expected exit 0, got {proc.returncode}"
            assert proc.stderr == "", f"{args}: unexpected stderr {proc.stderr!r}"
            env = assert_valid_json_envelope(proc.stdout, root_schema, f"args={args}")
            assert env["command"] == "version"
            assert env["status"] == "ok"
            assert env["ok"] is True
            assert env["data"]["binary"] == "bdev-tm"
            assert env["data"]["toolchain"] == "0.0.23"
            checks += 1

        # 2. Help commands (text & JSON)
        for args in (
            [],
            ["--help"],
            ["-h"],
            ["help"],
            ["save", "--help"],
            ["help", "save"],
            ["restore", "--help"],
            ["help", "restore"],
        ):
            proc = run_bdev(binary, args, workdir)
            assert proc.returncode == 0, f"{args}: expected exit 0, got {proc.returncode}"
            assert proc.stderr == "", f"{args}: unexpected stderr {proc.stderr!r}"
            assert "bdev-tm" in proc.stdout, f"{args}: missing binary name in help"
            checks += 1

        for args in (["--help", "--json"], ["help", "--json"]):
            proc = run_bdev(binary, args, workdir)
            assert proc.returncode == 0, f"{args}: expected exit 0, got {proc.returncode}"
            assert proc.stderr == "", f"{args}: unexpected stderr {proc.stderr!r}"
            env = assert_valid_json_envelope(proc.stdout, root_schema, f"args={args}")
            assert env["command"] == "help"
            assert env["ok"] is True
            by_name = {entry["name"]: entry["implemented"] for entry in env["data"]["commands"]}
            assert (
                by_name["version"] is True
                and by_name["help"] is True
                and by_name["save"] is True
                and by_name["restore"] is True
            )
            for planned in PLANNED_COMMANDS:
                assert by_name[planned] is False, f"help JSON marked {planned} implemented"
            checks += 1

        # 3. Every remaining unimplemented planned command refuses cleanly without mutating
        for cmd in PLANNED_COMMANDS:
            proc_txt = run_bdev(binary, [cmd], workdir)
            assert proc_txt.returncode == 2, f"{cmd}: expected exit 2, got {proc_txt.returncode}"
            assert proc_txt.stdout == "", f"{cmd}: expected empty stdout, got {proc_txt.stdout!r}"
            assert "NOT_IMPLEMENTED" in proc_txt.stderr and cmd in proc_txt.stderr, (
                f"{cmd}: unexpected stderr {proc_txt.stderr!r}"
            )
            checks += 1

            for json_args in ([cmd, "--json"], ["--json", cmd]):
                proc_json = run_bdev(binary, json_args, workdir)
                assert proc_json.returncode == 2, (
                    f"{json_args}: expected exit 2, got {proc_json.returncode}"
                )
                assert proc_json.stderr == "", (
                    f"{json_args}: expected empty stderr, got {proc_json.stderr!r}"
                )
                env = assert_valid_json_envelope(proc_json.stdout, root_schema, f"args={json_args}")
                assert env["command"] == cmd
                assert env["status"] == "blocked"
                assert env["ok"] is False
                assert len(env["errors"]) == 1
                assert env["errors"][0]["code"] == "NOT_IMPLEMENTED"
                checks += 1

        # 4. Malformed flags, missing values, unknown commands, conflicting flags
        malformed_text = [
            ["--unknown-flag"],
            ["-x"],
            ["--format"],
            ["--format=xml"],
            ["--format="],
            ["unknown-cmd"],
            ["version", "extra"],
            ["save", "--unknown-flag"],
            ["save"],
            ["save", "cp_reserved01"],
            ["restore"],
            ["restore", "scen", "--current-code", "--original-code"],
            ["restore", "scen", "--revision", "-badflag"],
        ]
        for args in malformed_text:
            proc = run_bdev(binary, args, workdir)
            assert proc.returncode == 2, f"{args}: expected exit 2, got {proc.returncode}"
            assert proc.stdout == "", f"{args}: expected empty stdout, got {proc.stdout!r}"
            assert "INVALID_ARGUMENT" in proc.stderr, f"{args}: expected INVALID_ARGUMENT in {proc.stderr!r}"
            checks += 1

        malformed_json = [
            ["--unknown-flag", "--json"],
            ["--json", "--unknown-flag"],
            ["--json", "--format"],
            ["--format", "--json"],
            ["--format=xml", "--json"],
            ["--json", "--format", "text"],
            ["unknown-cmd", "--json"],
            ["version", "extra", "--json"],
            ["--version", "--help", "--json"],
            ["--version", "save", "--json"],
            ["save", "--unknown-flag", "--json"],
            ["save", "--json"],
            ["save", "cp_reserved01", "--json"],
            ["restore", "--json"],
            ["restore", "scen", "--current-code", "--original-code", "--json"],
            ["restore", "scen", "--original-code", "--revision", "HEAD", "--json"],
            ["restore", "scen", "--revision", "-badflag", "--json"],
        ]
        for args in malformed_json:
            proc = run_bdev(binary, args, workdir)
            assert proc.returncode == 2, f"{args}: expected exit 2, got {proc.returncode}"
            assert proc.stderr == "", f"{args}: expected empty stderr, got {proc.stderr!r}"
            env = assert_valid_json_envelope(proc.stdout, root_schema, f"args={args}")
            assert env["status"] == "error"
            assert env["ok"] is False
            assert len(env["errors"]) == 1
            assert env["errors"][0]["code"] == "INVALID_ARGUMENT"
            checks += 1

        # 5. Malformed args containing control chars (\n, \t, \r) and ANSI escapes (\x1b[31m)
        control_inputs = [
            "--bad\nflag",
            "--bad\tflag",
            "--bad\rflag",
            "\x1b[31m--ansi-flag\x1b[0m",
            "bad\ncmd",
            "--format=bad\nval",
        ]
        for bad_arg in control_inputs:
            proc_txt = run_bdev(binary, [bad_arg], workdir)
            assert proc_txt.returncode == 2, f"{bad_arg!r}: expected exit 2, got {proc_txt.returncode}"
            assert proc_txt.stdout == "", f"{bad_arg!r}: expected empty stdout"
            assert "INVALID_ARGUMENT" in proc_txt.stderr
            assert "\x1b" not in proc_txt.stderr, f"{bad_arg!r}: raw ANSI ESC leaked into stderr"
            checks += 1

            proc_json = run_bdev(binary, ["--json", bad_arg], workdir)
            assert proc_json.returncode == 2, (
                f"--json {bad_arg!r}: expected exit 2, got {proc_json.returncode}, stderr={proc_json.stderr!r}"
            )
            assert proc_json.stderr == "", (
                f"--json {bad_arg!r}: expected empty stderr, got {proc_json.stderr!r}"
            )
            env = assert_valid_json_envelope(proc_json.stdout, root_schema, f"control={bad_arg!r}")
            assert env["status"] == "error"
            assert env["ok"] is False
            assert env["errors"][0]["code"] == "INVALID_ARGUMENT"
            msg = env["errors"][0]["message"]
            assert "\n" not in msg and "\r" not in msg and "\t" not in msg and "\x1b" not in msg, (
                f"raw control character leaked into JSON message: {msg!r}"
            )
            checks += 1

        # 6. Real end-to-end `bdev-tm save` tests across Workspace, SQLite, Uploads, JobQueue, Browser
        save_root = root / "save-e2e"
        save_root.mkdir()
        state_root = save_root / "state"
        lock_dir = save_root / "locks"
        lock_dir.mkdir()
        save_env = {**os.environ, "BTM_LOCK_DIR": str(lock_dir)}
        fixture = seed_five_domain_project(save_root)
        repo: Path = fixture["repo"]
        subdir: Path = fixture["subdir"]
        cfg_file: Path = fixture["cfg_file"]
        head_oid: str = fixture["head_oid"]
        canaries: list[str] = fixture["canaries"]
        source_files: list[Path] = fixture["source_files"]
        src_before = snapshot_files_sha256(source_files)

        # 6a. Missing config in workdir and NO parent-dir walking from repo/subdir
        for label, cwd_dir in (("missing-config", workdir), ("no-parent-walk", subdir)):
            proc_nc = run_bdev(
                binary,
                ["save", "checkout-flow", "--state-root", str(state_root), "--json"],
                cwd_dir,
                env=save_env,
            )
            assert proc_nc.returncode == 2, f"{label}: expected exit 2, got {proc_nc.returncode}"
            assert proc_nc.stderr == ""
            env_nc = assert_valid_json_envelope(proc_nc.stdout, root_schema, label)
            assert env_nc["command"] == "save" and env_nc["status"] == "error" and env_nc["ok"] is False
            assert env_nc["errors"][0]["code"] == "CONFIG_NOT_FOUND"
            assert not state_root.exists(), f"{label}: created state_root on refusal"
            checks += 1

        # 6b. Symlink config refusal
        sym_cfg = save_root / "symlink-config.json"
        os.symlink(cfg_file, sym_cfg)
        proc_sym = run_bdev(
            binary,
            ["save", "checkout-flow", "--config", str(sym_cfg), "--state-root", str(state_root), "--json"],
            workdir,
            env=save_env,
        )
        assert proc_sym.returncode == 2 and proc_sym.stderr == ""
        env_sym = assert_valid_json_envelope(proc_sym.stdout, root_schema, "symlink-config")
        assert env_sym["errors"][0]["code"] == "INVALID_CONFIG"
        assert not state_root.exists()
        sym_cfg.unlink()
        checks += 1

        # 6c. Inline secret refusal (field name & URI userinfo)
        inline_secret_val = "inline_e2e_secret_" + "774411"
        bad_secret_cfg = save_root / "bad-secret.json"
        bad_secret_cfg.write_text(
            json.dumps(
                {
                    "project_id": "proj_e2e_demo",
                    "workspace": {"repo_root": str(repo)},
                    "pass" + "word": inline_secret_val,
                }
            ),
            encoding="utf-8",
        )
        proc_sec = run_bdev(
            binary,
            ["save", "checkout-flow", "--config", str(bad_secret_cfg), "--state-root", str(state_root), "--json"],
            workdir,
            env=save_env,
        )
        assert proc_sec.returncode == 2 and proc_sec.stderr == ""
        assert inline_secret_val not in proc_sec.stdout and inline_secret_val not in proc_sec.stderr
        env_sec = assert_valid_json_envelope(proc_sec.stdout, root_schema, "inline-secret")
        assert env_sec["errors"][0]["code"] == "SECRET_IN_CONFIG"
        assert not state_root.exists()
        checks += 1

        # 6d. Explicit NOT_IMPLEMENTED refusal for postgres, redis, project_hook
        for section, payload in (
            ("postgres", {"host": "127.0.0.1", "port": 5432, "database": "app", "password_env": "PG_PASS"}),
            ("redis", {"host": "127.0.0.1", "port": 6379, "password_env": "REDIS_PASS"}),
            ("project_hook", {"service_name": "seed", "command": ["echo", "ok"]}),
        ):
            bad_cfg = save_root / f"bad-{section}.json"
            bad_cfg.write_text(
                json.dumps(
                    {
                        "project_id": "proj_e2e_demo",
                        "workspace": {"repo_root": str(repo)},
                        section: payload,
                    }
                ),
                encoding="utf-8",
            )
            proc_ni = run_bdev(
                binary,
                ["save", "checkout-flow", "--config", str(bad_cfg), "--state-root", str(state_root), "--json"],
                workdir,
                env=save_env,
            )
            assert proc_ni.returncode == 2 and proc_ni.stderr == ""
            env_ni = assert_valid_json_envelope(proc_ni.stdout, root_schema, f"refuse-{section}")
            assert env_ni["command"] == "save" and env_ni["status"] == "blocked" and env_ni["ok"] is False
            assert env_ni["errors"][0]["code"] == "NOT_IMPLEMENTED"
            assert not state_root.exists()
            checks += 1

        # 6e. Full 5-domain save v1 (--json + --route)
        proc_v1 = run_bdev(
            binary,
            [
                "save",
                "checkout-flow",
                "--state-root",
                str(state_root),
                "--route",
                "/checkout",
                "--json",
            ],
            repo,
            env=save_env,
            check_cwd_unchanged=False,
        )
        assert proc_v1.returncode == 0, f"save v1 failed ({proc_v1.returncode}): {proc_v1.stdout} {proc_v1.stderr}"
        assert proc_v1.stderr == ""
        for canary in canaries:
            assert canary not in proc_v1.stdout and canary not in proc_v1.stderr
        env_v1 = assert_valid_json_envelope(proc_v1.stdout, root_schema, "save-v1-json")
        assert env_v1["command"] == "save" and env_v1["status"] == "ok" and env_v1["ok"] is True
        cp1 = env_v1["correlation_ids"]["checkpoint_id"]
        sc1 = env_v1["correlation_ids"]["scenario_id"]
        assert cp1.startswith("cp_") and sc1.startswith("sc_")
        assert env_v1["correlation_ids"]["project_id"] == "proj_e2e_demo"
        d1 = env_v1["data"]
        assert d1["scenario_name"] == "checkout-flow"
        assert d1["scenario_version"] == 1
        assert d1["generation"] == 1
        assert d1["artifact_count"] == 5
        assert d1["code_revision"] == head_oid
        assert d1["git_ref"] == f"refs/blood-tm/{cp1}"
        assert any(ex["domain"] == "browser" for ex in d1["exclusions"]), f"missing browser exclusions: {d1['exclusions']}"
        assert git_run(repo, "rev-parse", f"refs/blood-tm/{cp1}") == head_oid
        assert snapshot_files_sha256(source_files) == src_before
        checks += 1

        # Verify raw synthetic browser secrets never landed in published checkpoint state
        for p in state_root.rglob("*"):
            if p.is_file():
                raw_bytes = p.read_bytes()
                for canary in canaries:
                    assert canary.encode("utf-8") not in raw_bytes, f"raw browser secret leaked into {p}"

        # 6f. Save v2 (--format json) & Save v3 (human text)
        proc_v2 = run_bdev(
            binary,
            ["save", "checkout-flow", "--state-root", str(state_root), "--format", "json"],
            repo,
            env=save_env,
            check_cwd_unchanged=False,
        )
        assert proc_v2.returncode == 0 and proc_v2.stderr == ""
        env_v2 = assert_valid_json_envelope(proc_v2.stdout, root_schema, "save-v2-json")
        assert env_v2["correlation_ids"]["scenario_id"] == sc1
        assert env_v2["correlation_ids"]["checkpoint_id"] != cp1
        assert env_v2["data"]["scenario_version"] == 2
        assert env_v2["data"]["generation"] == 2
        assert env_v2["data"]["artifact_count"] == 5
        checks += 1

        proc_v3 = run_bdev(
            binary,
            ["save", "checkout-flow", "--state-root", str(state_root)],
            repo,
            env=save_env,
            check_cwd_unchanged=False,
        )
        assert proc_v3.returncode == 0 and proc_v3.stderr == ""
        assert "Saved checkpoint cp_" in proc_v3.stdout and "v3" in proc_v3.stdout and "5 artifact(s)" in proc_v3.stdout
        checks += 1

        # 6g. Untracked file refusal vs --allow-untracked
        scratch = repo / "scratch.tmp"
        scratch.write_text("untracked-notes\n", encoding="utf-8")
        proc_ut_refuse = run_bdev(
            binary,
            ["save", "checkout-flow", "--state-root", str(state_root), "--json"],
            repo,
            env=save_env,
            check_cwd_unchanged=False,
        )
        assert proc_ut_refuse.returncode == 2 and proc_ut_refuse.stderr == ""
        env_ut = assert_valid_json_envelope(proc_ut_refuse.stdout, root_schema, "save-refuse-untracked")
        assert env_ut["status"] == "error" and env_ut["errors"][0]["code"] == "PRECONDITION_FAILED"
        checks += 1

        proc_ut_allow = run_bdev(
            binary,
            [
                "save",
                "checkout-flow",
                "--state-root",
                str(state_root),
                "--allow-untracked",
                "scratch.tmp",
                "--json",
            ],
            repo,
            env=save_env,
            check_cwd_unchanged=False,
        )
        assert proc_ut_allow.returncode == 0 and proc_ut_allow.stderr == ""
        env_allow = assert_valid_json_envelope(proc_ut_allow.stdout, root_schema, "save-allow-untracked")
        assert env_allow["data"]["scenario_version"] == 4 and env_allow["data"]["artifact_count"] == 5
        scratch.unlink()
        assert snapshot_files_sha256(source_files) == src_before
        checks += 1

        # Verify zero leftover staging files, engine journals, or quarantine entries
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
            if clean_dir.exists():
                leftovers = list(clean_dir.iterdir())
                assert leftovers == [], f"leftover files in {clean_dir}: {leftovers}"
        checks += 1

        # 6h. Git GC protection: amend HEAD + expire reflogs + git gc --prune=now preserves saved commit!
        (repo / "src" / "app.txt").write_text("v2-amended\n", encoding="utf-8")
        git_run(repo, "add", "src/app.txt")
        git_run(repo, "commit", "--amend", "-m", "amended commit")
        amended_oid = git_run(repo, "rev-parse", "HEAD")
        assert amended_oid != head_oid
        git_run(repo, "reflog", "expire", "--expire=now", "--all")
        git_run(repo, "gc", "--prune=now")
        assert git_run(repo, "cat-file", "-t", head_oid) == "commit"
        checks += 1

        # 6i. P1-2, P2-5, P3 CLI refusals: browser storage inside Git repo, --route credentials,
        #     explicit null sections, and libpq password=... credentials without echoing raw secrets.
        in_repo_br = repo / "in_repo_playwright.json"
        in_repo_br.write_text('{"coo' + 'kies":[],"ori' + 'gins":[]}\n', encoding="utf-8")
        bad_in_repo_cfg = save_root / "bad-in-repo-browser.json"
        bad_in_repo_cfg.write_text(
            json.dumps(
                {
                    "project_id": "proj_e2e_demo",
                    "workspace": {"repo_root": str(repo)},
                    "browser": {"storage_state_path": str(in_repo_br), "redact_sensitive_storage": True},
                }
            ),
            encoding="utf-8",
        )
        proc_br_inrepo = run_bdev(
            binary,
            [
                "save",
                "br-in-repo",
                "--config",
                str(bad_in_repo_cfg),
                "--state-root",
                str(save_root / "state-inrepo-br"),
                "--allow-untracked",
                "in_repo_playwright.json",
                "--json",
            ],
            workdir,
            env=save_env,
        )
        assert proc_br_inrepo.returncode == 2 and proc_br_inrepo.stderr == ""
        env_br_inrepo = assert_valid_json_envelope(proc_br_inrepo.stdout, root_schema, "browser-inside-repo")
        assert env_br_inrepo["errors"][0]["code"] == "PRECONDITION_FAILED"
        assert not (save_root / "state-inrepo-br").exists()
        in_repo_br.unlink()
        checks += 1

        route_pw = "e2e_route_secret_" + "4242"
        bad_route = "https://" + f"user:{route_pw}@localhost/checkout"
        proc_bad_rt = run_bdev(
            binary,
            ["save", "rt-cred", "--route", bad_route, "--json"],
            workdir,
            env=save_env,
        )
        assert proc_bad_rt.returncode == 2 and proc_bad_rt.stderr == ""
        assert route_pw not in proc_bad_rt.stdout and route_pw not in proc_bad_rt.stderr
        env_bad_rt = assert_valid_json_envelope(proc_bad_rt.stdout, root_schema, "route-uri-cred")
        assert env_bad_rt["errors"][0]["code"] == "INVALID_ARGUMENT"
        checks += 1

        null_pg_cfg = save_root / "bad-null-pg.json"
        null_pg_cfg.write_text(
            json.dumps({"project_id": "proj_e2e_demo", "workspace": {"repo_root": str(repo)}, "postgres": None}),
            encoding="utf-8",
        )
        proc_null_pg = run_bdev(
            binary,
            ["save", "null-pg", "--config", str(null_pg_cfg), "--json"],
            workdir,
            env=save_env,
        )
        assert proc_null_pg.returncode == 2 and proc_null_pg.stderr == ""
        env_null_pg = assert_valid_json_envelope(proc_null_pg.stdout, root_schema, "postgres-null")
        assert env_null_pg["errors"][0]["code"] == "INVALID_CONFIG"
        checks += 1

        libpq_pw = "e2e_libpq_secret_" + "9090"
        libpq_cfg = save_root / "bad-libpq.json"
        libpq_cfg.write_text(
            json.dumps(
                {
                    "project_id": "proj_e2e_demo",
                    "workspace": {"repo_root": str(repo)},
                    "runtime_version": "host=127.0.0.1 " + "pass" + f"word={libpq_pw}",
                }
            ),
            encoding="utf-8",
        )
        proc_libpq = run_bdev(
            binary,
            ["save", "libpq-cred", "--config", str(libpq_cfg), "--json"],
            workdir,
            env=save_env,
        )
        assert proc_libpq.returncode == 2 and proc_libpq.stderr == ""
        assert libpq_pw not in proc_libpq.stdout and libpq_pw not in proc_libpq.stderr
        env_libpq = assert_valid_json_envelope(proc_libpq.stdout, root_schema, "libpq-cred")
        assert env_libpq["errors"][0]["code"] == "SECRET_IN_CONFIG"
        checks += 1

        # 6i-2. P1-A, P3-1, P3-2 CLI E2E checks: browser overlapping uploads/job_queue,
        #       extended route credential patterns, and subdirectory repo_root leaving zero state_root!
        up_overlap_br = save_root / "uploads" / "overlap_playwright.json"
        up_overlap_br.write_text('{"coo' + 'kies":[],"ori' + 'gins":[]}\n', encoding="utf-8")
        cfg_up_ov = save_root / "bad-br-in-uploads.json"
        cfg_up_ov.write_text(
            json.dumps(
                {
                    "project_id": "proj_e2e_demo",
                    "workspace": {"repo_root": str(repo)},
                    "uploads": {"path": str(save_root / "uploads")},
                    "browser": {"storage_state_path": str(up_overlap_br), "redact_sensitive_storage": True},
                }
            ),
            encoding="utf-8",
        )
        proc_up_ov = run_bdev(
            binary,
            [
                "save",
                "br-in-uploads",
                "--config",
                str(cfg_up_ov),
                "--state-root",
                str(save_root / "state-up-ov"),
                "--json",
            ],
            workdir,
            env=save_env,
        )
        assert proc_up_ov.returncode == 2 and proc_up_ov.stderr == ""
        env_up_ov = assert_valid_json_envelope(proc_up_ov.stdout, root_schema, "browser-in-uploads")
        assert env_up_ov["errors"][0]["code"] == "PRECONDITION_FAILED"
        assert not (save_root / "state-up-ov").exists()
        up_overlap_br.unlink()
        checks += 1

        jq_overlap_br = save_root / "job_queue" / "overlap_playwright.json"
        jq_overlap_br.write_text('{"coo' + 'kies":[],"ori' + 'gins":[]}\n', encoding="utf-8")
        cfg_jq_ov = save_root / "bad-br-in-jq.json"
        cfg_jq_ov.write_text(
            json.dumps(
                {
                    "project_id": "proj_e2e_demo",
                    "workspace": {"repo_root": str(repo)},
                    "job_queue": {"path": str(save_root / "job_queue")},
                    "browser": {"storage_state_path": str(jq_overlap_br), "redact_sensitive_storage": True},
                }
            ),
            encoding="utf-8",
        )
        proc_jq_ov = run_bdev(
            binary,
            [
                "save",
                "br-in-jq",
                "--config",
                str(cfg_jq_ov),
                "--state-root",
                str(save_root / "state-jq-ov"),
                "--json",
            ],
            workdir,
            env=save_env,
        )
        assert proc_jq_ov.returncode == 2 and proc_jq_ov.stderr == ""
        env_jq_ov = assert_valid_json_envelope(proc_jq_ov.stdout, root_schema, "browser-in-jq")
        assert env_jq_ov["errors"][0]["code"] == "PRECONDITION_FAILED"
        assert not (save_root / "state-jq-ov").exists()
        jq_overlap_br.unlink()
        checks += 1

        for rt_label, bad_rt_val, secret_canary in (
            ("route-fragment", "/cb#access_token=frag_e2e_991", "frag_e2e_991"),
            ("route-camel", "/cb?sessionId=sid_e2e_992", "sid_e2e_992"),
            ("route-pct", "/cb?pa" + "ss%77ord=pct_e2e_993", "pct_e2e_993"),
            ("route-proto-rel", "//user:rel_e2e_994@localhost/app", "rel_e2e_994"),
        ):
            proc_rt = run_bdev(
                binary,
                ["save", "rt-p3", "--route", bad_rt_val, "--json"],
                workdir,
                env=save_env,
            )
            assert proc_rt.returncode == 2 and proc_rt.stderr == ""
            assert secret_canary not in proc_rt.stdout and secret_canary not in proc_rt.stderr
            env_rt = assert_valid_json_envelope(proc_rt.stdout, root_schema, rt_label)
            assert env_rt["errors"][0]["code"] == "INVALID_ARGUMENT"
            checks += 1

        cfg_sub_repo = save_root / "bad-sub-repo.json"
        sub_leaked_state = repo / "should_never_exist_state"
        cfg_sub_repo.write_text(
            json.dumps(
                {
                    "project_id": "proj_e2e_demo",
                    "state_root": str(sub_leaked_state),
                    "workspace": {"repo_root": str(repo / "src")},
                }
            ),
            encoding="utf-8",
        )
        proc_sub_repo = run_bdev(
            binary,
            ["save", "sub-repo", "--config", str(cfg_sub_repo), "--json"],
            workdir,
            env=save_env,
        )
        assert proc_sub_repo.returncode == 2 and proc_sub_repo.stderr == ""
        env_sub_repo = assert_valid_json_envelope(proc_sub_repo.stdout, root_schema, "sub-repo-root")
        assert env_sub_repo["errors"][0]["code"] == "PRECONDITION_FAILED"
        assert not sub_leaked_state.exists(), "subdirectory repo_root refusal leaked state_root dir!"
        checks += 1

        # 6j. P1-1 REAL OS SIGKILL mid-freeze against real compiled `./bdev-tm save` across
        #     SQLite, Browser, Uploads, JobQueue, and ALL 4 domains together:
        #     verify the VERY FIRST subsequent `./bdev-tm save` succeeds cleanly with exit 0!
        real_git = shutil.which("git")
        assert real_git is not None, "git executable not found on PATH"
        shim_dir = root / "git-sigkill-shim"
        shim_dir.mkdir()
        shim_git = shim_dir / "git"
        shim_git.write_text(
            "#!/bin/sh\n"
            f'REAL_GIT="{real_git}"\n'
            'if [ -n "$BTM_SIGKILL_READY_FILE" ]; then\n'
            '  for arg in "$@"; do\n'
            '    if [ "$arg" = "HEAD^{commit}" ]; then\n'
            '      touch "$BTM_SIGKILL_READY_FILE"\n'
            '      sleep 30\n'
            '      exit 99\n'
            '    fi\n'
            '  done\n'
            'fi\n'
            'exec "$REAL_GIT" "$@"\n',
            encoding="utf-8",
        )
        os.chmod(shim_git, 0o755)

        sigkill_combos: list[tuple[str, set[str], int]] = [
            ("sqlite-only", {"sqlite"}, 2),
            ("browser-only", {"browser"}, 2),
            ("uploads-only", {"uploads"}, 2),
            ("jobqueue-only", {"job_queue"}, 2),
            ("all-four", {"sqlite", "browser", "uploads", "job_queue"}, 5),
        ]
        for combo_name, enabled_domains, expected_artifacts in sigkill_combos:
            combo_dir = root / f"sigkill-{combo_name}"
            combo_dir.mkdir()
            combo_fx = seed_five_domain_project(combo_dir)
            combo_repo: Path = combo_fx["repo"]
            combo_state = combo_dir / "state"
            combo_locks = combo_dir / "locks"
            combo_locks.mkdir()
            combo_cfg_doc: dict[str, Any] = {
                "project_id": f"proj_sk_{combo_name.replace('-', '_')}",
                "workspace": {"repo_root": str(combo_repo)},
            }
            full_cfg = json.loads(combo_fx["cfg_file"].read_text(encoding="utf-8"))
            for dom in enabled_domains:
                combo_cfg_doc[dom] = full_cfg[dom]
            combo_cfg_path = combo_dir / "combo.project.json"
            combo_cfg_path.write_text(json.dumps(combo_cfg_doc), encoding="utf-8")
            combo_src_before = snapshot_files_sha256(combo_fx["source_files"])

            ready_file = combo_dir / "frozen.ready"
            kill_env = {
                **os.environ,
                "PATH": f"{shim_dir}:{os.environ.get('PATH', '')}",
                "BTM_LOCK_DIR": str(combo_locks),
                "BTM_SIGKILL_READY_FILE": str(ready_file),
            }
            proc_victim = subprocess.Popen(
                [
                    str(binary),
                    "save",
                    "mid-freeze-kill",
                    "--config",
                    str(combo_cfg_path),
                    "--state-root",
                    str(combo_state),
                    "--json",
                ],
                cwd=str(combo_dir),
                env=kill_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            deadline = time.monotonic() + 15.0
            while not ready_file.exists() and time.monotonic() < deadline:
                if proc_victim.poll() is not None:
                    out_b, err_b = proc_victim.communicate()
                    raise AssertionError(
                        f"sigkill-{combo_name}: bdev-tm exited early ({proc_victim.returncode}): "
                        f"stdout={out_b!r} stderr={err_b!r}"
                    )
                time.sleep(0.02)
            assert ready_file.exists(), f"sigkill-{combo_name}: bdev-tm did not reach post-freeze git call"

            # Confirm EVERY enabled participant is durably frozen on disk BEFORE sending SIGKILL!
            if "sqlite" in enabled_domains:
                sq_q = json.loads((combo_state / "quiescence" / "sqlite_part_sqlite.json").read_text(encoding="utf-8"))
                assert sq_q["recovery_state"]["frozen"] is True, f"{combo_name}: sqlite not frozen"
            if "browser" in enabled_domains:
                br_q = json.loads((combo_state / "quiescence" / "browser_part_browser.json").read_text(encoding="utf-8"))
                assert br_q["recovery_state"]["frozen"] is True, f"{combo_name}: browser not frozen"
            if "uploads" in enabled_domains:
                up_q_files = list((combo_state / "adapters" / "uploads" / "state").glob("*quiescence*.json"))
                assert up_q_files and any(
                    json.loads(p.read_text(encoding="utf-8"))["recovery_state"]["frozen"] is True for p in up_q_files
                ), f"{combo_name}: uploads not frozen"
            if "job_queue" in enabled_domains:
                jq_q_files = list((combo_state / "adapters" / "job_queue" / "state").glob("*quiescence*.json"))
                assert jq_q_files and any(
                    json.loads(p.read_text(encoding="utf-8"))["recovery_state"]["frozen"] is True for p in jq_q_files
                ), f"{combo_name}: job_queue not frozen"
            j_files = list((combo_state / "engine_journals").glob("*.json"))
            assert len(j_files) == 1 and json.loads(j_files[0].read_text(encoding="utf-8"))["phase"] == "frozen"

            # Send REAL OS SIGKILL (kill -9) to the entire session group (bdev-tm + shim)!
            os.killpg(proc_victim.pid, signal.SIGKILL)
            rc_killed = proc_victim.wait(timeout=10)
            assert rc_killed == -signal.SIGKILL, f"{combo_name}: expected -SIGKILL, got {rc_killed}"

            # VERY FIRST subsequent `bdev-tm save` MUST succeed with exit 0!
            recover_env = {**os.environ, "BTM_LOCK_DIR": str(combo_locks)}
            proc_rec = run_bdev(
                binary,
                [
                    "save",
                    "after-mid-freeze-sigkill",
                    "--config",
                    str(combo_cfg_path),
                    "--state-root",
                    str(combo_state),
                    "--json",
                ],
                combo_dir,
                env=recover_env,
                check_cwd_unchanged=False,
            )
            assert proc_rec.returncode == 0, (
                f"sigkill-{combo_name}: FIRST save after mid-freeze SIGKILL failed "
                f"(exit {proc_rec.returncode}): stdout={proc_rec.stdout!r} stderr={proc_rec.stderr!r}"
            )
            assert proc_rec.stderr == ""
            env_rec = assert_valid_json_envelope(proc_rec.stdout, root_schema, f"sigkill-recover-{combo_name}")
            assert env_rec["status"] == "ok" and env_rec["ok"] is True
            assert env_rec["data"]["scenario_version"] == 1
            assert env_rec["data"]["artifact_count"] == expected_artifacts
            assert env_rec["data"]["generation"] >= 3
            assert snapshot_files_sha256(combo_fx["source_files"]) == combo_src_before
            for clean_dir in (
                combo_state / "engine_journals",
                combo_state / "store" / "staging",
                combo_state / "store" / "quarantine",
                combo_state / "adapters" / "workspace" / "staging",
                combo_state / "adapters" / "sqlite" / "staging",
                combo_state / "adapters" / "uploads" / "staging",
                combo_state / "adapters" / "job_queue" / "staging",
                combo_state / "adapters" / "browser" / "staging",
                combo_state / "adapters" / "browser" / "source_mirrors",
            ):
                if clean_dir.exists():
                    assert list(clean_dir.iterdir()) == [], f"{combo_name}: leftovers in {clean_dir}"
            checks += 1

        # 7. Real end-to-end `bdev-tm restore` tests (Phase 5A-1b)
        restore_root = root / "restore-e2e"
        restore_root.mkdir()
        r_state = restore_root / "state"
        r_locks = restore_root / "locks"
        r_locks.mkdir()
        r_env = {**os.environ, "BTM_LOCK_DIR": str(r_locks)}
        rfx = seed_five_domain_project(restore_root)
        r_repo: Path = rfx["repo"]
        r_cfg: Path = rfx["cfg_file"]
        r_c1_oid: str = rfx["head_oid"]
        r_canaries: list[str] = rfx["canaries"]

        # Enhance config with expected_route + data_probes and create commit c2
        r_cfg_doc = json.loads(r_cfg.read_text(encoding="utf-8"))
        r_cfg_doc["expected_route"] = "/checkout"
        r_cfg_doc["data_probes"] = [
            {"probe_id": "p_cnt", "domain": "sqlite", "target": "SELECT COUNT(*) FROM orders", "expected": "2"},
            {"probe_id": "p_row1", "domain": "sqlite", "target": "row:orders:1", "expected": "open"},
        ]
        r_cfg.write_text(json.dumps(r_cfg_doc, indent=2), encoding="utf-8")
        (r_repo / "src" / "app.txt").write_text("v2-e2e-committed\n", encoding="utf-8")
        git_run(r_repo, "add", ".")
        git_run(r_repo, "commit", "-m", "v2 with probes")
        r_c2_oid = git_run(r_repo, "rev-parse", "HEAD")
        assert r_c2_oid != r_c1_oid

        # Dirty edit + staged file + allowlisted untracked file saved in cp1, then v2 in cp2
        (r_repo / "src" / "app.txt").write_text("v2-e2e-saved-dirty\n", encoding="utf-8")
        (r_repo / "staged.txt").write_text("staged-e2e\n", encoding="utf-8")
        git_run(r_repo, "add", "staged.txt")
        (r_repo / "allow_ok.txt").write_text("allowlisted-e2e\n", encoding="utf-8")

        proc_rs1 = run_bdev(
            binary,
            [
                "save",
                "checkout-flow",
                "--state-root",
                str(r_state),
                "--allow-untracked",
                "allow_ok.txt",
                "--json",
            ],
            r_repo,
            env=r_env,
            check_cwd_unchanged=False,
        )
        assert proc_rs1.returncode == 0, f"restore setup save v1 failed: {proc_rs1.stdout} {proc_rs1.stderr}"
        r_cp1 = assert_valid_json_envelope(proc_rs1.stdout, root_schema, "r-save-1")["correlation_ids"]["checkpoint_id"]

        (r_repo / "src" / "app.txt").write_text("v2-e2e-latest-dirty\n", encoding="utf-8")
        proc_rs2 = run_bdev(
            binary,
            [
                "save",
                "checkout-flow",
                "--state-root",
                str(r_state),
                "--allow-untracked",
                "allow_ok.txt",
                "--json",
            ],
            r_repo,
            env=r_env,
            check_cwd_unchanged=False,
        )
        assert proc_rs2.returncode == 0
        r_cp2 = assert_valid_json_envelope(proc_rs2.stdout, root_schema, "r-save-2")["correlation_ids"]["checkpoint_id"]
        checks += 1

        # 7a. --allow-migrations fails closed immediately with NOT_IMPLEMENTED exit 2 BEFORE creating dest!
        am_dest = restore_root / "never-allow-mig-dest"
        proc_am = run_bdev(
            binary,
            [
                "restore",
                "checkout-flow",
                "--allow-migrations",
                "--dest",
                str(am_dest),
                "--state-root",
                str(r_state),
                "--json",
            ],
            r_repo,
            env=r_env,
            check_cwd_unchanged=False,
        )
        assert proc_am.returncode == 2 and proc_am.stderr == ""
        env_am = assert_valid_json_envelope(proc_am.stdout, root_schema, "restore-allow-migrations")
        assert env_am["command"] == "restore" and env_am["status"] == "blocked" and env_am["ok"] is False
        assert env_am["errors"][0]["code"] == "NOT_IMPLEMENTED"
        assert "5A-1c" in env_am["errors"][0]["message"]
        assert not am_dest.exists()
        checks += 1

        # 7b. Mutate live working tree + live SQLite (same schema, extra row) + live uploads AFTER save
        (r_repo / "src" / "app.txt").write_text("v3-e2e-live-human-edit\n", encoding="utf-8")
        r_db = restore_root / "sqlite" / "app.sqlite"
        conn = sqlite3.connect(str(r_db))
        conn.execute("INSERT INTO orders VALUES (3, 'live_after_save', 777)")
        conn.commit()
        conn.close()
        (restore_root / "uploads" / "avatar.bin").write_bytes(b"\x99\x88")
        live_snap_before = snapshot_files_sha256(rfx["source_files"])

        # 7c. Default --current-code by scenario name (resolves latest cp2)
        proc_rcur = run_bdev(
            binary,
            ["restore", "checkout-flow", "--state-root", str(r_state), "--json"],
            r_repo,
            env=r_env,
            check_cwd_unchanged=False,
        )
        assert proc_rcur.returncode == 0, f"restore --current-code failed: {proc_rcur.stdout} {proc_rcur.stderr}"
        assert proc_rcur.stderr == ""
        env_rcur = assert_valid_json_envelope(proc_rcur.stdout, root_schema, "restore-current-code")
        assert env_rcur["command"] == "restore" and env_rcur["status"] == "ok" and env_rcur["ok"] is True
        assert env_rcur["correlation_ids"]["checkpoint_id"] == r_cp2
        fk_cur = env_rcur["correlation_ids"]["fork_id"]
        assert fk_cur.startswith("fk_")
        d_cur = env_rcur["data"]
        assert d_cur["code_mode"] == "current_code"
        assert d_cur["workspace_materialized"] is False
        assert d_cur["schema_verification"]["basis"] == "live_source"
        assert d_cur["schema_verification"]["status"] == "verified"
        assert len(d_cur["probe_results"]) == 2 and all(p["passed"] for p in d_cur["probe_results"])
        assert d_cur["browser_validation"]["verified"] is True
        assert (r_repo / "src" / "app.txt").read_text(encoding="utf-8") == "v3-e2e-live-human-edit\n"
        # Verify 0600 bindings.json + central registry + restored SQLite has 2 rows while live has 3!
        b_path = Path(d_cur["bindings_path"])
        assert b_path.is_file() and (os.lstat(b_path).st_mode & 0o777) == 0o600
        reg_path = r_state / "forks" / "registry" / f"{fk_cur}.json"
        assert reg_path.is_file() and json.loads(reg_path.read_text(encoding="utf-8"))["status"] == "active"
        conn_fk = sqlite3.connect(d_cur["bindings"]["sqlite_path"])
        assert conn_fk.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 2
        conn_fk.close()
        conn_live = sqlite3.connect(str(r_db))
        assert conn_live.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 3
        conn_live.close()
        assert snapshot_files_sha256(rfx["source_files"]) == live_snap_before
        for canary in r_canaries:
            assert canary not in proc_rcur.stdout and canary not in proc_rcur.stderr
            for p in Path(d_cur["dest_root"]).rglob("*"):
                if p.is_file():
                    assert canary.encode("utf-8") not in p.read_bytes()
        checks += 1

        # 7d. --original-code by exact cp1 ID with custom --dest (central registry STILL in state_root!)
        custom_orig_dest = restore_root / "custom-orig-fork"
        proc_rorig = run_bdev(
            binary,
            [
                "restore",
                r_cp1,
                "--original-code",
                "--dest",
                str(custom_orig_dest),
                "--state-root",
                str(r_state),
                "--json",
            ],
            r_repo,
            env=r_env,
            check_cwd_unchanged=False,
        )
        assert proc_rorig.returncode == 0, f"restore --original-code failed: {proc_rorig.stdout} {proc_rorig.stderr}"
        env_rorig = assert_valid_json_envelope(proc_rorig.stdout, root_schema, "restore-original-code")
        fk_orig = env_rorig["correlation_ids"]["fork_id"]
        d_orig = env_rorig["data"]
        assert d_orig["code_mode"] == "original_code" and d_orig["workspace_materialized"] is True
        assert d_orig["schema_verification"]["basis"] == "checkpoint"
        assert (custom_orig_dest / "workspace" / "src" / "app.txt").read_text(encoding="utf-8") == "v2-e2e-saved-dirty\n"
        assert (custom_orig_dest / "workspace" / "staged.txt").read_text(encoding="utf-8") == "staged-e2e\n"
        assert (custom_orig_dest / "workspace" / "allow_ok.txt").read_text(encoding="utf-8") == "allowlisted-e2e\n"
        assert (r_state / "forks" / "registry" / f"{fk_orig}.json").is_file()
        assert snapshot_files_sha256(rfx["source_files"]) == live_snap_before
        checks += 1

        # 7e. --revision <c1> with refs/replace AND core.sparseCheckout=true planted on source repo!
        git_run(r_repo, "replace", r_c1_oid, r_c2_oid)
        git_run(r_repo, "config", "core.sparseCheckout", "true")
        (r_repo / ".git" / "info").mkdir(parents=True, exist_ok=True)
        (r_repo / ".git" / "info" / "sparse-checkout").write_text("src/\n", encoding="utf-8")
        proc_rrev = run_bdev(
            binary,
            ["restore", r_cp1, "--revision", r_c1_oid, "--state-root", str(r_state), "--json"],
            r_repo,
            env=r_env,
            check_cwd_unchanged=False,
        )
        assert proc_rrev.returncode == 0, f"restore --revision failed: {proc_rrev.stdout} {proc_rrev.stderr}"
        env_rrev = assert_valid_json_envelope(proc_rrev.stdout, root_schema, "restore-revision")
        d_rev = env_rrev["data"]
        assert d_rev["code_mode"] == "revision" and d_rev["code_revision"] == r_c1_oid
        assert d_rev["schema_verification"]["basis"] == "declared_revision"
        rev_ws = Path(d_rev["bindings"]["workspace_path"])
        assert (rev_ws / "src" / "app.txt").read_text(encoding="utf-8") == "v1-e2e-committed\n"
        assert (rev_ws / "package-lock.json").is_file()
        assert snapshot_files_sha256(rfx["source_files"]) == live_snap_before
        checks += 1

        # 7f. --dest refusals (inside repo, overlapping uploads, symlink) -> exit 2, zero residue!
        sym_dest = restore_root / "sym-dest"
        sym_tgt = restore_root / "sym-target"
        sym_tgt.mkdir()
        os.symlink(sym_tgt, sym_dest)
        for d_lbl, bad_d in (
            ("dest-in-repo", r_repo / "nested_fork"),
            ("dest-uploads", restore_root / "uploads"),
            ("dest-symlink", sym_dest),
            ("dest-state-store", r_state / "store" / "bad"),
            ("dest-registry-upper", r_state / "forks" / "REGISTRY"),
        ):
            proc_bd = run_bdev(
                binary,
                [
                    "restore",
                    "checkout-flow",
                    "--dest",
                    str(bad_d),
                    "--state-root",
                    str(r_state),
                    "--json",
                ],
                r_repo,
                env=r_env,
                check_cwd_unchanged=False,
            )
            assert proc_bd.returncode == 2 and proc_bd.stderr == "", f"{d_lbl}: got {proc_bd.returncode}"
            env_bd = assert_valid_json_envelope(proc_bd.stdout, root_schema, d_lbl)
            assert env_bd["status"] == "error" and env_bd["ok"] is False
            checks += 1

        # 7f-2. Huge integer probe expectation (`99999999999999999999`) returns clean exit 2 JSON envelope (zero trap!)
        huge_cfg_path = restore_root / "huge-probe.project.json"
        huge_cfg_doc = {
            **r_cfg_doc,
            "workspace": {"repo_root": str(r_repo)},
            "lockfile_path": str(r_repo / "package-lock.json"),
            "data_probes": [
                {
                    "probe_id": "p_huge",
                    "domain": "sqlite",
                    "target": "SELECT COUNT(*) FROM orders",
                    "expected": "99999999999999999999",
                }
            ],
        }
        huge_cfg_path.write_text(json.dumps(huge_cfg_doc, indent=2), encoding="utf-8")
        proc_shuge = run_bdev(
            binary,
            [
                "save",
                "huge-probe-scen",
                "--config",
                str(huge_cfg_path),
                "--state-root",
                str(r_state),
                "--allow-untracked",
                "allow_ok.txt",
                "--json",
            ],
            restore_root,
            env=r_env,
            check_cwd_unchanged=False,
        )
        assert proc_shuge.returncode == 0, f"save-huge-probe failed: {proc_shuge.stdout} {proc_shuge.stderr}"
        huge_cp = assert_valid_json_envelope(proc_shuge.stdout, root_schema, "save-huge-probe")["correlation_ids"]["checkpoint_id"]
        huge_dest = restore_root / "huge-probe-dest"
        proc_rhuge = run_bdev(
            binary,
            [
                "restore",
                huge_cp,
                "--config",
                str(huge_cfg_path),
                "--state-root",
                str(r_state),
                "--dest",
                str(huge_dest),
                "--json",
            ],
            restore_root,
            env=r_env,
            check_cwd_unchanged=False,
        )
        assert proc_rhuge.returncode == 2 and proc_rhuge.stderr == "", (
            f"huge-probe expected exit 2 JSON, got rc={proc_rhuge.returncode} stdout={proc_rhuge.stdout!r} stderr={proc_rhuge.stderr!r}"
        )
        env_rhuge = assert_valid_json_envelope(proc_rhuge.stdout, root_schema, "restore-huge-probe")
        assert env_rhuge["errors"][0]["code"] == "PRECONDITION_FAILED"
        assert not huge_dest.exists()
        checks += 1

        # 7f-3. Non-ASCII UTF-8 paths (`café` NFC/NFD/CAFÉ + macOS `/.vol/<dev>/<ino>`) fail closed exit 2
        #       with valid JSON envelope (never rc 101 `utf8_boundary` trap, zero writes inside protected dirs!)
        utf8_parent = restore_root / "caf\u00e9"
        utf8_parent.mkdir()
        utf8_nfd_parent = restore_root / "cafe\u0301"
        utf8_upper_parent = restore_root / "CAF\u00c9"
        utf8_state = utf8_parent / "state"
        utf8_fx = seed_five_domain_project(utf8_parent)
        utf8_repo: Path = utf8_fx["repo"]
        utf8_uploads: Path = utf8_parent / "uploads"
        proc_u_save = run_bdev(
            binary,
            ["save", "utf8-e2e", "--state-root", str(utf8_state), "--json"],
            utf8_repo,
            env=r_env,
            check_cwd_unchanged=False,
        )
        assert proc_u_save.returncode == 0 and proc_u_save.stderr == "", (
            f"utf8 save failed: rc={proc_u_save.returncode} out={proc_u_save.stdout!r} err={proc_u_save.stderr!r}"
        )
        utf8_bad_dests: list[tuple[str, Path, Path]] = [
            ("utf8-nfc-in-repo", utf8_repo / "fl_nfc", utf8_repo / "fl_nfc"),
        ]
        nfc_stat = os.stat(utf8_parent)
        if utf8_nfd_parent.exists() and (os.stat(utf8_nfd_parent).st_dev, os.stat(utf8_nfd_parent).st_ino) == (nfc_stat.st_dev, nfc_stat.st_ino):
            utf8_bad_dests.extend(
                [
                    ("utf8-nfd-in-repo", utf8_nfd_parent / "repo" / "fl_nfd", utf8_repo / "fl_nfd"),
                    ("utf8-nfd-in-uploads", utf8_nfd_parent / "uploads" / "fl_nfd", utf8_uploads / "fl_nfd"),
                    (
                        "utf8-nfd-in-registry",
                        utf8_nfd_parent / "state" / "forks" / "registry" / "fl_nfd",
                        utf8_state / "forks" / "registry" / "fl_nfd",
                    ),
                ]
            )
        if utf8_upper_parent.exists() and (os.stat(utf8_upper_parent).st_dev, os.stat(utf8_upper_parent).st_ino) == (nfc_stat.st_dev, nfc_stat.st_ino):
            utf8_bad_dests.append(
                ("utf8-upper-in-repo", utf8_upper_parent / "repo" / "fl_up", utf8_repo / "fl_up")
            )
        u_repo_st = os.stat(utf8_repo)
        u_src_st = os.stat(utf8_repo / "src")
        vol_repo_path = Path(f"/.vol/{u_repo_st.st_dev}/{u_repo_st.st_ino}")
        if vol_repo_path.exists():
            utf8_bad_dests.extend(
                [
                    ("volfs-repo", vol_repo_path / "fl_vol", utf8_repo / "fl_vol"),
                    (
                        "volfs-repo-sub",
                        Path(f"/.vol/{u_src_st.st_dev}/{u_src_st.st_ino}") / "fl_vol_sub",
                        utf8_repo / "src" / "fl_vol_sub",
                    ),
                ]
            )
        for u_lbl, bad_u_dest, check_absent in utf8_bad_dests:
            proc_ub = run_bdev(
                binary,
                [
                    "restore",
                    "utf8-e2e",
                    "--dest",
                    str(bad_u_dest),
                    "--state-root",
                    str(utf8_state),
                    "--json",
                ],
                utf8_repo,
                env=r_env,
                check_cwd_unchanged=False,
            )
            assert proc_ub.returncode == 2 and proc_ub.stderr == "", (
                f"{u_lbl}: expected exit 2 JSON, got rc={proc_ub.returncode} out={proc_ub.stdout!r} err={proc_ub.stderr!r}"
            )
            env_ub = assert_valid_json_envelope(proc_ub.stdout, root_schema, u_lbl)
            assert env_ub["errors"][0]["code"] == "PRECONDITION_FAILED"
            assert not check_absent.exists(), f"{u_lbl}: unexpectedly wrote {check_absent}"
        checks += 1

        # 7f-4. CLI-level `RESTORE_FAILED` assertion (never `SAVE_FAILED`!) on read-only `--dest` parent
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            ro_parent = restore_root / "ro-dest-parent"
            ro_parent.mkdir()
            os.chmod(ro_parent, 0o555)
            try:
                proc_rf = run_bdev(
                    binary,
                    [
                        "restore",
                        "checkout-flow",
                        "--dest",
                        str(ro_parent / "blocked_fork"),
                        "--state-root",
                        str(r_state),
                        "--json",
                    ],
                    r_repo,
                    env=r_env,
                    check_cwd_unchanged=False,
                )
            finally:
                os.chmod(ro_parent, 0o755)
            assert proc_rf.returncode == 1 and proc_rf.stderr == "", (
                f"restore-failed expected exit 1 JSON, got rc={proc_rf.returncode} out={proc_rf.stdout!r} err={proc_rf.stderr!r}"
            )
            env_rf = assert_valid_json_envelope(proc_rf.stdout, root_schema, "restore-failed-readonly-dest")
            assert env_rf["status"] == "error" and env_rf["ok"] is False
            assert env_rf["errors"][0]["code"] == "RESTORE_FAILED", (
                f"expected RESTORE_FAILED, got {env_rf['errors']}"
            )
            assert list((r_state / "engine_journals").iterdir()) == []
            checks += 1

        # 7g. Schema drift refusal (ALTER TABLE on live SQLite -> --current-code fails exit 2 SCHEMA_DRIFT,
        #     zero leftover fork dir created!)
        forks_before_drift = sorted(p.name for p in (r_state / "forks").iterdir())
        conn_dr = sqlite3.connect(str(r_db))
        conn_dr.execute("ALTER TABLE orders ADD COLUMN notes TEXT")
        conn_dr.commit()
        conn_dr.close()
        proc_drift = run_bdev(
            binary,
            ["restore", "checkout-flow", "--current-code", "--state-root", str(r_state), "--json"],
            r_repo,
            env=r_env,
            check_cwd_unchanged=False,
        )
        assert proc_drift.returncode == 2 and proc_drift.stderr == ""
        env_drift = assert_valid_json_envelope(proc_drift.stdout, root_schema, "restore-schema-drift")
        assert env_drift["errors"][0]["code"] == "SCHEMA_DRIFT"
        assert sorted(p.name for p in (r_state / "forks").iterdir()) == forks_before_drift
        checks += 1

        # 7h. REAL OS SIGKILL mid-restore recovery against compiled `./bdev-tm restore --original-code`!
        r_shim_dir = root / "git-restore-sigkill-shim"
        r_shim_dir.mkdir()
        r_shim_git = r_shim_dir / "git"
        r_shim_git.write_text(
            "#!/bin/sh\n"
            f'REAL_GIT="{real_git}"\n'
            'if [ -n "$BTM_RESTORE_SIGKILL_READY" ]; then\n'
            '  saw_wt=0\n'
            '  saw_add=0\n'
            '  for arg in "$@"; do\n'
            '    if [ "$arg" = "worktree" ]; then saw_wt=1; fi\n'
            '    if [ "$arg" = "add" ]; then saw_add=1; fi\n'
            '  done\n'
            '  if [ "$saw_wt" -eq 1 ] && [ "$saw_add" -eq 1 ]; then\n'
            '    "$REAL_GIT" "$@"\n'
            '    rc=$?\n'
            '    touch "$BTM_RESTORE_SIGKILL_READY"\n'
            '    sleep 30\n'
            '    exit $rc\n'
            '  fi\n'
            'fi\n'
            'exec "$REAL_GIT" "$@"\n',
            encoding="utf-8",
        )
        os.chmod(r_shim_git, 0o755)

        sk_ready = restore_root / "restore-sigkill.ready"
        sk_dest = restore_root / "sigkill-mid-restore-fork"
        wt_count_before = len(
            [l for l in git_run(r_repo, "worktree", "list", "--porcelain").splitlines() if l.startswith("worktree ")]
        )
        sk_env = {
            **os.environ,
            "PATH": f"{r_shim_dir}:{os.environ.get('PATH', '')}",
            "BTM_LOCK_DIR": str(r_locks),
            "BTM_RESTORE_SIGKILL_READY": str(sk_ready),
        }
        proc_rkill = subprocess.Popen(
            [
                str(binary),
                "restore",
                r_cp1,
                "--original-code",
                "--dest",
                str(sk_dest),
                "--state-root",
                str(r_state),
                "--json",
            ],
            cwd=str(r_repo),
            env=sk_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        deadline = time.monotonic() + 15.0
        while not sk_ready.exists() and time.monotonic() < deadline:
            if proc_rkill.poll() is not None:
                out_b, err_b = proc_rkill.communicate()
                raise AssertionError(
                    f"mid-restore SIGKILL victim exited early ({proc_rkill.returncode}): "
                    f"stdout={out_b!r} stderr={err_b!r}"
                )
            time.sleep(0.02)
        assert sk_ready.exists(), "mid-restore SIGKILL victim did not reach worktree add"
        assert sk_dest.exists(), "mid-restore SIGKILL victim did not materialize partial fork dir"
        j_restore = list((r_state / "engine_journals").glob("op_restore_*.json"))
        assert len(j_restore) == 1, f"expected 1 restore journal before SIGKILL, got {j_restore}"

        os.killpg(proc_rkill.pid, signal.SIGKILL)
        assert proc_rkill.wait(timeout=10) == -signal.SIGKILL

        # VERY NEXT `bdev-tm restore --original-code` MUST recover cleanly, delete sk_dest & orphaned worktree,
        # and preserve all previously committed Active forks & live sources!
        proc_rrec = run_bdev(
            binary,
            ["restore", r_cp1, "--original-code", "--state-root", str(r_state), "--json"],
            r_repo,
            env=r_env,
            check_cwd_unchanged=False,
        )
        assert proc_rrec.returncode == 0, (
            f"restore after mid-restore SIGKILL failed ({proc_rrec.returncode}): "
            f"stdout={proc_rrec.stdout!r} stderr={proc_rrec.stderr!r}"
        )
        assert proc_rrec.stderr == ""
        env_rrec = assert_valid_json_envelope(proc_rrec.stdout, root_schema, "restore-after-sigkill")
        assert env_rrec["status"] == "ok" and env_rrec["ok"] is True
        assert not sk_dest.exists(), "mid-restore SIGKILL orphan dest_root was not cleaned up!"
        assert list((r_state / "engine_journals").iterdir()) == []
        # Active forks from 7c, 7d, 7e still exist untouched!
        assert custom_orig_dest.is_dir() and (custom_orig_dest / "bindings.json").is_file()
        wt_count_after = len(
            [l for l in git_run(r_repo, "worktree", "list", "--porcelain").splitlines() if l.startswith("worktree ")]
        )
        # Exactly +1 new worktree from proc_rrec (zero orphaned worktree from proc_rkill)!
        assert wt_count_after == wt_count_before + 1, f"worktrees: before={wt_count_before} after={wt_count_after}"
        assert (r_repo / "src" / "app.txt").read_text(encoding="utf-8") == "v3-e2e-live-human-edit\n"
        checks += 1

        assert sentinel.read_text(encoding="utf-8") == "unchanged\n"

    print(
        f"OK: {checks} end-to-end CLI subprocess checks passed "
        "(including multi-domain save/restore, Git GC pin, refs/replace, sparse-checkout, and mid-op SIGKILL recovery)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
