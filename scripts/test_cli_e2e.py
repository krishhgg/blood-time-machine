#!/usr/bin/env python3
"""End-to-end subprocess integration tests for the compiled bdev-tm binary.

Verifies real stdout, stderr, exit codes, JSON schema conformance, malformed
flags (including control characters and ANSI escapes), explicit non-mutating
refusals, and absence of filesystem mutations.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import validate_contracts  # noqa: E402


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


def snapshot_dir(directory: Path) -> list[tuple[str, int]]:
    entries: list[tuple[str, int]] = []
    for p in sorted(directory.rglob("*")):
        rel = p.relative_to(directory).as_posix()
        size = p.stat().st_size if p.is_file() else -1
        entries.append((rel, size))
    return entries


def run_bdev(binary: Path, args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    before = snapshot_dir(cwd)
    proc = subprocess.run(
        [str(binary), *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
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
        validate_contracts.NonStandardJsonConstantError,
    ) as exc:
        raise AssertionError(f"{label}: stdout is not valid strict JSON ({exc}): {raw!r}") from exc
    errs = validate_contracts.validate_target(parsed, "Envelope", root_schema)
    if errs:
        raise AssertionError(f"{label}: envelope failed schema validation: {errs}\nraw={raw}")
    return parsed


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
        workdir = Path(tmp)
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
        for args in ([], ["--help"], ["-h"], ["help"], ["save", "--help"]):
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
            checks += 1

        # 3. Every unimplemented planned command refuses cleanly without mutating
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

        assert sentinel.read_text(encoding="utf-8") == "unchanged\n"

    print(f"OK: {checks} end-to-end CLI subprocess checks passed with zero filesystem mutations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
