#!/usr/bin/env python3
"""Formal verification runner for Blood Time Machine safety state machines.

Runs the pinned Blood `pkg/verify` formal suites with verdict caching disabled,
verifies zero skipped or refused tests, parses explicit `*_verdict=Proved`
fields and complete-alphabet coverage metrics, and fails closed if any proof
returns `Bounded`, `Sampled`, `Unknown`, or `Violated`, or if any mutant gate
or exact oracle check is missing or degraded.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[4]

FORMAL_TEST_FILES = [
    "pkg/core/src/checkpoint_sm_verify_tests.blood",
    "pkg/core/src/fork_verify_sm_verify_tests.blood",
    "pkg/core/src/workspace_mutation_sm_verify_tests.blood",
]

EXPECTED_TEST_COUNT = 7
EXPECTED_MUTANTS = {
    "checkpoint_sm": 12,
    "fork_verify_sm": 17,
    "workspace_mutation_sm": 26,
}
EXPECTED_EVENTS = {
    "checkpoint_sm": 28,
    "fork_verify_sm": 44,
    "workspace_mutation_sm": 30,
}
REQUIRED_VERDICT_FIELDS = {
    "checkpoint_sm": ("explore_verdict", "liveness_verdict", "refine_verdict"),
    "fork_verify_sm": (
        "explore_verdict",
        "liveness_verdict",
        "refine_verdict",
        "binding_explore_verdict",
        "binding_refine_verdict",
    ),
    "workspace_mutation_sm": (
        "explore_verdict",
        "liveness_verdict",
        "refine_verdict",
        "untouched_explore_verdict",
        "untouched_liveness_verdict",
    ),
}
EXPECTED_TRUTH_TABLE_COMBINATIONS = 8192

SUMMARY_RE = re.compile(
    r"^ok\s+listed=(\d+)\s+picked=(\d+)\s+executed=(\d+)\s+passed=(\d+)\s+failed=(\d+)\s+skipped=(\d+)\s+refused=(\d+)"
)
METRIC_RE = re.compile(r"FORMAL_METRIC\s+(.+)$")
MUTANT_RE = re.compile(r"FORMAL_MUTANTS\s+(.+)$")
TRUTH_RE = re.compile(r"FORMAL_TRUTH_TABLE\s+(.+)$")

FORBIDDEN_VERDICT_PATTERNS = [
    ("non_proved_bounded", re.compile(r"(?:\bgot bounded\b|_verdict=Bounded\b)", re.IGNORECASE)),
    ("non_proved_sampled", re.compile(r"(?:\bgot sampled\b|_verdict=Sampled\b)", re.IGNORECASE)),
    ("non_proved_unknown", re.compile(r"(?:\bgot unknown\b|_verdict=Unknown\b)", re.IGNORECASE)),
    ("non_proved_violated", re.compile(r"(?:\bgot violated\b|_verdict=Violated\b)", re.IGNORECASE)),
    ("mutant_survived", re.compile(r"\bSURVIVED\b")),
    ("mutant_wrong_failure", re.compile(r"\bWRONG_FAILURE\b")),
]


def _parse_kv(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for token in raw.strip().split():
        if "=" in token:
            k, v = token.split("=", 1)
            out[k] = v
    return out


def _resolve_blood_bin() -> str:
    env_path = os.environ.get("PATH", "")
    home_blood = Path.home() / ".blood" / "bin" / "blood"
    for directory in env_path.split(os.pathsep):
        if not directory:
            continue
        cand = Path(directory) / "blood"
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    if home_blood.is_file() and os.access(home_blood, os.X_OK):
        return str(home_blood)
    return "blood"


def run_formal_suite(repo_root: Path) -> tuple[int, dict[str, object], str]:
    blood_bin = _resolve_blood_bin()
    missing_files = [rel for rel in FORMAL_TEST_FILES if not (repo_root / rel).is_file()]
    if missing_files:
        return (
            1,
            {"ok": False, "error": f"missing formal test file(s): {', '.join(missing_files)}"},
            "",
        )

    env = dict(os.environ)
    env["BLOOD_NO_VERDICT_CACHE"] = "1"
    cmd = [blood_bin, "test", "--show-output", *FORMAL_TEST_FILES]
    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
    )
    combined = proc.stdout + ("\n" + proc.stderr if proc.stderr else "")

    errors: list[str] = []
    if proc.returncode != 0:
        errors.append(f"blood test exited with code {proc.returncode}")

    for label, pattern in FORBIDDEN_VERDICT_PATTERNS:
        if pattern.search(combined):
            errors.append(f"detected forbidden non-proved output ({label})")

    summary_counts: dict[str, int] | None = None
    metrics: dict[str, dict[str, str]] = {}
    mutants: dict[str, int] = {}
    truth_table: dict[str, str] | None = None

    for line in combined.splitlines():
        stripped = line.strip()
        m_sum = SUMMARY_RE.match(stripped)
        if m_sum:
            summary_counts = {
                "listed": int(m_sum.group(1)),
                "picked": int(m_sum.group(2)),
                "executed": int(m_sum.group(3)),
                "passed": int(m_sum.group(4)),
                "failed": int(m_sum.group(5)),
                "skipped": int(m_sum.group(6)),
                "refused": int(m_sum.group(7)),
            }
            continue
        m_met = METRIC_RE.search(stripped)
        if m_met:
            kv = _parse_kv(m_met.group(1))
            model_name = kv.get("model")
            if model_name:
                metrics[model_name] = kv
            continue
        m_mut = MUTANT_RE.search(stripped)
        if m_mut:
            kv = _parse_kv(m_mut.group(1))
            model_name = kv.get("model")
            if model_name and "caught" in kv:
                mutants[model_name] = int(kv["caught"])
            continue
        m_truth = TRUTH_RE.search(stripped)
        if m_truth:
            truth_table = _parse_kv(m_truth.group(1))

    if summary_counts is None:
        errors.append("missing `ok listed=... picked=...` summary line from blood test output")
    else:
        if summary_counts["picked"] < EXPECTED_TEST_COUNT:
            errors.append(
                f"expected at least {EXPECTED_TEST_COUNT} picked formal tests, got {summary_counts['picked']}"
            )
        if summary_counts["executed"] != summary_counts["picked"]:
            errors.append(
                f"uncached run required executed == picked, got executed={summary_counts['executed']} picked={summary_counts['picked']}"
            )
        if summary_counts["passed"] != summary_counts["executed"]:
            errors.append(
                f"not all executed formal tests passed: passed={summary_counts['passed']} executed={summary_counts['executed']}"
            )
        if summary_counts["failed"] != 0:
            errors.append(f"expected 0 failed tests, got {summary_counts['failed']}")
        if summary_counts["skipped"] != 0:
            errors.append(f"expected 0 skipped tests, got {summary_counts['skipped']}")
        if summary_counts["refused"] != 0:
            errors.append(f"expected 0 refused tests, got {summary_counts['refused']}")

    for model_name, min_mutants in EXPECTED_MUTANTS.items():
        if model_name not in metrics:
            errors.append(f"missing FORMAL_METRIC output for model '{model_name}'")
        else:
            m = metrics[model_name]
            for vfield in REQUIRED_VERDICT_FIELDS[model_name]:
                got_v = m.get(vfield)
                if got_v != "Proved":
                    errors.append(
                        f"model '{model_name}' field '{vfield}' must be 'Proved', got {got_v!r}"
                    )
            exp_states = int(m.get("explore_states", "0"))
            ref_states = int(m.get("refine_states", "0"))
            fair_viol = int(m.get("liveness_fair", "1"))
            events_offered = int(m.get("events_offered", "0"))
            checked_pairs = int(m.get("checked_state_events", "0"))
            if exp_states <= 0 or ref_states < exp_states:
                errors.append(
                    f"model '{model_name}' invalid state coverage: explore_states={exp_states}, refine_states={ref_states}"
                )
            if fair_viol != 0:
                errors.append(
                    f"model '{model_name}' reported non-zero violating fair cycles: liveness_fair={fair_viol}"
                )
            min_events = EXPECTED_EVENTS[model_name]
            if events_offered < min_events:
                errors.append(
                    f"model '{model_name}' offered {events_offered} production events, expected at least {min_events}"
                )
            if checked_pairs < exp_states:
                errors.append(
                    f"model '{model_name}' checked_state_events={checked_pairs} is below explore_states={exp_states}"
                )
        got_mut = mutants.get(model_name)
        if got_mut is None:
            errors.append(f"missing FORMAL_MUTANTS output for model '{model_name}'")
        elif got_mut < min_mutants:
            errors.append(
                f"model '{model_name}' caught {got_mut} mutants, expected at least {min_mutants}"
            )

    if truth_table is None:
        errors.append("missing FORMAL_TRUTH_TABLE output for fork_verify_sm")
    else:
        combos = int(truth_table.get("combinations", "0"))
        pass_cnt = int(truth_table.get("pass", "0"))
        if combos != EXPECTED_TRUTH_TABLE_COMBINATIONS or pass_cnt != 1:
            errors.append(
                f"unexpected classify_verdict truth-table result: combinations={combos}, pass={pass_cnt}"
            )

    report: dict[str, object] = {
        "ok": len(errors) == 0,
        "test_files": FORMAL_TEST_FILES,
        "summary": summary_counts,
        "models": metrics,
        "mutants_caught": mutants,
        "total_mutants_caught": sum(mutants.values()),
        "truth_table": truth_table,
        "errors": errors,
    }
    return (0 if not errors else 1), report, combined


def _print_human(report: dict[str, object]) -> None:
    models = report.get("models", {})
    mutants = report.get("mutants_caught", {})
    summary = report.get("summary")
    truth = report.get("truth_table")

    if isinstance(models, dict):
        for name in ("checkpoint_sm", "fork_verify_sm", "workspace_mutation_sm"):
            m = models.get(name)
            if not isinstance(m, dict):
                continue
            caught = mutants.get(name, 0) if isinstance(mutants, dict) else 0
            line = (
                f"  - {name}: explore={m.get('explore_verdict')} liveness={m.get('liveness_verdict')} "
                f"refine={m.get('refine_verdict')} | states={m.get('explore_states')} "
                f"edges={m.get('explore_edges')} depth={m.get('explore_depth')} "
                f"sccs={m.get('liveness_sccs')} fair_viol={m.get('liveness_fair')} "
                f"events={m.get('events_offered')} checked_pairs={m.get('checked_state_events')} "
                f"mutants_caught={caught} fairness={m.get('fairness')}"
            )
            if "binding_states" in m:
                line += (
                    f" 4field_binding=({m.get('binding_explore_verdict')}/{m.get('binding_refine_verdict')}, "
                    f"states={m.get('binding_states')}, edges={m.get('binding_edges')}, depth={m.get('binding_depth')})"
                )
            if "untouched_states" in m:
                line += (
                    f" untouched_exact=({m.get('untouched_explore_verdict')}/{m.get('untouched_liveness_verdict')}, "
                    f"states={m.get('untouched_states')}, edges={m.get('untouched_edges')}, "
                    f"depth={m.get('untouched_depth')}, sccs={m.get('untouched_sccs')})"
                )
            print(line)

    if isinstance(truth, dict):
        print(
            "  - classify_verdict exact oracle: "
            f"{truth.get('combinations')}/{EXPECTED_TRUTH_TABLE_COMBINATIONS} checked "
            f"(pass={truth.get('pass')}, regression={truth.get('regression')}, "
            f"existing_failure={truth.get('existing_failure')}, unstable={truth.get('unstable')}, "
            f"setup_failed={truth.get('setup_failed')}, obsolete={truth.get('obsolete')})"
        )

    if isinstance(summary, dict):
        print(
            "OK: formal verification proved "
            f"({summary['passed']}/{summary['executed']} tests passed, "
            f"{summary['skipped']} skipped, {summary['refused']} refused, "
            f"{report.get('total_mutants_caught', 0)} named mutants caught)"
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run exhaustive pkg/verify formal proofs for Blood Time Machine."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON summary to stdout.",
    )
    parser.add_argument(
        "--repo-root",
        default=str(REPO_ROOT),
        help="Optional override for repository root (used by disposable scratch break-tests).",
    )
    args = parser.parse_args()

    rc, report, raw_output = run_formal_suite(Path(args.repo_root).resolve())
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    elif rc == 0:
        _print_human(report)
    else:
        for err in report.get("errors", []):
            print(f"FAIL: {err}", file=sys.stderr)
        if raw_output.strip():
            print("--- blood test output ---", file=sys.stderr)
            print(raw_output.rstrip(), file=sys.stderr)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
