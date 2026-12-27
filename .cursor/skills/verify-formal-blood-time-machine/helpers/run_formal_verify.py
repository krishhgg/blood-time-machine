#!/usr/bin/env python3
"""Formal verification runner for Blood Time Machine safety state machines.

Runs the pinned Blood `pkg/verify` formal suites with verdict caching disabled,
verifies zero skipped or refused tests, enforces explicit `*_verdict=Proved` on
every proof field, enforces exact complete-alphabet pair equality
(`checked_state_events == explore_states * expected_events`) and non-regressing
state/edge floors across every declared suite, and provides `--self-test` to
prove fail-closed rejection of non-Proved verdicts and incomplete coverage.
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
    "checkpoint_sm": 13,
    "fork_verify_sm": 20,
    "workspace_mutation_sm": 33,
}
EXPECTED_EVENTS = {
    "checkpoint_sm": 28,
    "fork_verify_sm": 44,
    "workspace_mutation_sm": 30,
}
EXPECTED_BINDING_EVENTS = 12

# Non-regressing state/edge coverage floors anchored to the verified bounds
# (CP_CRASH_BUDGET = 2, full 44-event Fork lifecycle + 12-event 4-field binding,
# full 30-event Workspace mutation + untouched exact-rollback sub-model).
MIN_FLOORS = {
    "checkpoint_sm": {"explore_states": 5257, "explore_edges": 147196},
    "fork_verify_sm": {
        "explore_states": 7130,
        "explore_edges": 313720,
        "binding_states": 1824,
        "binding_edges": 21888,
    },
    "workspace_mutation_sm": {
        "explore_states": 5936,
        "explore_edges": 178080,
        "untouched_states": 1856,
        "untouched_edges": 50112,
    },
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


def _require_int(
    metrics: dict[str, str],
    model_name: str,
    key: str,
    errors: list[str],
) -> int | None:
    raw = metrics.get(key)
    if raw is None or raw == "":
        errors.append(f"model '{model_name}' missing required metric key '{key}'")
        return None
    try:
        return int(raw)
    except ValueError:
        errors.append(f"model '{model_name}' metric key '{key}' is not an integer: {raw!r}")
        return None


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


def validate_blood_output(returncode: int, combined: str) -> tuple[int, dict[str, object]]:
    """Pure fail-closed validator over `blood test --show-output` transcripts."""
    errors: list[str] = []
    if returncode != 0:
        errors.append(f"blood test exited with code {returncode}")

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
            exp_states = _require_int(m, model_name, "explore_states", errors)
            exp_edges = _require_int(m, model_name, "explore_edges", errors)
            ref_states = _require_int(m, model_name, "refine_states", errors)
            ref_edges = _require_int(m, model_name, "refine_edges", errors)
            fair_viol = _require_int(m, model_name, "liveness_fair", errors)
            events_offered = _require_int(m, model_name, "events_offered", errors)
            checked_pairs = _require_int(m, model_name, "checked_state_events", errors)

            floors = MIN_FLOORS[model_name]
            if exp_states is not None and exp_states < floors["explore_states"]:
                errors.append(
                    f"model '{model_name}' explore_states={exp_states} regressed below floor {floors['explore_states']}"
                )
            if exp_edges is not None and exp_edges < floors["explore_edges"]:
                errors.append(
                    f"model '{model_name}' explore_edges={exp_edges} regressed below floor {floors['explore_edges']}"
                )
            if ref_states is not None and exp_states is not None and ref_states < exp_states:
                errors.append(
                    f"model '{model_name}' invalid refinement coverage: refine_states={ref_states} < explore_states={exp_states}"
                )
            if ref_edges is not None:
                if ref_edges <= 0:
                    errors.append(
                        f"model '{model_name}' invalid refinement edges: refine_edges={ref_edges} must be > 0"
                    )
                elif exp_edges is not None and ref_edges < exp_edges:
                    errors.append(
                        f"model '{model_name}' invalid refinement coverage: refine_edges={ref_edges} < explore_edges={exp_edges}"
                    )
            if fair_viol is not None and fair_viol != 0:
                errors.append(
                    f"model '{model_name}' reported non-zero violating fair cycles: liveness_fair={fair_viol}"
                )

            expected_events = EXPECTED_EVENTS[model_name]
            if events_offered is not None and events_offered != expected_events:
                errors.append(
                    f"model '{model_name}' events_offered={events_offered}, expected exact {expected_events}"
                )
            if checked_pairs is not None and exp_states is not None:
                expected_pairs = exp_states * expected_events
                if checked_pairs <= 0 or checked_pairs != expected_pairs:
                    errors.append(
                        f"model '{model_name}' checked_state_events={checked_pairs} != explore_states({exp_states}) * expected_events({expected_events}) = {expected_pairs}"
                    )

            if model_name == "fork_verify_sm":
                b_states = _require_int(m, model_name, "binding_states", errors)
                b_edges = _require_int(m, model_name, "binding_edges", errors)
                b_ref_states = _require_int(m, model_name, "binding_refine_states", errors)
                b_ref_edges = _require_int(m, model_name, "binding_refine_edges", errors)
                b_events = _require_int(m, model_name, "binding_events_offered", errors)
                b_pairs = _require_int(m, model_name, "binding_checked_state_events", errors)
                if b_states is not None and b_states < floors["binding_states"]:
                    errors.append(
                        f"model '{model_name}' binding_states={b_states} regressed below floor {floors['binding_states']}"
                    )
                if b_edges is not None and b_edges < floors["binding_edges"]:
                    errors.append(
                        f"model '{model_name}' binding_edges={b_edges} regressed below floor {floors['binding_edges']}"
                    )
                if b_ref_states is not None and b_states is not None and b_ref_states < b_states:
                    errors.append(
                        f"model '{model_name}' invalid binding refinement coverage: binding_refine_states={b_ref_states} < binding_states={b_states}"
                    )
                if b_ref_edges is not None:
                    if b_ref_edges <= 0:
                        errors.append(
                            f"model '{model_name}' invalid binding refinement edges: binding_refine_edges={b_ref_edges} must be > 0"
                        )
                    elif b_edges is not None and b_ref_edges < b_edges:
                        errors.append(
                            f"model '{model_name}' invalid binding refinement coverage: binding_refine_edges={b_ref_edges} < binding_edges={b_edges}"
                        )
                if b_events is not None and b_events != EXPECTED_BINDING_EVENTS:
                    errors.append(
                        f"model '{model_name}' binding_events_offered={b_events}, expected exact {EXPECTED_BINDING_EVENTS}"
                    )
                if b_pairs is not None and b_states is not None and (
                    b_pairs <= 0 or b_pairs != b_states * EXPECTED_BINDING_EVENTS
                ):
                    errors.append(
                        f"model '{model_name}' binding_checked_state_events={b_pairs} != binding_states({b_states}) * {EXPECTED_BINDING_EVENTS}"
                    )

            if model_name == "workspace_mutation_sm":
                u_states = _require_int(m, model_name, "untouched_states", errors)
                u_edges = _require_int(m, model_name, "untouched_edges", errors)
                u_fair = _require_int(m, model_name, "untouched_fair", errors)
                if u_states is not None and u_states < floors["untouched_states"]:
                    errors.append(
                        f"model '{model_name}' untouched_states={u_states} regressed below floor {floors['untouched_states']}"
                    )
                if u_edges is not None and u_edges < floors["untouched_edges"]:
                    errors.append(
                        f"model '{model_name}' untouched_edges={u_edges} regressed below floor {floors['untouched_edges']}"
                    )
                if u_fair is not None and u_fair != 0:
                    errors.append(
                        f"model '{model_name}' untouched_fair={u_fair}, expected 0"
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
    return (0 if not errors else 1), report


def run_formal_suite(repo_root: Path) -> tuple[int, dict[str, object], str]:
    blood_bin = _resolve_blood_bin()
    missing_files = [rel for rel in FORMAL_TEST_FILES if not (repo_root / rel).is_file()]
    if missing_files:
        return (
            1,
            {"ok": False, "errors": [f"missing formal test file(s): {', '.join(missing_files)}"]},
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
    rc, report = validate_blood_output(proc.returncode, combined)
    return rc, report, combined


def _valid_sample_transcript() -> str:
    return "\n".join(
        [
            "FORMAL_METRIC model=checkpoint_sm explore_verdict=Proved liveness_verdict=Proved refine_verdict=Proved explore_states=5257 explore_edges=147196 explore_depth=16 liveness_sccs=447 liveness_fair=0 refine_states=5257 refine_edges=147196 refine_depth=15 events_offered=28 checked_state_events=147196 fairness=Weak(Reconcile),Weak(CleanupStaging)",
            "FORMAL_MUTANTS model=checkpoint_sm caught=13",
            "FORMAL_METRIC model=fork_verify_sm explore_verdict=Proved liveness_verdict=Proved refine_verdict=Proved binding_explore_verdict=Proved binding_refine_verdict=Proved explore_states=7130 explore_edges=313720 explore_depth=22 liveness_sccs=300 liveness_fair=0 refine_states=7130 refine_edges=313720 refine_depth=21 binding_states=1824 binding_edges=21888 binding_depth=11 binding_refine_states=1824 binding_refine_edges=21888 events_offered=44 checked_state_events=313720 binding_events_offered=12 binding_checked_state_events=21888 fairness=Weak(CleanupA),Weak(CleanupB),Weak(ReleaseHost),Strong(AdmitA),Strong(AdmitB)",
            "FORMAL_TRUTH_TABLE model=fork_verify_sm combinations=8192 pass=1 regression=3 existing_failure=4 unstable=32 setup_failed=216 obsolete=7936",
            "FORMAL_MUTANTS model=fork_verify_sm caught=20",
            "FORMAL_METRIC model=workspace_mutation_sm explore_verdict=Proved liveness_verdict=Proved refine_verdict=Proved untouched_explore_verdict=Proved untouched_liveness_verdict=Proved explore_states=5936 explore_edges=178080 explore_depth=16 liveness_sccs=2072 liveness_fair=0 untouched_states=1856 untouched_edges=50112 untouched_depth=9 untouched_sccs=4 untouched_fair=0 refine_states=5936 refine_edges=178080 refine_depth=15 events_offered=30 checked_state_events=178080 fairness=Weak(Recover)",
            "FORMAL_MUTANTS model=workspace_mutation_sm caught=33",
            "ok listed=0 picked=7 executed=7 passed=7 failed=0 skipped=0 refused=0",
        ]
    )


def run_self_test() -> int:
    """Proves fail-closed rejection of non-Proved verdicts, partial alphabets, and floor regressions."""
    base = _valid_sample_transcript()
    rc_ok, rep_ok = validate_blood_output(0, base)
    if rc_ok != 0:
        print(f"FAIL: self-test valid control rejected: {rep_ok['errors']}", file=sys.stderr)
        return 1

    negative_cases: list[tuple[str, str, str]] = [
        (
            "reject_missing_verdict",
            base.replace("explore_verdict=Proved ", "", 1),
            "must be 'Proved'",
        ),
        (
            "reject_bounded_verdict",
            base.replace("explore_verdict=Proved", "explore_verdict=Bounded", 1),
            "non_proved_bounded",
        ),
        (
            "reject_unknown_verdict",
            base.replace("liveness_verdict=Proved", "liveness_verdict=Unknown", 1),
            "non_proved_unknown",
        ),
        (
            "reject_violated_verdict",
            base.replace("refine_verdict=Proved", "refine_verdict=Violated", 1),
            "non_proved_violated",
        ),
        (
            "reject_sampled_binding_verdict",
            base.replace("binding_refine_verdict=Proved", "binding_refine_verdict=Sampled", 1),
            "non_proved_sampled",
        ),
        (
            "reject_survived_mutant",
            base + "\nSURVIVED fake_mutant survived",
            "mutant_survived",
        ),
        (
            "reject_skipped_test",
            base.replace("skipped=0", "skipped=1"),
            "expected 0 skipped tests",
        ),
        (
            "reject_partial_fork_alphabet_pairs",
            base.replace("checked_state_events=313720", "checked_state_events=292330"),
            "checked_state_events=292330 !=",
        ),
        (
            "reject_partial_binding_alphabet_pairs",
            base.replace("binding_checked_state_events=21888", "binding_checked_state_events=18240"),
            "binding_checked_state_events=18240 !=",
        ),
        (
            "reject_checkpoint_state_floor_regression",
            base.replace("explore_states=5257 explore_edges=147196", "explore_states=3301 explore_edges=92428")
            .replace("refine_states=5257 refine_edges=147196", "refine_states=3301 refine_edges=92428")
            .replace("checked_state_events=147196", "checked_state_events=92428"),
            "regressed below floor 5257",
        ),
        (
            "reject_missing_refine_edges",
            base.replace("refine_edges=147196 ", "", 1),
            "missing required metric key 'refine_edges'",
        ),
        (
            "reject_zero_refine_edges",
            base.replace("refine_edges=147196", "refine_edges=0", 1),
            "refine_edges=0 must be > 0",
        ),
    ]

    for case_name, sample, expected_substr in negative_cases:
        rc, rep = validate_blood_output(0, sample)
        errs = [str(e) for e in rep.get("errors", [])] if isinstance(rep.get("errors"), list) else []
        if rc == 0:
            print(f"FAIL: self-test '{case_name}' unexpectedly passed", file=sys.stderr)
            return 1
        if not any(expected_substr in err for err in errs):
            print(
                f"FAIL: self-test '{case_name}' missed expected error {expected_substr!r}; got {errs}",
                file=sys.stderr,
            )
            return 1

    print(
        f"OK: formal runner self-test passed (1 positive control + {len(negative_cases)}/{len(negative_cases)} negative fail-closed cases)"
    )
    return 0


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
                    f"states={m.get('binding_states')}, edges={m.get('binding_edges')}, "
                    f"events={m.get('binding_events_offered')}, pairs={m.get('binding_checked_state_events')}, "
                    f"depth={m.get('binding_depth')})"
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
        "--self-test",
        action="store_true",
        help="Run fail-closed parser/validator self-tests without running Blood.",
    )
    parser.add_argument(
        "--repo-root",
        default=str(REPO_ROOT),
        help="Optional override for repository root (used by disposable scratch break-tests).",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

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
