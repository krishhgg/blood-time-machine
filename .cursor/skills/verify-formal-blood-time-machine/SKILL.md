---
name: verify-formal-blood-time-machine
description: "Formal verification skill for Blood Time Machine safety state machines (checkpoint publication and retention, disposable fork isolation and verification verdict soundness, workspace mutation preconditions and conditional rollback). Use whenever editing pkg/core/src/checkpoint_sm.blood, pkg/core/src/fork_verify_sm.blood, pkg/core/src/workspace_mutation_sm.blood, or MutationPrecondition in pkg/core/src/domain.blood, or before shipping changes to checkpoint, fork, verify, undo, or apply safety logic."
---

# Verify formal Blood Time Machine

This skill runs exhaustive state-space proofs, temporal liveness proofs, production refinement proofs, non-vacuity reachability checks, and fail-first mutation gates for the three safety state machines in `btm.core` (`pkg/core`, `caps: []`, zero FFI).

## When to run this check

Run this skill before opening or updating any pull request that touches:

- `pkg/core/src/checkpoint_sm.blood`
- `pkg/core/src/fork_verify_sm.blood`
- `pkg/core/src/workspace_mutation_sm.blood`
- `MutationPrecondition` or `TargetIdentity` in `pkg/core/src/domain.blood`
- `VerificationVerdict` or `MutationApproval` in `pkg/contract/src/types.blood`
- Any of the three formal proof suites under `pkg/core/src/*_verify_tests.blood`

Check whether covered files changed after the recorded sync commit:

```sh
git diff --stat 09a6b06a880d45fc296049dfa0fd0c058c11ee57..HEAD -- \
  pkg/core/src/checkpoint_sm.blood \
  pkg/core/src/fork_verify_sm.blood \
  pkg/core/src/workspace_mutation_sm.blood \
  pkg/core/src/domain.blood \
  pkg/contract/src/types.blood
```

If that command prints any file, inspect whether the specification models in `pkg/core/src/*_verify_tests.blood` still match every production guard and transition before advancing the sync commit.

## What is verified and what harm each check prevents

### Checkpoint store (`checkpoint_sm.blood`)

- **Competing publisher exclusion and immutable published identity.** Two publishers racing on the same checkpoint identity cannot both publish, and once a checkpoint reaches `Published`, its payload digest and source identity never change across restores, forks, crashes, reconciliation, or cleanup. This prevents a racing writer from silently swapping checkpoint contents under an active user or fork.
- **Publication visibility versus durable sync and acknowledgement.** Crashes before visibility leave the target invisible and move staging to `Abandoned`. Crashes after on-disk visibility but before directory sync or durable acknowledgement require restart reconciliation, which either promotes a valid payload cleanly or rejects a corrupt un-synced payload without touching already-published sibling checkpoints. This prevents half-written checkpoints from appearing valid or corrupting existing history.
- **Atomic retention guards and explicit expiration.** Pinning, active fork references, and active leases are checked atomically with expiration and deletion. Guarded checkpoints can never be expired or deleted. Expired checkpoints remain explicitly `Expired` and are rejected by restore and fork calls. This prevents background retention or cleanup from deleting a checkpoint in use or restoring expired data as valid.
- **Eventual cleanup of abandoned staging.** Under weak recovery fairness (`Weak(Reconcile)` and `Weak(CleanupStaging)`), every abandoned staging entry is eventually disposed and every pending reconciliation completes while all published payloads stay intact. This prevents crashed captures from leaking staging directories forever.

### Fork isolation and verification verdicts (`fork_verify_sm.blood`)

- **Disjoint writable resources across Source, Fork A, and Fork B.** Every allocated fork binds five distinct writable resources (worktree, database, Redis namespace, upload/queue slot, browser context) disjoint from Source and from sibling forks. Writes in a live fork never mutate Source or another fork. This prevents a candidate experiment from corrupting the developer's main worktree or database.
- **Memory budget admission, verified readiness, and exact-once release.** Fork reservations never exceed the budget (`DEFAULT_MEMORY_BUDGET = 2` shared with host pressure). Queued, sleeping, failed, partially allocated, or unverified forks can never report live `Ready`; both target identity verification and scenario readiness must pass before `Ready`. Memory is released exact-once on sleep and cleanup. This prevents OOM thrashing and stops commands from running against uninitialized forks.
- **Partial startup isolation and owned-only cleanup.** Startup failure during partial allocation preserves Source and healthy siblings. Cleanup is refused after ownership loss and surfaces unresolved failures in history; transient cleanup failures remain visible and support retry. Under `Weak(CleanupA)`, `Weak(CleanupB)`, `Weak(ReleaseHost)`, and `Strong(AdmitA)`, owned failed forks eventually clean up and queued forks are not starved by oscillating host memory pressure.
- **Sound verification verdict classification.** Every verdict (`Pass`, `Regression`, `ExistingFailure`, `Unstable`, `SetupFailed`, `Obsolete`) binds to exact `(revision, patch_fingerprint, scenario_version, assertion_set)` plus completed required checks and blocking evidence. Across both the reachable fork state space and all 4,096 truth-table combinations of the 12 verdict inputs, `Pass` occurs in exactly 1 of 4,096 cases (all 12 conditions true). Mid-run code edits (`Obsolete`), setup or resource failures (`SetupFailed`), flaky control reruns (`Unstable`), missing blocking evidence (`SetupFailed`), broken baselines (`ExistingFailure`), and cosmetic fixes failing persistence (`Regression`) can never produce `Pass`.

### Workspace mutation and conditional rollback (`workspace_mutation_sm.blood`)

- **Four-field write-time precondition enforcement.** Every write attempt calls the production `MutationPrecondition.verify` (`pkg/core/src/domain.blood`) against `bdev.contract.MutationApproval`, checking `target_identity`, `generation`, `plan_digest`, and `content_fingerprint` across all 16 drift subsets at preview, recovery creation, and post-recovery stages. Stale approvals are rejected with exact typed mismatch outcomes and zero working-tree writes.
- **Trusted attribution for agent-wide undo.** `Weak` attribution blocks agent-wide undo before any file write and exposes an inspectable diff fallback. This prevents uncertain attribution from reverting human work.
- **Durable recovery point before first write.** No tracked file can change before `AckRecoveryPoint` records a durable pre-operation snapshot. This prevents unrecoverable partial writes.
- **Three-way selective undo and conflict halting.** Selective undo preserves non-overlapping human edits. Overlapping human edits, binary conflicts, symlinks, mode conflicts, and ambiguous renames halt safely in visible `ConflictHalted` state with zero mutations and the recovery point retained.
- **Code-only apply and distinct fresh-copy verification.** `ApplyCandidate` transfers approved code only; target DB, Redis, and browser state versions never receive candidate test state. Code transfer stops at `CodeTransferred` (`post_apply_verified == false`) until `RunPostApplyFreshVerify` runs separately.
- **Conditional rollback liveness after mid-write crash.** Under `Weak(Recover)`:
  1. When operation-owned targets remain untouched after a partial write crash, recovery restores the exact pre-operation snapshot (`RolledBack`).
  2. When an external human edit lands on the partially mutated target after a crash, recovery never overwrites that edit; it preserves the external edit, retains the recovery point, and enters visible `ManualRecoveryConflict`.

## Why `pkg/verify` was chosen

Blood `0.0.23` ships `pkg/verify` (pinned in `package.lock` at commit `f3fc22cb0beab5bef698feaf274a7d472deb61af`, hash `blake3:7f1213f55720b3b0205d1ee4b18657644a33faf885cdbeb1ea8a20c04e422ead`, `caps: []`) with exact breadth-first state-space exploration (`Spec.explore`), Tarjan SCC temporal liveness under weak and strong fairness (`Spec.liveness`), snapshot-backed concrete refinement with per-step output verification (`Spec.refine_out`), reachability contracts (`ReachTracker`), and fail-first mutation gates (`verify.breaks` and `verify.assert_all_break`).

Using `pkg/verify` lets the independent abstract specifications drive the real `btm.core` production transition functions directly on every reachable state and edge, with zero translation gap and one toolchain in CI. Because `Spec.refine_out` skips `check_out` on `verify.Refused` steps, domain refusals are modeled as accepted observable transitions returning typed refusal outcomes with unchanged protected state so every refusal diagnostic is verified exhaustively alongside state invariants.

## One-command rerun

Run from the repository root with Blood `0.0.23` on `PATH`:

```sh
export PATH="$HOME/.blood/bin:$PATH"
.cursor/skills/verify-formal-blood-time-machine/helpers/run_formal_verify.py
```

The helper sets `BLOOD_NO_VERDICT_CACHE=1`, runs all three formal test files (`pkg/core/src/checkpoint_sm_verify_tests.blood`, `pkg/core/src/fork_verify_sm_verify_tests.blood`, `pkg/core/src/workspace_mutation_sm_verify_tests.blood`), asserts zero skipped and zero refused tests, rejects any `Bounded`, `Sampled`, `Unknown`, `Violated`, `SURVIVED`, or `WRONG_FAILURE` output, verifies all 4,096 truth-table checks and all 42 named mutants, and prints exact state, edge, depth, SCC, and fairness metrics. Pass `--json` for machine-readable output.

Direct Blood invocation (without the parser wrapper):

```sh
BLOOD_NO_VERDICT_CACHE=1 blood test --show-output \
  pkg/core/src/checkpoint_sm_verify_tests.blood \
  pkg/core/src/fork_verify_sm_verify_tests.blood \
  pkg/core/src/workspace_mutation_sm_verify_tests.blood
```

## Coverage record and sync commit

- **Pinned Blood toolchain:** `blood 0.0.23` (`pkg/verify` `0.1.0` locked in `package.lock`)
- **Synchronized implementation commit:** `09a6b06a880d45fc296049dfa0fd0c058c11ee57`

| Covered production file | Covered types and functions | Formal proof suite | Exact metrics (`Proof.Proved`) |
| --- | --- | --- | --- |
| `pkg/core/src/checkpoint_sm.blood` | `CheckpointStoreState`, `CheckpointRecord.{is_published, is_visible_on_disk, has_retention_guard}`, `CheckpointStoreModel.apply` | `pkg/core/src/checkpoint_sm_verify_tests.blood` | 1,925 states, 20,626 edges, depth 15, 275 SCCs, 24 reachability sites, 11 named mutants caught |
| `pkg/core/src/fork_verify_sm.blood` | `ForkVerifyState`, `EnvironmentResources.disjoint_from`, `ForkInstance.is_live_ready`, `ForkVerifyModel.{apply, classify_verdict, evidence_for_profile}` | `pkg/core/src/fork_verify_sm_verify_tests.blood` | 9,174 states, 55,183 edges, depth 23, 1,320 SCCs, 4,096-point truth table, 18 reachability sites, 13 named mutants caught |
| `pkg/core/src/workspace_mutation_sm.blood`, `pkg/core/src/domain.blood` | `WorkspaceMutationState`, `WorkspaceMutationModel.{apply, verify_approval_binding}`, `MutationPrecondition.{validate, verify}`, `TargetIdentity.validate` | `pkg/core/src/workspace_mutation_sm_verify_tests.blood` | 452 states (444 untouched sub-model), 1,949 edges, depth 10, 12 SCCs (4 untouched), 19 reachability sites, 18 named mutants caught |

## Scope, finite bounds, and assumptions

### Finite model bounds

- **Checkpoint store:** 2 competing publishers (`PubA`, `PubB`), 1 contested target slot plus 1 already-published pinned sibling slot, crash budget `crashes_remaining = 2` (covering pre-visibility, post-visibility pre-sync valid, post-visibility corrupt un-synced, and post-sync pre-ack cuts), `fork_refs` in `0..=2`. Fairness: `Weak(Reconcile)` and `Weak(CleanupStaging)`.
- **Fork isolation and verification:** Source plus 2 disposable forks (`ForkA`, `ForkB`), 5 explicit writable resource domains per environment, `DEFAULT_MEMORY_BUDGET = 2` with `FORK_MEM_COST = 1` and `host_reserved` in `0..=1`, 7 scenario profiles plus exhaustive 4,096-point truth table over all 12 boolean verdict inputs. Fairness: `Weak(CleanupA)`, `Weak(CleanupB)`, `Weak(ReleaseHost)`, and `Strong(AdmitA)` (strong admission fairness is required so repeated host memory pressure oscillation cannot starve a queued fork forever).
- **Workspace mutation:** 2 multi-resource tracked files (`file_a`, `file_b`) plus 1 independent non-overlapping human region, 4 independent approval-binding fields across all 16 drift combinations, 2 attribution levels (`Trusted`, `Weak`), 5 conflict classes, 3 test-state domains (DB, Redis, browser), and post-crash external human edit injection. Fairness: `Weak(Recover)`.

### What this check does not cover

A passing proof covers only the pure finite-state models and the linked pure `btm.core` transition logic within the bounds above. It does not prove:

- Real OS `fsync`, directory rename durability, or filesystem power-loss behavior.
- Real `libsqlite3` crash truncation, WAL recovery, or PostgreSQL live connection eviction races.
- Real git worktree locking, symlink filesystem traversal, or OS permission bit semantics.
- Real Playwright browser profile isolation, Redis network partitioning, or external process races outside the transition interface.

Those host and adapter boundaries must be verified by real integration and fault-injection tests in Phases 3 to 9.

## Telling a real bug from a modeling error

When `run_formal_verify.py` fails, read the `FailureKind` and action trace in the failure output:

1. **`conform.drift` or `conform.output` (from `Spec.try_refine_out`).** The real production state machine in `pkg/core/src/*_sm.blood` (or `MutationPrecondition.verify` in `domain.blood`) returned a different next state or typed outcome than the independent specification on the printed action trace. Treat this as a real production bug first. Replay the printed steps against the production code before touching the spec. Only update the spec if an intentional behavior change was agreed and documented.
2. **`custom:<invariant>` (from `Spec.try_explore`).** The abstract specification reached a state that violates a safety invariant after the printed shortest BFS trace. Check whether the transition rule in the spec (and matching production code) allowed an unsafe interleaving.
3. **`liveness` (from `Spec.try_liveness`).** The checker found a fair cycle (`stem` plus `cycle`) that violates a temporal recovery or progress property. Inspect the fairness laws: verify whether a real starvation or livelock exists (for example, a refused self-loop masquerading as progress, or weak fairness failing under oscillating contention) rather than weakening the property.
4. **`SURVIVED` or `WRONG_FAILURE` (from `verify.assert_all_break`).** A planted broken mutant was no longer caught with the expected `FailureId`. That means a check or invariant became vacuous or overly loose; strengthen the check before merging.
5. **`reach.*` (from `ReachTracker.assert_all`).** A required branch became unreachable (`0` hits) or an `always` contract evaluated to `false`. Restore reachability or fix the broken invariant.

## Updating the skill and advancing the sync commit

1. Never weaken an invariant, loosen a fairness assumption to hide a real bug, drop a named mutant, or accept `Bounded`, `Sampled`, or `Unknown` verdicts.
2. When an intentional change updates covered production code, update the matching independent spec, reachability checks, and mutation gates in the same pull request.
3. Confirm `.cursor/skills/verify-formal-blood-time-machine/helpers/run_formal_verify.py` passes with zero skipped or refused tests.
4. Advance `Synchronized implementation commit` in this file only after confirming the models match the code at the new commit. For larger updates after unverified changes, use `/maintain-formal-verification-skill`.
