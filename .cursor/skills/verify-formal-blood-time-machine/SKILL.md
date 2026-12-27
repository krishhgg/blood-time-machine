---
name: verify-formal-blood-time-machine
description: "Formal verification skill for Blood Time Machine safety state machines (checkpoint publication and retention, disposable fork isolation and verification verdict soundness, workspace mutation preconditions and conditional rollback). Use whenever editing pkg/core/src/checkpoint_sm.blood, pkg/core/src/fork_verify_sm.blood, pkg/core/src/workspace_mutation_sm.blood, or MutationPrecondition in pkg/core/src/domain.blood, or before shipping changes to checkpoint, fork, verify, undo, or apply safety logic."
---

# Verify formal Blood Time Machine

This skill runs exhaustive complete-alphabet state-space proofs, temporal liveness proofs, production refinement proofs, non-vacuity reachability checks, exact verdict oracle proofs, and fail-first mutation gates for the three safety state machines in `btm.core` (`pkg/core`, `caps: []`, zero FFI).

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
git diff --stat 71d80f07f34c97c4fd3c15a52043a05c18d857df..HEAD -- \
  pkg/core/src/checkpoint_sm.blood \
  pkg/core/src/fork_verify_sm.blood \
  pkg/core/src/workspace_mutation_sm.blood \
  pkg/core/src/domain.blood \
  pkg/contract/src/types.blood
```

If that command prints any file, inspect whether the independent specification models in `pkg/core/src/*_verify_tests.blood` still match every production guard and transition before advancing the sync commit.

## What is verified and what harm each check prevents

### Checkpoint store (`checkpoint_sm.blood`)

- **Competing publisher exclusion and immutable published identity.** Two publishers (`PubA`, `PubB`, each able to stage valid or corrupt payloads) racing on the same checkpoint identity cannot both publish, and once a checkpoint reaches `Published`, its non-absent owner, payload digest, and source identity never change across restores, forks, pins, leases, crashes, reconciliation, or cleanup. Refinement projects absent versus valid `owner`, `digest`, and `source` coupled strictly to lifecycle without fallback substitution, so identity erasure on any non-empty slot fails refinement immediately. This prevents a racing or buggy writer from silently swapping or erasing checkpoint identity under an active user or fork.
- **Publication visibility versus durable sync and acknowledgement.** Crashes before visibility leave the target invisible (`Empty`) and move active staging to `Abandoned`. Crashes after on-disk visibility (`PublishVisible`) but before directory sync (`PublishSynced`) or durable acknowledgement (`Published`) require restart reconciliation, which either promotes a valid payload cleanly or rejects a corrupt un-synced payload without touching already-published sibling checkpoints. With `CP_CRASH_BUDGET = 2`, repeated crashes and reconciliations still preserve published siblings and reach durable publication cleanly.
- **Atomic retention guards, multi-lease protection, and explicit expiration vs deletion.** Pinning, active fork references (`0..=2`), and two independently owned leases (`LeaseA`, `LeaseB`) are checked atomically with expiration and deletion. Releasing one lease while the second lease remains held still blocks expiration and deletion, and duplicate acquisition of an already-held lease is explicitly refused (`RefuseLeaseAlreadyHeld`). Expired checkpoints stay explicitly `Expired` (rejected by restore and fork calls); explicit deletion moves a checkpoint to `Tombstoned` (the deleted/reclaimed state, also rejected by restore and fork calls).
- **Eventual cleanup of abandoned staging.** Under weak recovery fairness (`Weak(Reconcile)` and `Weak(CleanupStaging)`), every abandoned staging entry is eventually disposed and every pending reconciliation completes while all published payloads stay intact.

### Fork isolation and verification verdicts (`fork_verify_sm.blood`)

- **Disjoint writable resources across Source, Fork A, and Fork B.** Every allocated fork binds five distinct writable resources (`worktree`, `database`, `redis_ns`, `upload_queue`, `browser_ctx`) disjoint from Source and from sibling forks, verified independently on concrete projected resource bindings (without calling the production `disjoint_from` helper inside the projection). Writes in a live fork never mutate Source or another fork.
- **Memory budget admission, verified readiness, and exact-once release.** Fork reservations never exceed `DEFAULT_MEMORY_BUDGET = 2` shared with host pressure (`0..=1`). Both Fork A and Fork B support sleep and wake; `Queued`, `PartialAlloc`, `Starting`, `Sleeping`, `Failed`, and `CleanupFailed` forks never report `is_live_ready() == true`, and both target identity verification and scenario readiness must pass before `Ready`. Memory is released exact-once on sleep and cleanup.
- **Partial startup isolation and ownership loss across every phase.** Startup failure during partial allocation preserves Source and healthy siblings. Losing ownership in ANY resource-holding phase (`PartialAlloc`, `Starting`, `Ready`, `Sleeping`, `Failed`, `CleanupFailed`) transitions immediately to a visible failed state with an explicit unresolved cleanup entry (and losing ownership while `Queued` removes the unowned request from the queue). Cleanup checks ownership before phase guards, refuses unowned cleanup with `RefuseNotOwner`, surfaces transient cleanup failures and repeated retry failures visibly in history, and supports cleanup retry (verified through the full chain from transient failure through retry failure to retry success). Under `Weak(CleanupA)` (applied strictly to failed/cleanup-failed forks, never cancelling queued or healthy forks), `Weak(CleanupB)`, `Weak(ReleaseHost)`, `Strong(AdmitA)`, and `Strong(AdmitB)`, owned failed forks eventually clean up and both queued Fork A and queued Fork B are starvation-free under oscillating host memory pressure.
- **Sound verification verdict classification with repeated-edit invalidation.** Every verdict (`Pass`, `Regression`, `ExistingFailure`, `Unstable`, `SetupFailed`, `Obsolete`) binds to `(revision, patch_fingerprint, scenario_version, assertion_set, code_mutated_during_run)` plus completed required checks and blocking evidence. `code_mutated_during_run` stays sticky true on every intervening edit during a run so repeated edits (even toggling a version field back to its starting value) always yield `Obsolete`. Suite A tests all 44 finite production events at every reachable lifecycle state (313,720 pairs) with compositional preservation checks; Suite B tests all 12 events over all 4 unprojected independent binding fields (21,888 pairs); an independent exact 8,192-point oracle (`2^13` inputs) verifies exact verdict equality across every combination, with `Pass` returned on exactly 1 of 8,192 inputs.

### Workspace mutation and conditional rollback (`workspace_mutation_sm.blood`)

- **Four-field write-time precondition enforcement across all 16 drift subsets.** Every write calls production `MutationPrecondition.verify` (`pkg/core/src/domain.blood`) against `bdev.contract.MutationApproval` across `target_identity`, `generation`, `plan_digest`, and `content_fingerprint`, including drift + conflict combinations and drift landing between File A and File B writes.
- **Trusted attribution for agent-wide undo.** `Weak` attribution blocks agent-wide undo (both clean and conflicting undo plans) before any file write and exposes an inspectable diff fallback.
- **Durable recovery point before first write.** No tracked file can change before `AckRecoveryPoint` records a durable pre-operation snapshot.
- **Three-way selective undo and conflict halting.** Selective undo preserves non-overlapping human edits. Overlapping human edits, binary conflicts, symlinks, mode conflicts, and ambiguous renames halt safely in visible `ConflictHalted` state with zero mutations and the recovery point retained.
- **Per-target mid-write check before File B and explicit fresh-copy verification.** Intervening target-identity drift on File B, approval-binding drift, or external human edits to File A, File B, or the human region during `WritingPartial` cause `CompleteWrite` to halt safely without writing File B (`WriteHaltedTargetDrifted`). `ApplyCandidate` transfers code only (zero DB, Redis, or browser state leakage) and requires explicit `RecordPostApplyFreshVerify { passed: true }` before setting `post_apply_verified = true` (rejecting `passed: false` into `PostApplyVerifyFailed` with `recovery_point_retained = true`).
- **Conditional rollback with target-identity revalidation and written-only restore.** Under `Weak(Recover)`, `RecoverRollback` revalidates target identity, generation, approval binding, File B identity, expected partial post-images, and external human-edit flags before writing anything:
  1. When all target-identity, binding, post-image, and external-edit checks pass, recovery restores only the targets written by the operation (File A), leaving untouched File B and the human region untouched (`RolledBack`).
  2. When any target-identity drift, File B identity drift, generation/binding drift, or external human edit on File A, File B, or the independent human region exists, recovery preserves the current state untouched, retains the recovery point along with its full pre-mutation `RecoverySnapshot` (`file_a`, `file_b`, `human_region`, distinctly projected from `Absent`), and enters visible `ManualRecoveryConflict` (`RollbackHaltedIdentityDrifted` or `RollbackHaltedHumanEditPreserved`).

## Why `pkg/verify` was chosen

Blood `0.0.23` ships `pkg/verify` (pinned in `package.lock` at commit `f3fc22cb0beab5bef698feaf274a7d472deb61af`, hash `blake3:7f1213f55720b3b0205d1ee4b18657644a33faf885cdbeb1ea8a20c04e422ead`, `caps: []`) with exact breadth-first exploration (`Spec.explore`), Tarjan SCC temporal liveness under weak and strong fairness (`Spec.liveness`, `Spec.liveness_of`), snapshot-backed concrete refinement with per-step output verification (`Spec.refine_out`), reachability contracts (`ReachTracker`), and fail-first mutation gates (`verify.breaks`, `verify.assert_all_break`).

Because `Spec.refine_out` skips `check_out` on `verify.Refused` steps, all domain refusals are offered at every reachable state as accepted observable transitions returning typed refusal outcomes with unchanged protected state. Fairness-bearing progress actions split into progress vs refused variants invoking the exact same production event so every state tests the complete finite production event alphabet while refused self-loops cannot satisfy fairness laws.

## One-command rerun

Run from the repository root with Blood `0.0.23` on `PATH`:

```sh
export PATH="$HOME/.blood/bin:$PATH"
.cursor/skills/verify-formal-blood-time-machine/helpers/run_formal_verify.py --self-test
.cursor/skills/verify-formal-blood-time-machine/helpers/run_formal_verify.py
```

The helper sets `BLOOD_NO_VERDICT_CACHE=1`, runs all three formal test files, asserts zero skipped and zero refused tests, parses explicit `*_verdict=Proved` fields for every explore, liveness, and refinement proof (rejecting `Bounded`, `Sampled`, `Unknown`, `Violated`, `SURVIVED`, and `WRONG_FAILURE`), rejects missing or zero `refine_edges` and `binding_refine_edges`, asserts exact complete-alphabet pair equality (`checked_state_events == explore_states * expected_events`) and non-regressing state/edge floors for every declared suite, checks all 8,192 exact oracle points, and asserts all 66 named mutants are caught. Pass `--json` for structured output, or `--self-test` to run the runner's fail-closed parser self-test suite (`1` positive control plus `12/12` negative cases).

Direct Blood invocation:

```sh
BLOOD_NO_VERDICT_CACHE=1 blood test --show-output \
  pkg/core/src/checkpoint_sm_verify_tests.blood \
  pkg/core/src/fork_verify_sm_verify_tests.blood \
  pkg/core/src/workspace_mutation_sm_verify_tests.blood
```

## Coverage record and sync commit

- **Pinned Blood toolchain:** `blood 0.0.23` (`pkg/verify` `0.1.0` locked in `package.lock`)
- **Synchronized implementation commit:** `71d80f07f34c97c4fd3c15a52043a05c18d857df`

| Covered production file | Covered types and functions | Formal proof suite | Exact metrics (`Proof.Proved`) |
| --- | --- | --- | --- |
| `pkg/core/src/checkpoint_sm.blood` | `CheckpointStoreState`, `CheckpointRecord.{is_published, is_visible_on_disk, has_retention_guard}`, `CheckpointStoreModel.apply` | `pkg/core/src/checkpoint_sm_verify_tests.blood` | 5,257 states, 147,196 edges (`28 * 5,257` pairs), depth 16, 447 SCCs, 30 reachability contracts, 13 named mutants caught |
| `pkg/core/src/fork_verify_sm.blood` | `ForkVerifyState`, `ForkInstance.is_live_ready`, `ForkVerifyModel.{apply, classify_verdict, evidence_for_profile}` | `pkg/core/src/fork_verify_sm_verify_tests.blood` | Suite A: 7,130 states, 313,720 edges (`44 * 7,130` pairs), depth 22, 338 SCCs; Suite B (unprojected 4-field binding): 1,824 states, 21,888 edges (`12 * 1,824` pairs), depth 11; 8,192-point exact oracle; 26 reachability contracts; 20 named mutants caught |
| `pkg/core/src/workspace_mutation_sm.blood`, `pkg/core/src/domain.blood` | `WorkspaceMutationState`, `WorkspaceMutationState.has_any_external_human_edit`, `WorkspaceMutationModel.{apply, verify_approval_binding}`, `MutationPrecondition.{validate, verify}`, `TargetIdentity.validate` | `pkg/core/src/workspace_mutation_sm_verify_tests.blood` | 5,936 states, 178,080 edges (`30 * 5,936` pairs), depth 16, 2,072 SCCs; untouched exact sub-model: 1,856 states, 50,112 edges, depth 9, 4 SCCs; 35 reachability contracts; 33 named mutants caught |

## Scope, finite bounds, and assumptions

### Finite model bounds

- **Checkpoint store:** 2 competing publishers (`PubA`, `PubB`, each staging valid or corrupt payloads), 1 contested target slot plus 1 already-published pinned sibling slot, `CP_CRASH_BUDGET = 2` (with repeated-crash reconciliation witness), `fork_refs` in `0..=2`, 2 independent lease holders (`LeaseA`, `LeaseB`), all 28 production events offered at every reachable state. Fairness: `Weak(Reconcile)` and `Weak(CleanupStaging)`.
- **Fork isolation and verification:** Source plus 2 symmetric disposable forks (`ForkA`, `ForkB`), 5 explicit writable resource domains per environment, `DEFAULT_MEMORY_BUDGET = 2` with `FORK_MEM_COST = 1` and `host_reserved` in `0..=1`, all 44 finite production events offered at every reachable lifecycle state in Suite A (using a sound parity projection for the 4 binding fields backed by compositional preservation checks across all phases) plus unprojected 4-field binding Suite B (all 12 events at every state), plus 8,192-point exact verdict oracle over all 13 boolean inputs. Fairness: `Weak(CleanupA)` (failed/cleanup-failed only), `Weak(CleanupB)` (failed/cleanup-failed only), `Weak(ReleaseHost)`, `Strong(AdmitA)`, and `Strong(AdmitB)` (symmetric strong admission fairness prevents oscillating host pressure from starving either queued fork).
- **Workspace mutation:** 2 tracked files (`file_a`, `file_b`) plus 1 independent human region, all 12 `AttributionStrength x UndoConflictKind` preview combinations, all 16 subsets of the 4 approval-binding fields, mid-write File B identity drift, intervening and post-crash external edits to File A, File B, and the human region, rollback revalidation of target identity / generation / File B identity / partial post-images, written-only clean rollback, explicit fresh-copy verification `passed: true | false`, 3 test-state domains (DB, Redis, browser), all 30 production events offered at every reachable state. Fairness: `Weak(Recover)`.

### What this check does not cover

A passing proof covers only the pure finite-state models and linked pure `btm.core` transitions within the bounds above. It does not prove:

- Real OS `fsync`, directory rename durability, or filesystem power-loss behavior.
- Real `libsqlite3` crash truncation, WAL recovery, or PostgreSQL live connection eviction races.
- Real git worktree locking, symlink filesystem traversal, or OS permission bit semantics.
- Real Playwright browser profile isolation, Redis network partitioning, or external process races outside the transition interface.

Those host and adapter boundaries must be verified by integration and fault-injection tests in Phases 3 to 9.

## Telling a real bug from a modeling error

When `run_formal_verify.py` fails, `blood test` reports the failing test name, the violated `FailureId` (`<suite> <op> <kind>`), a short summary line (such as `expected proved, got violated <suite> <op> conform.drift` or `a N-step cycle entered M steps in runs forever`), and a `rerun: blood test '...' --engine native` command. To inspect step-by-step action witnesses for a failure, format the returned `Proof<A>` with `Spec.format_proof` or rerun a single test with `blood test --trace`.

1. **`conform.drift` or `conform.output` (from `Spec.try_refine_out`).** The real production state machine in `pkg/core/src/*_sm.blood` (or `MutationPrecondition.verify` in `domain.blood`) returned a different next state or typed outcome than the independent specification on the named `<op>`. Treat this as a real production bug first. Inspect the production guard for `<op>` before touching the spec; only update the spec if an intentional behavior change was agreed and documented.
2. **`custom:<invariant>` (from `Spec.try_explore`).** The abstract specification reached a state violating a safety invariant. Check whether the transition rule in the spec (and matching production code) allowed an unsafe interleaving.
3. **`liveness` (from `Spec.try_liveness` or `Spec.try_liveness_of`).** Tarjan SCC search found a fair cycle violating a temporal property. Check whether a real starvation or livelock exists before adjusting fairness assumptions.
4. **`SURVIVED` or `WRONG_FAILURE` (from `verify.assert_all_break`).** A planted broken mutant was no longer caught with the expected `FailureId`. Strengthen the invariant, liveness property, or outcome check before merging.
5. **`reach.*` (from `ReachTracker.assert_all`).** A required branch became unreachable (`0` hits) or an `always` contract evaluated to `false`. Restore reachability or fix the broken invariant.

## Updating the skill and advancing the sync commit

1. Never weaken an invariant, loosen a fairness assumption to hide a real bug, drop a named mutant, omit production events from `Model.actions`, lower state/edge floors, or accept `Bounded`, `Sampled`, or `Unknown` verdicts.
2. When an intentional change updates covered production code, update the matching independent spec, reachability checks, exact oracle, mutation gates, and runner floors in the same pull request.
3. Confirm both `.cursor/skills/verify-formal-blood-time-machine/helpers/run_formal_verify.py --self-test` and `.cursor/skills/verify-formal-blood-time-machine/helpers/run_formal_verify.py` pass with zero skipped or refused tests.
4. Advance `Synchronized implementation commit` in this file only after confirming the models match the code at the new commit. For larger updates after unverified changes, use `/maintain-formal-verification-skill`.
