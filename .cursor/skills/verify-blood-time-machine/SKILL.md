---
name: verify-blood-time-machine
description: End-to-end verification workflow for the runnable Blood Time Machine (`bdev-tm`) CLI and user-facing features.
---

# Verify Blood Time Machine

Run this workflow to verify every user-facing feature of `bdev-tm` against the real compiled binary. Keep [feature-map.md](feature-map.md) updated in the same PR whenever a user-facing command, flag, or output contract changes.

## Prerequisites

- Blood `0.0.23` (`blood --version`) and Clang 16+.
- Python 3.9+ (standard library only).

## Verification procedure

1. Verify lockfile, compiler checks, lints, and Blood unit/property tests:

```sh
git ls-files --error-unmatch package.lock
blood pkg lock && git diff --exit-code -- package.lock
blood check
blood lint
blood test
```

2. Build the real `bdev-tm` executable at the workspace root:

```sh
blood build bdev.main -o bdev-tm
```

3. Verify `--version` output in both text and contract-checked JSON modes:

```sh
./bdev-tm --version
./bdev-tm --version --json | python3 scripts/validate_contracts.py --validate-envelope-stdin
```

4. Run the full subprocess end-to-end suite in an isolated temporary directory (checks version, help, `--json` and `--format`, explicit non-mutating `NOT_IMPLEMENTED` refusals for all planned commands, malformed flag and control-character escaping under `INVALID_ARGUMENT`, exit codes, stdout/stderr separation, and zero filesystem mutations):

```sh
python3 scripts/test_cli_e2e.py ./bdev-tm
```

5. Validate all contract golden fixtures and repository hygiene (`.gitignore` regressions, committed git-blob leak scan, and canary self-test):

```sh
python3 scripts/validate_contracts.py
python3 scripts/check_hygiene.py
```

6. Clean up the built binary and confirm a clean working tree:

```sh
rm -f bdev-tm
git status --short
```
