# Blood Time Machine

Reproduce a bug once. Try multiple fixes from the same starting point.

Blood Time Machine is a native [Blood](https://github.com/anomalyco/blood) developer tool for saving, restoring, undoing, forking, diffing, verifying, capturing, and applying local application state across code, SQLite, PostgreSQL, related local services (uploads, Redis, job queues), and Playwright browser contexts.

## Binary naming and standalone operation

The workspace builds the `bdev-tm` executable (`blood build bdev.main -o bdev-tm`). In standalone installs where no other Blood suite dispatcher owns `bdev`, users may alias `bdev` to `bdev-tm`. When installed alongside sibling suite tools, `bdev-tm` remains the dedicated binary name so commands do not collide.

Blood Time Machine works standalone without requiring sibling tools such as `blood-localhost` or `blood-devtools`. Projects can integrate their own lifecycle, database, and verification hooks directly, while optional adapters can connect to sibling services when present.

## Planned capabilities

- Save (`bdev-tm save`): Capture a named, versioned checkpoint with recoverable code (revision, staged and unstaged patches, approved untracked files), SQLite or PostgreSQL state, related service fixtures, browser storage (cookies, localStorage, IndexedDB), and an explicit exclusion manifest.
- Restore (`bdev-tm restore`): Reopen a saved scenario against your current code by default, restore the original checkpoint code, or materialize any selected revision in an independent worktree, validating account, route, schema, and scenario preconditions before replay.
- Undo (`bdev-tm undo`): Filter tracked agent, session, or command changes, preview a three-way reverse patch, create a recovery point before applying, retain unrelated human edits, and stop on conflicts or changed preconditions.
- Fork (`bdev-tm fork`): Launch up to ten independently writable environments (worktrees, databases, Redis namespaces, storage directories, worker queues, and browser contexts) with isolation checks and per-fork status reporting.
- Diff (`bdev-tm diff`): Compare two candidates across code, configuration, database schema and rows, approved browser state, screenshots, errors, assertions, and timings, surfacing missing evidence explicitly.
- Verify (`bdev-tm verify`): Run named scenario checks against clean copies, classifying results as pass, regression, existing failure, unstable, setup failure, or obsolete when code changes mid-run.
- Capture (`bdev-tm capture`): Export a reviewed, sanitized bug package with checkpoint reference, reproduction steps, logs, screenshots, and a replayable test, reporting missing private inputs without leaking them.
- History (`bdev-tm history`): Browse, filter, pin, expire, and delete checkpoints, commands, agents, forks, restores, and verifications with dependency checks across restarts.
- Apply (`bdev-tm apply`): Review a winning candidate diff, detect intervening human edits, apply only the chosen code change to the target worktree, discard test state, and re-verify on a fresh copy.
- Interfaces: Native Blood CLI (`bdev-tm`, or standalone `bdev` alias) with `--json`, local web UI with parallel agent comparison grid, and an MCP server enforcing identical data boundaries and safety checks.

## Building and testing

Requires Blood `0.0.23` and Clang 16+:

```sh
blood check
blood lint
blood test
blood build bdev.main -o bdev-tm
./bdev-tm --version --json
```

## Status

Phase 1A foundation is in place:

- Blood `0.0.23` workspace (`workspace.blood`, `package.lock`) with explicit capability boundaries on every package.
- Versioned cross-project contract types (`pkg/contract`), draft 2020-12 JSON Schema (`contracts/v1/bdev-contract.schema.json`), and positive and negative golden fixtures.
- Pure core domain types and adapter service boundaries (`pkg/core`, zero host capabilities, zero FFI).
- Working `bdev-tm` CLI (`apps/bdev`) supporting `--version`, `--help`, `--json`, argument validation, and explicit non-mutating refusals (`NOT_IMPLEMENTED`, exit code 2) for planned commands.
- Public GitHub Actions CI, contract validation, `.gitignore` regression checks, and committed-content leak scanning.
