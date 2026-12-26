# Blood Time Machine

Reproduce a bug once. Try as many fixes as you like from the same starting point.

Blood Time Machine is a native [Blood](https://github.com/anomalyco/blood) developer tool for saving, restoring, undoing, forking, diffing, verifying, capturing, and applying local application state across code, SQLite, PostgreSQL, related local services (uploads, Redis, job queues), and Playwright browser contexts.

## Planned capabilities

- **Save (`bdev save`)**: Capture a named, versioned checkpoint with recoverable code (revision, staged/unstaged patches, approved untracked files), SQLite or PostgreSQL state, related service fixtures, browser storage (cookies, localStorage, IndexedDB), and an explicit exclusion manifest.
- **Restore (`bdev restore`)**: Reopen a saved scenario against your current code by default, or materialize original code in an independent worktree, validating account, route, schema, and scenario preconditions before replay.
- **Undo (`bdev undo`)**: Filter tracked agent, session, or command changes, preview a three-way reverse patch, create a recovery point before applying, retain unrelated human edits, and stop on conflicts or changed preconditions.
- **Fork (`bdev fork`)**: Launch up to ten independently writable environments (worktrees, databases, Redis namespaces, storage directories, worker queues, and browser contexts) with isolation checks and per-fork status reporting.
- **Diff (`bdev diff`)**: Compare two candidates across code, configuration, database schema and rows, approved browser state, screenshots, errors, assertions, and timings, surfacing missing evidence explicitly.
- **Verify (`bdev verify`)**: Run named scenario checks against clean copies, classifying results as pass, regression, existing failure, unstable, setup failure, or obsolete when code changes mid-run.
- **Capture (`bdev capture`)**: Export a reviewed, sanitized bug package with checkpoint reference, reproduction steps, logs, screenshots, and a replayable test, reporting missing private inputs without leaking them.
- **History (`bdev history`)**: Browse, filter, pin, expire, and delete checkpoints, commands, agents, forks, restores, and verifications with dependency checks across restarts.
- **Apply (`bdev apply`)**: Review a winning candidate diff, detect intervening human edits, apply only the chosen code change to the target worktree, discard test state, and re-verify on a fresh copy.
- **Interfaces**: Native Blood CLI (`bdev`) with `--json`, local web UI with parallel agent comparison grid, and an MCP server enforcing identical data boundaries and safety checks.

## Status

Initial repository baseline. Implementation proceeds in small, verified pull requests.
