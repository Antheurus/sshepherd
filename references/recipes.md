# Deploy recipes — TOML format

Deep reference for `src/recipes.ts`, which backs the `deploy` group. A recipe is a
Kamal-style declarative deploy plan: a named, versioned, reviewable sequence of steps —
never a free-text shell string handed to the agent.

## Where a recipe lives

Two-tier lookup, resolved in `resolveRecipePath`:

1. `SSHEPHERD_RECIPE_PATH` env var (tests only — points at one exact file).
2. In-repo `.sshepherd/deploy.<name>.toml` in the current working directory — preferred,
   versioned alongside the project it deploys.
3. `~/.config/sshepherd/recipes/<name>.toml` — a central fallback.

A recipe records its runs under its `name` (without one, the name it is looked up by), so each such
name belongs to one file across tiers 2 and 3. When two files use one, `recipe lint` reports
`duplicate-name` and `deploy run`, `rollback` and `wait` refuse with `RECIPE_NAME_CONFLICT`, naming
both files; rename one or move it away. A copy of a recipe needs its own `name`.

## Probes and `recipe lint`

A **probe** is a file in this recipe format kept in `~/.config/sshepherd/probes/<name>.toml`
(`SSHEPHERD_PROBES_DIR` overrides the directory; the working directory is never read).
`sshepherd probe run <name> [--alias <a>] [--param k=v]` runs it with no `--yes`.

- Refused before ssh with `PROBE_NOT_READ_ONLY`: a command known to write (`rm`, `tee`, `mv`, a
  redirection to anything but `/dev/null|stdout|stderr`, `git push`, `docker restart`,
  `systemctl restart`, `curl -d`, `tar -x`, SQL that writes, ...; the full list is under "Warn by
  default" in `references/exec.md`, the same table a `mutating = false` exec definition is held to),
  a shell step saying `mutates = true`, and the `migrate`, `upload`, `image-load`, `snapshot-tag`,
  `recreate`, `build`, write `sql` and POST `http` kinds.
- Runs with a `PROBE_READONLY_UNVERIFIED` warning: anything sshepherd cannot vouch for (a script, an
  interpreter, `psql` with a SELECT). The reading of shell text, and the forms of `tee`, `kill`,
  `wget`, `curl` and `docker cp` that only read, are under "How the text is read" in
  `references/exec.md`.
- Step kinds a probe can run: `shell`, `compose`, `healthcheck`, `http-probe`, `wait`.
- The check reads the text. It catches mistakes, not a script written to hide what it does.

`sshepherd recipe lint <name>|--all` reads recipe files (format 1 and 2) and runs nothing.
`SSHEPHERD_RECIPES_DIR` lints another directory. Errors: `load-error`, `mutates-unset`,
`mutates-false-writes`, `sql-write-unflagged`, `step-too-long` (over 1,500 characters inline),
`literal-secret`, `duplicate-name`. Warnings: `hardcoded-sha`, `missing-description`, `no-rollback` (say
`rollback = "none: <reason>"` above the first table when there is nothing to roll back),
`workdir-not-allowlisted`. Any error is `LINT_FINDINGS` with exit 2 and `data.findings`; warnings
alone are exit 0; exit 1 means the lint itself failed.

## `recipe migrate` and `SSHEPHERD_CONFIG_DIR`

`SSHEPHERD_CONFIG_DIR` points every command at another config tree (default
`~/.config/sshepherd`); the per-file variables still win over it.

`sshepherd recipe migrate --dry-run` reports, and `--out <new dir>` writes, a migrated copy of that
tree. The source is only read. In the copy:

- a recipe whose shell steps all say `mutates = false`, holds no known writer, no lint error and no
  `[rollback]` becomes the same file in `probes/`; the original goes to `recipes/.archive/`;
- recipes that differ only in `name` and `alias`, named `<stem>-<alias>`, become one
  `format = 2` recipe `<stem>` with `hosts = [...]`; the originals go to `recipes/.archive/`;
- lint errors are fixed where the fix is exact: `mutates = true` is added or corrected, and an
  over-long step moves to `recipes/scripts/` (the recipe becomes format 2). A script runs in its own
  `sh -c`, so its `set -e`, variables and `cd` no longer reach later steps, and `set -e` takes
  effect inside it;
- a recipe file that does not load goes to `recipes/.archive/`;
- database targets named or aliased as production get `max_profile = "read"`.

A rewrite is kept only when the dry-run plan is unchanged. The report lists
`now_runs_after_probe` (steps behind a `healthcheck` / `http-probe` that older releases skipped),
`stale_by_mtime` (60 days; listed, never archived for it) and `merge_candidates`.

`sshepherd recipe migrate --verify <alias> <probe>` runs the old recipe's steps and then the probe's
on the alias, both held to the probe rules (no `--yes`, a writer is refused before ssh), and diffs
the output with clocks and ages masked. A difference is `MIGRATE_MISMATCH`, exit 2. `--verify` has no
preview: with `--dry-run` it is `DRY_RUN_UNSUPPORTED`.

`scripts/landing-config-swap.sh [--dry-run]` backs up the live tree, renames it to
`sshepherd.v1-<stamp>` and moves `sshepherd.v2-staging` into place. It refuses when the live tree
changed after the copy was made.

## Top-level fields

```toml
name = "myapp-prod"                 # defaults to the lookup name if omitted
alias = "web-01"              # required — the ssh alias this recipe deploys to
workdir = "/opt/myapp"              # required — cwd on the remote for every step
description = "Laravel app — code baked into image, migrate needs rebuild"
```

`SSHEPHERD_CONFIG_DIR` moves tier 3 and the probes; `SSHEPHERD_RECIPES_DIR` points `recipe lint`
and `deploy list`/`gc` at one directory.

`buildDeployOpContext(recipeName, extraArgs)` loads the recipe fresh and returns
`{ alias: recipe.alias, args: { ...extraArgs, recipe: recipeName } }` — the same shape
every other op's `OpContext` uses, so `deploy` ops need no special-casing anywhere except
at this one resolution point.

## Step kinds

Every `[[step]]` table needs a unique `name` and a `kind`. `depends_on` (optional) names
another step by `name` — see Ordering below.

| `kind` | Required fields | What it becomes |
|---|---|---|
| `shell` | `run` (string), `mutates` (bool, default `true`) | `cd <workdir> && <run>` |
| `compose` | `run` (string) | `cd <workdir> && docker compose <run>` |
| `migrate` | `run` (string) | `cd <workdir> && <run>` (same as `shell`, but selectable alone via `deploy migrate`) |
| `healthcheck` | `target` (container name), `timeout` (e.g. `"60s"`, `"2m"`, default `"30s"`) | polls `docker inspect --format '{{.State.Health.Status}}'` every 2s until `healthy` or timeout |
| `http-probe` | `url`, `expect_status` (default `200`), `retries` (default `3`), `interval` (default `5`, seconds) | polls the URL with `curl` until the expected status or retries exhausted |
| `wait` | `seconds` (must be > 0) | `sleep <seconds>` |

`shell` is the **one named pressure valve for raw shell** in the entire tool — research.md
calls it out explicitly: "raw shell allowed only inside a declared, named, versioned
recipe step." A `shell`/`compose`/`migrate` step's `run` value is embedded into the remote
script **verbatim, not `shq`-quoted** — deliberately, because a step legitimately contains
shell syntax (`&&`, flags, redirects). Everything else in a recipe (`workdir`, URLs,
targets) is still routed through `shq`/`shellJoin` like every other op in the registry.
Only put a `run` value in a recipe you'd trust to run unattended — there is no sandboxing.

`shell.mutates` defaults to `true` (assume mutating unless told otherwise);
`compose`/`migrate` are always treated as mutating; `healthcheck`/`http-probe`/`wait` never
mutate. This drives the `mutates` field in a `--dry-run` plan (see below) — it's advisory
information for the plan, not an enforcement mechanism (the whole `deploy run` is already
gated behind one `--yes`, per-step).

## Ordering — `depends_on`, not file order

`resolveStepOrder` is a declared-order-preserving topological sort: a step with
`depends_on` is placed immediately after its dependency resolves; independent steps keep
their file order otherwise. This is the direct fix for a real-world gotcha
("migrations need a rebuild, not just artisan migrate") — a `migrate` step can be
*declared* early in the file (for readability) while still *running* after `up`:

```toml
[[step]]
name = "pull-code"
kind = "shell"
run = "git pull --ff-only"

[[step]]
name = "build-image"
kind = "compose"
run = "build app"

[[step]]
name = "migrate"                  # declared here...
kind = "migrate"
run = "docker compose run --rm app php artisan migrate --force"
depends_on = "up"                 # ...but always runs after "up" resolves

[[step]]
name = "up"
kind = "compose"
run = "up -d"

[[step]]
name = "verify"
kind = "healthcheck"
target = "app"
timeout = "60s"
```

Resolved order for the recipe above: `pull-code`, `build-image`, `up`, `migrate`,
`verify` — exactly what a hand-ordered file would produce, derived from data instead of
having to be re-typed in the right order every time.

An unknown `depends_on` target, or a dependency cycle, is a load error (`loadRecipe`
throws) — the sort never silently drops or guesses an order. A duplicate step `name` in
the same recipe is also a load error.

## Behaviour change in 0.4.0: a passing check no longer ends the run

A successful `healthcheck` or `http-probe` step used to exit the whole run, silently skipping every
later step. Each now runs in its own subshell and the run continues. Check a recipe with steps
behind one before its first run on 0.4.0 (`recipe migrate` lists them as `now_runs_after_probe`).

## `[rollback]`

```toml
[rollback]
strategy = "previous-tag"         # or "compose-file"
tag = "v1.2.2"                    # required for "previous-tag"
# file = "docker-compose.prev.yml"  # required for "compose-file" instead
```

`deploy rollback` first restores the images a `snapshot-tag` step recorded (format 2, see
`recipes-v2.md`). With no record for the alias it runs this block, and with no block either it
**refuses** (`VALIDATION_ERROR`): a guessed rollback on a production deploy is worse than no
rollback command at all.

- `previous-tag` runs `cd <workdir> && IMAGE_TAG=<tag> docker compose up -d`.
- `compose-file` runs `cd <workdir> && docker compose -f <file> up -d`.

## `--dry-run` — the plan shape

`deploy run <recipe> --dry-run` executes nothing and needs no `--yes`: it calls
`planRecipe(recipe)` locally and returns the fully resolved plan as the envelope's `data`:

```json
{
  "recipe": "demo",
  "alias": "web-01",
  "workdir": "/opt/myapp",
  "steps": [
    {
      "name": "pull-code",
      "kind": "shell",
      "mutates": true,
      "depends_on": null,
      "remote_command": "'sh' '-c' 'cd '\\''/opt/myapp'\\'' && git pull --ff-only'"
    }
  ]
}
```

Every step lists its resolved position, kind, whether it mutates, its `depends_on` (or
`null`), and the **exact** remote command that would run — read this before ever running
the real thing against a production recipe.

## Failure attribution — `failed_step`

`buildRunScript` wraps every step so a non-zero exit echoes a parseable marker
(`STEP_FAILURE_MARKER <index> <kind> <name>`) to **stdout** (never stderr — the transport
discards stderr entirely) before aborting the `&&` chain. `parseFailedStepMarker` recovers
that marker from `RawResult.stdout` on the failure path, and `deployRun`/`deployMigrate`
wire it as `shapeError`, so a `COMMAND_FAILED` envelope from `deploy run`/`deploy migrate`
carries:

```json
{ "failed_step": { "index": 2, "kind": "migrate", "name": "migrate" } }
```

Beside it: `steps[]` (every step's `status` and `duration_ms`), `run_id` on `deploy run`, and
`tail_stderr` (the last 20 lines / 2 KiB of stderr, scrubbed). Resume with `--from-step`, run with
`--detach` and read with `deploy wait`: `recipes-v2.md` ("Run lifecycle"), which applies to format 1
too except the snapshot steps. A step may set `idempotent = true` so `--from-step` can skip it
without a record that it succeeded.

Never guess which step broke from the raw combined output alone — read `data.failed_step`
first.

## `deploy migrate`

Runs **only** the `migrate`-kind steps of a recipe, in their already-resolved order — this
is what makes "migrations need a rebuild first" actually safe to automate: `deploy migrate`
on the recipe above still runs after `up` because the dependency order was resolved once,
at load time, and both `deploy run` and `deploy migrate` reuse it. A recipe with zero
`migrate` steps makes `deploy migrate` refuse (`buildMigrateScript` throws).

## `deploy list` and `deploy gc`

`deploy list` reads every recipe file (`.sshepherd/` of the working directory and
`~/.config/sshepherd/recipes/`, or only `SSHEPHERD_RECIPES_DIR` when set) and opens no ssh
connection. Each row has `run_count` (runs this machine recorded, at most 20 per recipe),
`last_run`, `modified_at` and `stale`; `--stale` keeps the stale rows. Run history starts with
0.4.0, so a recipe not run since reads `run_count: 0, last_run: null`. Only `deploy run`
records history: a recipe used just through `deploy migrate`, `status` or `logs` looks never run.

A recipe is stale when it has neither a run nor a file edit within `--older-than <n>d`
(1d-3650d, default 60d). Copying a recipes directory with `cp -R` resets file ages; `cp -Rp`
keeps them.

`deploy gc` is a dry run unless `--yes` (`--dry-run` wins over `--yes`). With `--yes` it moves
each stale recipe of the user recipes directory to `.archive/` inside it (a taken name gets a
time stamp; nothing is ever deleted or overwritten; move the file back to restore it) and trims
run state files holding more than 20 entries. `.sshepherd/` recipes, symbolic links and files
that are not TOML stay where they are (`skipped`).

If a move fails (permissions, a full disk, `.archive/` not a directory on the same filesystem),
`gc` stops there with `VALIDATION_ERROR` (exit 2): `data.archive` lists what already moved,
`data.failed` names the recipe and the filesystem error code, later recipes are not tried and run
records are not trimmed. A failed trim of run records also answers with the moves in `data`.

`--alias <alias>` also prunes `$HOME/.local/state/sshepherd/runs/<run_id>/` on that host: only
run-id directories in which nothing was written within the age, at most 200 per call
(`host_runs.more`), under the alias lock with `--yes`. The host is read by the default preview (neither `--yes` nor
`--dry-run`) and by `--yes`; an explicit `--dry-run` never opens ssh and lists this machine only. Their logs are gone afterwards, and
`deploy wait` on such a run reports no log.

## `--timeout` — overriding the whole-recipe budget

`deploy run`/`deploy migrate` default to a 300s whole-recipe timeout (`DEPLOY_TIMEOUT_SEC`
in `src/limits.ts`), wrapped as a remote `timeout -k 10 <N> <script>`. That
budget covers **the entire recipe**, not per-step — a multi-step recipe with one slow
statement (a big migration, a slow build) can eat the whole thing on that one step. When a
step is known to be slow ahead of time, pass `--timeout <seconds>` to raise the ceiling
(clamped to 3600s) instead of retrying the same fixed budget blind:

```bash
sshepherd deploy run big-migration --timeout 900 --yes
```

A `SSH_TRANSPORT_ERROR`/`COMMAND_TIMEOUT` on a `deploy run` carries **zero signal** about
how close the step was to finishing — treat it as "raise `--timeout` and look at what's
actually happening server-side," not as "the recipe is broken."

## Lock, run state and recovery

A recipe run holds the alias's remote lock, so a second change through that alias is `LOCK_HELD`
and runs nothing (see `transport.md`).

Run history and snapshots live on the machine that deployed, in `runs/<recipe>.json` under the state
directory (`<recipe>` is the exact name, with characters outside `[a-z0-9._-]` written as `%XX`).
When that file cannot be read, `deploy run`, `wait`, `rollback`, `list` and `gc` refuse
with `RUN_STATE_CORRUPT` and leave it untouched. Recover by restoring the file `error.hint` names,
or by moving it aside: the history starts over, and `rollback` then has no recorded snapshot (it
runs the `[rollback]` block or refuses).

## Idle-connection drops (`SSH_TRANSPORT_ERROR` around ~140s) and orphaned remote processes

Two related gotchas, both caused real incidents before the fix:

**Idle timeout.** A long remote command that produces no stdout/stderr for minutes (a quiet
SQL `DELETE`, a slow build with no output) can look "idle" to network middleboxes (cloud
NAT gateways, load balancers, stateful firewalls — commonly a 120–150s idle window) even
though it's actively working. The middlebox silently drops the TCP session; `ssh` then
exits 255 with no useful stderr, which `classify()` reports as a generic
`SSH_TRANSPORT_ERROR` that has nothing to do with any timeout sshepherd itself set. Fixed
as of the version that added `ServerAliveInterval=15`/`ServerAliveCountMax=4` to the
ControlMaster — a keepalive every 15s (60s tolerance) keeps the session looking active
through a genuinely long, quiet command. If you still see this on an older build, that's
the missing keepalive, not a real network fault.

**A client-side timeout does not stop the remote process.** GNU `timeout <N> <cmd>` with no
escalation sends one SIGTERM to its direct child and gives up if that child (or something
inside it) ignores the signal. Critically: **`docker exec` does not forward signals into
the exec'd process inside the container** under sshepherd's non-tty invocation — a step
like `docker exec postgres psql -c "<slow DELETE>"` wrapped in `timeout 300 ...` can hit
the 300s wall, sshepherd reports `COMMAND_TIMEOUT`/exit 124, and the `psql` statement
**keeps running inside the container regardless**, fully unaware anything timed out.
`-k 10` (added alongside the fix above) guarantees the *local* `ssh`/`sh`/`timeout`
process tree actually dies, but it structurally cannot reach a process already running
inside a container's own namespace.

**What this means in practice:**
- Before retrying a `deploy run`/`deploy migrate` that just failed with a timeout-shaped
  error, check server-side for an orphaned process (e.g. `SELECT pid, query, now()-query_start
  FROM pg_stat_activity WHERE state != 'idle'` for a DB step) before running the recipe
  again — retrying blind piles up multiple orphaned attempts all competing for the same
  I/O, which makes the *next* attempt slower too, not faster.
- For a recipe step that runs something genuinely long and quiet inside a container, set a
  server-side timeout of its own (e.g. `SET statement_timeout = '120s'` before the SQL, or
  an application-level cancellation) — don't rely on sshepherd's wrapper to reach inside the
  container, because it can't.
- If a step really did just need more time and isn't stuck, `--timeout <seconds>` (above) is
  the fix, not a retry loop.
