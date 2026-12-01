---
name: sshepherd
description: >-
  Use this skill whenever the user mentions "sshepherd" by name, or wants to check on a remote server
  (health, disk, memory, CPU, ports, OOM history), inspect or restart docker/systemd services, tail
  remote logs, read or write remote config or env files, copy files, deploy or roll back via a named
  recipe, introspect or change a remote Postgres database, call a localhost API on a server, or audit
  SSH/security posture. Indonesian triggers: "cek server", "server gua kenapa", "servernya down",
  "disk penuh", "restart service", "liat log server", "deploy ke server", "rollback deploy",
  "ssh ke", "cek RAM server", "kenapa lemot servernya", "port apa aja yang kebuka". Use it instead
  of raw ssh: the agent only passes an ssh alias, pg-target or recipe name, and never sees a
  password, private key, host, user or port.
---

# sshepherd

A compiled CLI for server operations over SSH, driven by names only. `sshepherd` is installed to
`~/.local/bin` by `just release <version>` run in its repo; if it is not on `PATH`, `just build`
there and call `dist/sshepherd`. Output is one JSON `Envelope` per call; check `ok` first.

<!-- gen-skill:start (bun run gen-skill; do not edit by hand) -->
## Quick reference — 18 registry-driven groups (88 ops) + 1 `setup` group (7 sub-groups, 16 actions)

I want to … (the `#` note) → run (the command). `<x>` required, `[x]` optional; `--help` on any action lists every flag.

```bash
sshepherd hosts list                                           # see which aliases exist
sshepherd hosts test <alias> [--diagnose]                      # know why a server is unreachable
sshepherd hosts info <alias>                                   # know what the box is
sshepherd hosts disconnect [alias] [--all]                     # drop a reused connection
sshepherd hosts fingerprints <alias>                           # read the host key before trusting it
sshepherd hosts trust <alias> --fingerprint SHA256:<fp> --yes  # record a host key a human confirmed
sshepherd check overview <alias>                               # "is the server OK?" (start here)
sshepherd check mem <alias>                                    # low or leaking memory
sshepherd check disk <alias>                                   # a full disk
sshepherd check cpu <alias>                                    # high load
sshepherd check ports <alias>                                  # what is listening
sshepherd check oom-history <alias>                            # was something OOM-killed
sshepherd check kernel <alias>                                 # swap, overcommit, file limits
sshepherd services ps <alias>                                  # which containers run or keep restarting
sshepherd services stats <alias>                               # which container eats CPU or memory
sshepherd services inspect <alias> <container> [--fields networks,mounts] # one container in depth
sshepherd services compose-ps <alias> <file>                   # state of a compose file
sshepherd services healthcheck <alias> <container>             # is this container healthy
sshepherd services restart <alias> <container> --yes           # restart a container
sshepherd services systemctl-status <alias> <unit>             # state of a systemd unit
sshepherd services systemctl-start <alias> <unit> --yes        # start a unit
sshepherd services systemctl-stop <alias> <unit> --yes         # stop a unit
sshepherd services systemctl-restart <alias> <unit> --yes      # restart a unit
sshepherd services systemctl-reload <alias> <unit> --yes       # reload a unit
sshepherd logs docker <alias> <container> [--grep RE] [--since 60m] # container logs
sshepherd logs compose <alias> <project_dir>                   # logs of a whole compose project
sshepherd logs service <alias> <unit>                          # journal of a systemd unit
sshepherd logs docker-daemon <alias>                           # why Docker killed something
sshepherd logs nginx <alias> <stream>                          # nginx error or access log (stream: error|access)
sshepherd files ls <alias> <path>                              # list a directory
sshepherd files cat <alias> <path> [--lines 120:180] [--reveal KEY] # read a file, secrets masked
sshepherd files head <alias> <path>                            # first lines of a file
sshepherd files tail <alias> <path>                            # last lines of a file
sshepherd files grep <alias> <path> <pattern>                  # search files on the host
sshepherd files find <alias> <path> [--name '*.log']           # find files by name
sshepherd files download <alias> <path> <local_path>           # copy a file here without printing it
sshepherd files disk-usage <alias> <path>                      # how big a path is
sshepherd files upload <alias> <local_path> <remote_path> --yes # copy one file to the host
sshepherd files sync <alias> <local_path> <remote_path> --yes  # copy a directory (add/update, verified)
sshepherd env keys <alias> (--container C | --path FILE)       # which env keys are set (never values)
sshepherd env diff <alias> --path <path> --against <against>   # which env keys are missing
sshepherd config get <alias> <path>                            # read a server config
sshepherd config validate <alias> <path>                       # syntax-check it
sshepherd config put <alias> <path> --from FILE --yes          # replace it (backs up first)
sshepherd config reload <alias> <service> --yes                # apply it
sshepherd git head <alias> <path>                              # which commit is deployed
sshepherd git log <alias> <path>                               # recent commits there
sshepherd git diff-stat <alias> <path>                         # was anything edited on the server
sshepherd git pull <alias> <path> --yes                        # fast-forward the checkout
sshepherd http get <alias> <url> [--auth env:KEY@container=C]  # call a localhost API from the host
sshepherd http send <alias> <method> <url> [--json @body.json] --yes # POST/PUT/PATCH/DELETE to it
sshepherd wait for <alias> --until <until>                     # block until healthy / port / log line
sshepherd db list                                              # which database targets exist
sshepherd db tables <target>                                   # tables and their sizes
sshepherd db describe <target> <table>                         # columns, indexes, foreign keys
sshepherd db count <target> <table> [--where-eq col=val]       # count rows
sshepherd db query <target> <sql>                              # run one SELECT
sshepherd db migrations <target>                               # applied and pending migrations
sshepherd db activity <target>                                 # what is running or blocked now
sshepherd db connections <target>                              # are connections exhausted
sshepherd db slow <target>                                     # slowest queries
sshepherd db size <target>                                     # database sizes
sshepherd db exec <target> --file <file> [--allow-ddl] [--rollback] --yes # change data from a .sql file
sshepherd db backup <target> --yes                             # dump the database on the host
sshepherd db backup-verify <target>                            # prove a dump restores
sshepherd deploy list [--stale]                                # which recipes exist, which are stale
sshepherd deploy run <recipe> [--alias A] [--param k=v] [--detach] --yes # deploy (preview with --dry-run)
sshepherd deploy wait --run <run>                              # follow a --detach run
sshepherd deploy status <recipe>                               # what the deploy is running
sshepherd deploy logs <recipe>                                 # logs of the deployed project
sshepherd deploy migrate <recipe> --yes                        # run only the migration steps
sshepherd deploy rollback <recipe> --yes                       # go back to the previous images
sshepherd deploy gc --yes                                      # archive stale recipes (never deletes)
sshepherd probe run <probe> [--alias A] [--param k=v]          # run a saved read-only diagnosis
sshepherd recipe lint [recipe] [--all]                         # check recipe files
sshepherd recipe migrate [probe] (--dry-run | --out DIR)       # upgrade recipe config
sshepherd exec list <alias>                                    # which custom commands are declared
sshepherd exec run <alias> <name> [--param k=v]                # run a declared read-only command
sshepherd exec change <alias> <name> [--param k=v] --yes       # run a declared mutating command
sshepherd security ssh-audit <alias>                           # how hardened sshd is
sshepherd security listeners <alias>                           # attack surface: sockets and owners
sshepherd security authorized-keys <alias>                     # who can log in
sshepherd security fail2ban <alias>                            # banned IPs per jail
sshepherd security harden <alias> --yes                        # apply safe sshd hardening
sshepherd tunnel open <alias> --kind <kind> --remote localhost:5432 --yes # reach a remote port locally
sshepherd tunnel list                                          # open tunnels (also prunes expired ones)
sshepherd tunnel close <id> --yes                              # close one
sshepherd audit tail [--alias A] [--op "deploy run"]           # what was run, and how it ended
sshepherd setup host add <alias> --host H --user U --yes       # add a new server in one command
sshepherd setup ssh-alias adopt-env <dir> --yes                # import SSH_* from a project .env
sshepherd setup ssh-alias register <alias> --host H --user U --yes # declare an alias
sshepherd setup ssh-alias keygen <alias> --yes                 # create its key
sshepherd setup ssh-alias install <alias> --yes                # install the key (human types)
sshepherd setup ssh-alias list                                 # alias names
sshepherd setup ssh-alias status <alias>                       # does the alias have a key
sshepherd setup ssh-alias update <alias> --port N --yes        # change host/port
sshepherd setup ssh-alias remove <alias> --yes                 # delete the alias
sshepherd setup db-target scaffold <name> --alias A --yes ...  # add a database target
sshepherd setup db-target ro-role <name> --print-sql           # SQL for the read-only role
sshepherd setup db-target discover <alias>                     # find postgres containers
sshepherd setup config-allowlist scaffold <alias> --paths P --yes # allow config paths
sshepherd setup files-allowlist scaffold <alias> --paths P --yes # allow files paths
sshepherd setup reveal-allowlist scaffold <alias> --keys K --yes # allow --reveal keys
sshepherd setup deploy-recipe scaffold <name> --alias A --workdir D --yes # start a recipe
```
<!-- gen-skill:end -->

## Rules

- **Zero knowledge.** Pass names only. They are declared beforehand in `~/.ssh/config` and `~/.config/sshepherd/`. No op takes or returns a host, user, port, password or key (one exception: `setup ssh-alias status`, which echoes what `register` was given).
- **No raw exec; named exec instead.** There is no free-text command form. For something no op covers, a human declares a typed command in `~/.config/sshepherd/exec/<alias>.toml`, a probe, or a recipe step. Plain `ssh <alias>` stays the human's break-glass.
- **A read-only exec def or probe** that unmistakably writes is refused; one sshepherd cannot vouch for **runs** with `EXEC_READONLY_UNVERIFIED` / `PROBE_READONLY_UNVERIFIED` (`strict_readonly = true` refuses instead, exec only). The judge reads the text, scripts handed to interpreters included; it is not a sandbox.
- **`--yes` confirms a change** (never prompted); add it only once the human approved. **`--dry-run` never executes:** a plan, or `DRY_RUN_UNSUPPORTED` before ssh. `db exec --rollback` is not a preview: it runs for real, then rolls back.
- **One change per alias at a time** (remote lock): `LOCK_HELD` means nothing ran.
- **`SSHEPHERD_PROFILE=read|deploy|admin`** caps the caller (unset = `admin`). Run verifier subagents with `read`; never raise your own.
- **Host keys are strict.** `HOST_KEY_UNKNOWN`/`CHANGED`: `hosts fingerprints`, a human confirms, then `hosts trust --fingerprint SHA256:... --yes` (`--all-types` records the host's other key types too).
- **Files, config and `--reveal` are fail-closed** on per-alias allowlists; secret-shaped files and values are masked.
- **Deploys:** read `data.failed_step` before retrying. A passing `healthcheck`/`http-probe` step no longer skips later steps. `rollback` restores recorded snapshot images, else the `[rollback]` block, else refuses. `--detach` needs `mkfifo` and `awk` on the host.
- `config put` backs the file up first. `security harden` keeps your auth method unless `--keep-session=false`. `setup ssh-alias install` opens a browser form: a human types the credential, never the agent.

Any op also takes `--timeout <sec>` (1-3600), `--max-bytes <n>`, `--fields <a,b.c>`, `--limit <n>`, `--pretty`.

## Errors

Every failure carries `error.{code, message, hint, retryable}` and often `next` (an exact command) and `did_you_mean`. Exit `0` ok, `1` ran and failed, `2` your command or config is wrong. All codes: `references/output-shapes.md`.

| Code | Do |
|---|---|
| `CONFIRMATION_REQUIRED` / `PROFILE_DENIED` | ask the human; do not work around it |
| `COMMAND_FAILED` | read `error.remote_exit`, `error.stderr_tail`, `data` |
| `COMMAND_TIMEOUT` | the remote work may still be running (a process inside a container is not killed); check before retrying |
| `LOCK_HELD` | wait for `error.data.holder_run_id`. Not retryable when the message says the lock could not be created (`/tmp` on the host unwritable or full) |
| `RECIPE_NAME_CONFLICT` / `RUN_STATE_CORRUPT` | give one listed file its own `name` / restore the state file `error.hint` names, or move it aside |
| `HOST_KEY_FINGERPRINT_MISMATCH` | the fingerprint passed matches no key the host presents; compare with the provider console |
| `KNOWN_HOSTS_UNWRITABLE` | make the alias's `known_hosts` writable, then `hosts trust` again |

## References (read on demand)

- `references/output-shapes.md` — envelope, flags, scrubber, audit log, every error code. Read before parsing `data`.
- `references/transport.md` — zero-knowledge model, connection reuse, lock, profiles, host keys.
- `references/recipes.md`, `references/recipes-v2.md` — recipes, probes, lint, migrate, rollback, detach, params.
- `references/exec.md` — named exec definitions and what a read-only one may run.
- `references/db.md` — pg-targets, read-only layers, `db exec`/`backup` (`targets.example.toml`).
- `references/incidents.md` — why `setup install`, `files download`, the allowlists and tunnels behave as they do.
