# Deploy recipes — format 2

Format 2 adds typed `[params]`, `${name}` substitution at plan time, and a header that lets one
recipe run on several aliases. Everything in [recipes.md](recipes.md) (lookup, step kinds,
`depends_on`, `[rollback]`) still holds. A recipe without `format = 2` is format 1 and loads,
plans and runs exactly as before: no substitution, and any `--param` is refused with
`INVALID_ARGS` ("format-1 recipes take no params").

## Header

```toml
format = 2
name = "swap"
hosts = ["app-staging", "app-prod"]   # or: alias = "app-prod"   or: alias = "*"
workdir = "/opt/app"
description = "Pull a tagged image for the named services and recreate them"
```

| Field | Meaning |
|---|---|
| `alias = "<one>"` | Runs on that alias only, as in format 1. `--alias` may be omitted. |
| `hosts = ["a", "b"]` | Runs on any alias in the list (at most 64). `--alias <one of them>` is required. |
| `alias = "*"` | Runs on whatever alias `--alias` names. `--alias` is required. |

`alias` and `hosts` together are refused. The alias is always one per call: there is no fan-out
over the list. Every `deploy` action (`run`, `migrate`, `status`, `logs`, `rollback`) takes
`--alias`; on a single-alias recipe a different `--alias` is `INVALID_ARGS`.

## `[params]`

```toml
[params.tag]
type = "string"
pattern = "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
required = true

[params.services]
type = "list"
items = { type = "enum", values = ["api", "web", "worker"] }
default = "api,web"

[params.settle]
type = "duration"
default = "5s"

[params.port]
type = "int"
min = 1
max = 65535
default = 8080
```

At most 16 params; names are letters, digits and `_`, starting with a letter or `_`, at most 32
characters. A param with no `default` is required; `required = true` with a default, or
`required = false` without one, is refused. A default is checked like a passed value when the file
is read. An unknown field for the type is refused.

| `type` | Fields | Accepts |
|---|---|---|
| `int` | `min`, `max` (whole numbers, default 0 and 2^53-1) | digits only: no sign, no leading zero except `0` itself, within `min..max` |
| `enum` | `values` (non-empty list) | exactly one of `values` |
| `duration` | none | a whole number plus `s`, `m` or `h` (`30s`, `5m`, `2h`), no leading zero, at most 24h |
| `string` | `pattern` (required) | values matching `pattern`, which must be written anchored, `^...$`; it is compiled once, at load |
| `list` | `items` (a table: one of the types above) | comma-separated items, each checked against `items`; at most 32 items |
| `path-under-workdir` | none | a path relative to the workdir or absolute inside it, with no `.` or `..` segment; checked again on the host before any step (below) |

Every value, of every type: at most 512 bytes (a whole list value included), never empty, never
starting with `-` (it would be read as an option), and no NUL, line break, tab or other control
character. And, as `exec` holds every value (references/exec.md, "What every value passes
first"), no shell metacharacter: `;` `&` `|` a backtick `$` `<` `>` `(` `)` `{` `}` `[` `]` `*`
`?` `!` `~` `#`, a quote or a backslash. A list item, and a `default`, is held to the same rules.
A space is allowed; it stays inside the value's one word.

## Substitution

`${name}` is replaced when the plan is built, so `--dry-run` shows the commands with the values in
them. It is substituted in a step's `run` (shell, compose, migrate), `target` (healthcheck) and
`url` (http-probe), and the typed fields of the deploy step kinds below; `workdir`, `source`, `script` and
`[rollback]` are literal.

- In `run`, each value lands as one word quoted with `shq`: `IMAGE_TAG=${tag}` with `tag=v1.4`
  becomes `IMAGE_TAG='v1.4'`, and `tag=a b` stays the one word `'a b'`. A list lands as one quoted
  word per item, separated by spaces.
- In `target` and `url`, the value is placed inside the field, and the whole field is then quoted
  as one word as before. A list param there is refused when the recipe loads.
- `$${...}` is a literal `${...}`; write a shell `${VAR:-x}` as `$${VAR:-x}`. Any other `$`
  (`$HOME`, `$(cmd)`) is shell text and is left alone.
- `${env:KEY}` is not a param: it is read on the host, in an `http` step's `headers` only (below).
- `${name}` naming a param `[params]` does not declare, or `${...}` that is not a param name, is
  refused when the recipe loads, naming the recipe, the step and the name.

### Where `${name}` may stand in a `run`

`shq` keeps a value one word only where the shell reads the quotes it adds. So when the recipe
loads, every `run` holding a `${name}` is scanned the way a POSIX shell reads it, and the recipe is
refused (naming the recipe, the step and the param) unless each `${name}` is part of a plain
unquoted word:

| Accepted | Refused, and why |
|---|---|
| `echo ${tag}` | `echo "${tag}"`: inside `"..."` the added quotes are literal and `$(...)` in the value would run |
| `IMAGE_TAG=${tag} docker compose up -d` | `echo 'tag=${tag}'`: a quote in the value would close the `'...'` |
| `tar -xf app-${tag}.tar` (glued text) | `echo $(printf %s ${tag})`, `` echo `cat ${tag}` ``, `echo $(( ${n} + 1 ))`, `$${X:-${tag}}` |
| `printf '%s' "a b" ${tag}` (quotes elsewhere) | `echo \${tag}`: a `\` or `$` right before `${name}` |
| `bash ./deploy.sh ${tag}` (a script file) | an unterminated quote, or a heredoc / here-string (`<<`) in the same `run` |

Comments are read the way the shell reads them: an unquoted `#` that starts a word (at the start
of a line, or after a space, tab, `;`, `&`, `|`, `(`, `)`, `<` or `>`) begins a comment to the end
of the line (inside backticks, to the closing backtick), so a quote in `# it's the warm-up` opens
nothing. A `#` inside a word (`a#b`), inside quotes, after a `\` or in `$#` / `$${#X}` is text. A
`${name}` inside a comment is refused: the shell never reads it, so it can only mislead.

A param may not stand where the shell, or one of the runners below, takes the word as a program to
run; that is refused at load. The shell positions are the first word of a simple command (the start
of `run`, after a newline, `;`, `&&`, `||`, `|`, `&`, `(`, `then`, `do`, `else`, `!`, past any `NAME=value`
assignments). The runners, each skipping its own options, the values of the options listed, and the
plain words named before the program:

| Runner | The program is the word after |
|---|---|
| `.` `source` `exec` `command` `nohup` `setsid` `doas` (`-a` `-C` `-u`) `nice` (`-n`) `stdbuf` (`-i` `-o` `-e`) `env` (`-u` `-C`) `ionice` (`-c` `-n` `-p` `-P` `-u`) `unshare` (`-S` `-G` `-R` `-w` `--map-user` `--map-group` `--map-users` `--map-groups` `--propagation` `--setgroups` `--monotonic` `--boottime`) `nsenter` (`-t` `-S` `-G`) `setpriv` (`--reuid` `--regid` `--ruid` `--rgid` `--euid` `--egid` `--groups` `--inh-caps` `--ambient-caps` `--bounding-set` `--securebits` `--pdeathsig` `--selinux-label` `--apparmor-profile` `--landlock-access` `--landlock-rule` `--seccomp-filter`) `sudo` (`-u` `-g` `-h` `-p` `-C` `-D` `-r` `-t` `-T`) | the options |
| `timeout` (`-s` `-k`), `flock` (`-w` `-E`), `chroot` (`--userspec` `--groups`), `taskset`, `chrt` (`-T` `-P` `-D`) | the options and one word: the duration, lock file, new root, mask or priority |
| `su`, `runuser` (`-g` `-G` `-w`) | the options and the user; `runuser -u U` takes no user word |
| `find` | each `-exec`, `-execdir`, `-ok`, `-okdir` |
| `docker exec`, `docker container exec`, `docker run`, `docker compose exec`/`run`, `docker-compose exec`/`run` (each with its value-taking options from docker 29 `--help`, after the docker or compose global options) | the container, image or service |
| `kubectl exec` | `--` |

An option whose value is itself the program counts too: `su -s`/`runuser -s` (`--shell`), `env -S`
(`--split-string`), and `docker run`/`compose run` `--entrypoint`, as a separate word or attached
(`--shell=${v}`). Runners chain (`flock /tmp/l nice -n 5 ${v}`, `find . -exec sudo ${v} {} +`).
So `${v} args`, `x; ${v}`, `. ${v}`, `nice -n 5 ${v}`, `timeout 5 ${v}`, `flock /tmp/l ${v}`,
`find . -exec ${v} {} +`, `docker exec api ${v}`, `kubectl exec pod -- ${v}` and the compose run
`exec -T api ${v}` refuse, while `echo ${v}`, `timeout 5 echo ${v}`, `find . -name ${v}`,
`docker exec -e A=${v} api echo x`, `docker run --name ${v} img echo x` and
`IMAGE_TAG=${v} docker compose up` load. A `compose` run is read after `docker compose`, so
`up -d ${services}` loads. A program not listed here is not followed: `${name}` after it is an
argument.

A param must never reach a nested shell. A `run` holding a `${name}` is refused when any of its
commands parses an argument as shell a second time: `sh` `bash` `dash` `ash` `zsh` `ksh` with `-c`
(or any flag cluster holding `c`, such as `-lc`) or reading its script from stdin
(`echo ${tag} | sh`), `eval`, `ssh`, `xargs`, `watch`, `su`/`runuser`/`flock`/`script` with `-c`/`--command`,
`sudo -s`/`-i`, and a command named by an expansion with `-c` (`$SHELL -c ${tag}`). So
`sh -c ${tag}`, `sh -c 'printf %s ${tag}'` and `docker compose exec api sh -c ${tag}` all refuse at
load. Put the logic in a script on the host and pass the value to it as a word. A `run` with no
`${name}` is not scanned and loads as before.

## Deploy step kinds

Format 2 adds these kinds (a format-1 recipe naming one is refused with "needs format = 2"). Each
is typed: its fields are words, every word reaches the host quoted with `shq`, and none of them is
shell text. `${name}` works in `dest`, `image`, `service`, and each item of `services` and `args`:
a scalar lands inside the word, and a list param may stand only as a whole item (`["${services}"]`),
filling one word per value.

| Kind | Fields | Runs on the host |
|---|---|---|
| `upload` | `source`, `dest`, `mode` (optional, e.g. `"0640"`), `sha256` (optional pin) | the staged file checked against its sha256, written through a temp file beside `dest` and renamed over it, then its sha256 checked again in place |
| `image-load` | `source`, `sha256` (optional pin) | the staged tar checked against its sha256, then `docker load -i` |
| `snapshot-tag` | `image` | tags the image in use now as `<repo>:pre-<run_id>`, and records it locally (below) |
| `recreate` | `services` (list) | `docker compose up -d --no-deps --force-recreate <services>` in `workdir` |
| `build` | `services` (list) | starts `docker compose build <services>` detached and returns at once |
| `migrate` | `service` + `args` (list), or `run` / `script` as before | `docker compose run --rm <service> <args...>` in `workdir` |

- **`source`** is a path relative to the recipe file's directory; it must exist, be a regular file,
  and stay inside that directory once every symlink is resolved. It is literal: no `${name}`. At most
  128 MiB (`RECIPE_UPLOAD_MAX_BYTES`). The file is read and hashed when the recipe loads; the
  `--dry-run` plan shows `source: {path, sha256, size_bytes}` and never the contents.
- **`dest`** is a file path under `workdir`, relative to it or absolute inside it, with no `.`, `..`
  or `.git` segment; checked when the recipe loads and again once params fill it. On the host its
  parent directory is created and must resolve inside the workdir. With no `mode`, an overwritten
  file keeps its permission bits and a new one gets `0644`. No backup is kept.
- **Transfer.** Each source travels base64 in staging calls of 64 KiB (the `files sync` staging
  shape) into `/tmp/sshepherd-deploy-<run_id>/<step index>` before the lock is taken; the deploy
  script then runs under the alias's remote lock, checks every staged file's sha256 before it uses
  it, and removes the stage when it exits.
- **`snapshot-tag` `image`** holding `:` or `/` is an image reference with its tag (`app:current`),
  and the image it names now is tagged. Anything else is a compose service, and the image its
  running container was created from is tagged. The step's result carries `image_id` and `tag`.
- **`build`** writes the build's output to `$HOME/.local/state/sshepherd/runs/<run_id>/step-<index>.build.log`
  on the host (under `setsid` when the host has it, else `nohup`), and the log's last line is
  `__SSHEPHERD_BUILD_EXIT__ <status>` once the build ends. The step's result carries `pid` and
  `log`. The log keeps the first 1 MiB and the last 4 MiB of what compose prints; past the first
  MiB nothing new appears in it until the build ends. The step returns before the build finishes:
  pair it with a later `wait-until` step (`until = "build:<step name>"`) that waits on that log
  line before anything uses the built image.

A recipe holding `upload`, `image-load`, `snapshot-tag`, `build` or one of the executor kinds below returns `data.results` beside
`data.output`: one entry per such step, `{index, name, kind, ...}` with the fields above (`upload`:
`sha256`, `dest`; `image-load`: `sha256`). A failed run carries them in `error.data.results`, with
`error.data.failed_step`.

### Path params on the host

Before any step runs, under the alias's remote lock, every `path-under-workdir` value is resolved on
the host by the rules `exec` holds a path param to: `realpath -e` read through a sentinel, refused
when the result holds a line break, when it is not the resolved workdir or under it (a symlink out
is caught here), or when a directory on the way from `/` can be written by a user other than root
or the login user. A refusal is `VALIDATION_ERROR` naming the param and the reason, and no step
runs. The value is substituted as written; `deploy migrate` runs the same check and reports a
refusal in `error.data.path_refused`.

### Executor step kinds

These four run one of sshepherd's own on-host executors, never new transport or new shell, and
each lands in `data.results` (or `error.data.results` when a step fails).

| Kind | Fields | Runs |
|---|---|---|
| `sql` | `target` (a pg-target), `query` or `file` (under the recipe's directory, sha256-pinned like `script`), `mode = "read" \| "write"`, `max_rows` (default 200, `RECIPE_SQL_MAX_ROWS`), `timeout` (default 30 s, `RECIPE_SQL_TIMEOUT_SEC`) | read: the `db query` command (SELECT only, read-only transaction, row cap, `deny_columns` masking); write: the `db exec` command (one transaction as `write_role`, statement guards, DDL refused). The target must be on the run's alias. Result: `rows`, `row_count`, `truncated`, `masked_columns`; or `committed`, `row_count`, `statements`, `tables`, `sql_sha256`. |
| `http` | `url`, `method` (GET, HEAD, POST; default GET), `expect` (default 200), `extract` (a dot path into the JSON body, such as `data.items.0.id`), `headers` (one header: `{ X-Api-Key = "${env:KEY}" }` or `{ Authorization = "Bearer ${env:KEY}" }`), `json` (POST body) | the `http get` / `http send` script: a loopback URL or a `[<alias>.http] allow` entry; `KEY` read on the host from `<workdir>/.env` (which must be on files-allowlist.toml, as `--auth env:KEY@file=` needs), masked out of the body, and never returned; a cookie jar under the run's directory, removed when the step ends. A status other than `expect` fails the step. Result: `status`, `ms`, `headers_names`, `body_bytes`, `extract`. |
| `wait-until` | `until`: `url:<url>[:status=<code>]`, `port-open:<port>`, `file:<path under the workdir>` or `build:<build step>`; `timeout` (default 120 s, `RECIPE_WAIT_UNTIL_TIMEOUT_SEC`), `interval` (default 2 s, `WAIT_POLL_INTERVAL_SEC`); both at most 300 s | the `wait for` polling loop. `build:` waits for that step's log to end with `__SSHEPHERD_BUILD_EXIT__ <code>`; a non-zero code fails the step at once. Result: `met`, `attempts`, `elapsed_ms`, `last_state`. |
| `env-check` | `required` (key names), `file` (relative to the workdir, default `.env`) | `env keys`' dotenv reader on the host, which prints names and set/empty only. A key missing or empty fails the step. Result: `missing` (names, never values). |

`${name}` params work in an `http` step's `url`. SQL text never takes one: a `${...}` in `query`
or the `file` is refused at load, because the db executor has no bind variables to carry a value
and a param is never spliced into SQL. `--dry-run` shows each step's full command.

### The runs file

Every `snapshot-tag` that tagged an image is recorded in `runs/<recipe>.json` under the state
directory (`SSHEPHERD_STATE_DIR`, else `~/.local/state/sshepherd`), also when a later step failed,
since the tag exists either way. The newest record is last and the last 20 are kept
(`RECIPE_RUNS_KEEP`):

```json
{
  "recipe": "swap",
  "runs": [
    {
      "run_id": "01a225bd-aae3-7000-8ed9-5453e071fe06",
      "alias": "app-prod",
      "step": "snap",
      "image": "api",
      "image_id": "sha256:73aa...",
      "tag": "app-api:pre-01a225bd-aae3-7000-8ed9-5453e071fe06",
      "at": "2026-11-29T05:18:49.486Z"
    }
  ]
}
```

`run_id` is the run's audit-row `run_id`; `image` is the step's `image` as filled; `tag` is the full
reference to roll back to. The file is written whole through a temp file and renamed, mode 0600.

### `script` files

A `shell` or `migrate` step may say `script = "scripts/x.sh"` in place of `run` (one of the two),
with an optional `sha256` pin. The file follows `source`'s rules, is UTF-8 text of at most 32 KiB
(`RECIPE_SCRIPT_MAX_BYTES`), and is scanned when the recipe loads exactly as a `run` is, so every
placement rule above holds inside it. Its text runs as `sh -c '<script>'` in `workdir`, so a
multi-line script, its comments and its own `exit` stay inside the step. The plan shows
`script: {path, sha256}`. Every `script` and `source` file is hashed again just before the run is
sent: one that changed since the recipe was loaded and planned is refused (`VALIDATION_ERROR`) and
nothing is sent.

## CLI

```
sshepherd deploy run swap --alias app-staging --param tag=v1.4.2 --param services=api,web --dry-run
sshepherd deploy run swap --alias app-staging --param tag=v1.4.2 --yes
```

`--param name=value` repeats, once per param (`deploy run` and `deploy migrate`). A list param
takes its items comma-separated in one `--param`. An unknown name is `INVALID_ARGS` listing the
declared names; a missing required param is `INVALID_ARGS` naming it; a value failing its type is
`INVALID_ARGS` naming the param and the expected type. The audit row keeps the param values only
inside the args sha256, never raw. A `deploy run` / `deploy migrate` row (a `--dry-run` one too) also
carries `step_sha256`: the sha256 of each `script`, `upload` and `image-load` file, by step name, never the file.

## Example: one recipe for a swap pair

Two format-1 recipes that differ only in which service they recreate:

```toml
[[step]]
name = "up"
kind = "compose"
run = "up -d --no-deps api"
```

become one format-2 recipe with a list param:

```toml
format = 2
name = "swap"
alias = "app-prod"
workdir = "/opt/app"

[params.services]
type = "list"
items = { type = "enum", values = ["api", "web"] }

[[step]]
name = "up"
kind = "compose"
run = "up -d --no-deps ${services}"
```

`--param services=api`, `--param services=web` or `--param services=api,web`.

## Run lifecycle: step status, resume, detach, rollback

Every `deploy run` reports `data.run_id` and `data.steps[]` (`{index, name, kind, status,
duration_ms}`; status is `ok`, `failed`, `skipped`, `not_run`, `running` or `unknown`). A failed
run adds `data.failed_step` and `data.tail_stderr` (the last 20 lines / 2 KiB of the run's stderr,
scrubbed). Run state is kept on the machine that ran the deploy, the last 20 runs per recipe.

**Resume.** `--from-step <name> --run <run_id>` continues that run. Every step before `<name>` must
have succeeded in it with an unchanged definition (params included), or carry `idempotent = true`
in the recipe; otherwise the call is refused and nothing runs. A `snapshot-tag` that already
succeeded in the run is never tagged again.

**Detach.** `--detach` starts the run in its own session on the host and returns `run_id`. The
detached run holds the alias's remote lock until it ends, is stopped after 3600 s, and writes
`~/.local/state/sshepherd/runs/<run_id>/detach-<id>.log` ending in `__SSHEPHERD_RUN_EXIT__ <code>`.
Its output and its errors are capped separately, each keeping the first 1 MiB and the last 4 MiB
with a note of how many bytes were cut. The host needs `mkfifo` and `awk` for `--detach`.
`deploy wait --run <run_id> [--timeout 600]` polls every 2 s: success returns `status: "ok"`;
a failed step is `COMMAND_FAILED`; still running at the deadline is `COMMAND_TIMEOUT` (run `wait`
again); a process that vanished without an exit line is `COMMAND_FAILED` with `status: "died"`.
A detached run reports no `sql` rows and no `http` bodies. Its snapshot is recorded when `wait`
reads it, so `deploy rollback` refuses until then.

**Rollback.** `deploy rollback <recipe> [--run <run_id>]` points each snapshot's image reference
back at the recorded image id, force-recreates the services (the named service, or every service
whose container used the reference), and fails if a recreated container does not run that id. It
fails that way when compose now names another image for the service (a changed tag in `.env`):
restore the tag first. With no recorded snapshot the `[rollback]` block runs, as before.

