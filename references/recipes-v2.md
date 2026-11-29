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
| `path-under-workdir` | none | declared and parsed now; a plan (`--dry-run`) shows it, a real run is refused until the host-side `realpath` check lands in the next release step |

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
- `${env:KEY}` is not a param and is left as written (reserved for the http step).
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

A param never names the program to run. `${name}` in command position is refused at load: the
first word of a simple command (the start of `run`, after `;`, `&&`, `||`, `|`, `(`, `then`, `do`,
`else`, `!`, past any `NAME=value` assignments), and the word after `.`, `source`, `exec`, `command`,
`env`, `nohup`, `nice` (`-n N`), `timeout` (and its duration), `sudo` (`-n`, `-u U`), `stdbuf` or `setsid` and
their options. `${v} args`, `x; ${v}`, `. ${v}`, `exec ${v}`, `nice -n 5 ${v}` and `timeout 5 ${v}` refuse; `xargs`
is refused earlier, as a command that re-parses its arguments; `echo ${v}`, `timeout 5 echo ${v}` and
`IMAGE_TAG=${v} docker compose up` load. A `compose` run is read after `docker compose`, so
`up -d ${services}` loads.

A param must never reach a nested shell. A `run` holding a `${name}` is refused when any of its
commands parses an argument as shell a second time: `sh` `bash` `dash` `ash` `zsh` `ksh` with `-c`
(or any flag cluster holding `c`, such as `-lc`) or reading its script from stdin
(`echo ${tag} | sh`), `eval`, `ssh`, `xargs`, `watch`, `su`/`runuser` with `-c`/`--command`,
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
  `log`. The step returns before the build finishes: pair it with a later `wait-until` step (it arrives in the next release
  step) that waits on that log line before anything uses the built image.

A recipe holding `upload`, `image-load`, `snapshot-tag` or `build` returns `data.results` beside
`data.output`: one entry per such step, `{index, name, kind, ...}` with the fields above (`upload`:
`sha256`, `dest`; `image-load`: `sha256`). A failed run carries them in `error.data.results`, with
`error.data.failed_step`.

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
