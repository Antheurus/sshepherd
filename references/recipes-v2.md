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
`url` (http-probe); `workdir` and `[rollback]` are literal.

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

A param must never reach a nested shell. A `run` holding a `${name}` is refused when any of its
commands parses an argument as shell a second time: `sh` `bash` `dash` `ash` `zsh` `ksh` with `-c`
(or any flag cluster holding `c`, such as `-lc`) or reading its script from stdin
(`echo ${tag} | sh`), `eval`, `ssh`, `xargs`, `watch`, `su`/`runuser` with `-c`/`--command`,
`sudo -s`/`-i`, and a command named by an expansion with `-c` (`$SHELL -c ${tag}`). So
`sh -c ${tag}`, `sh -c 'printf %s ${tag}'` and `docker compose exec api sh -c ${tag}` all refuse at
load. Put the logic in a script on the host and pass the value to it as a word. A `run` with no
`${name}` is not scanned and loads as before.

## CLI

```
sshepherd deploy run swap --alias app-staging --param tag=v1.4.2 --param services=api,web --dry-run
sshepherd deploy run swap --alias app-staging --param tag=v1.4.2 --yes
```

`--param name=value` repeats, once per param (`deploy run` and `deploy migrate`). A list param
takes its items comma-separated in one `--param`. An unknown name is `INVALID_ARGS` listing the
declared names; a missing required param is `INVALID_ARGS` naming it; a value failing its type is
`INVALID_ARGS` naming the param and the expected type. The audit row keeps the param values only
inside the args sha256, never raw.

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
