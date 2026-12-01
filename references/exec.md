# Named exec

`exec` runs a command sshepherd has no op for, and only one that a human declared in advance for
that alias. There is no free-text form and no `--script`: the agent names a definition and passes
typed values; it never writes the command line.

```bash
sshepherd exec list web-01
sshepherd exec web-01 app-artisan --param cmd=migrate:status        # = exec run (mutating = false)
sshepherd exec web-01 restart-worker --param c=worker --yes         # = exec change (mutating = true)
```

| Op | Takes | Profile | `--yes` | Audited |
|---|---|---|---|---|
| `exec run <alias> <name>` | definitions with `mutating = false`; refuses a mutating one | `read` | no | yes (it returns content) |
| `exec change <alias> <name>` | any definition | `deploy` | yes | yes, refusals included |
| `exec list <alias>` | — | `read` | no | no |

`exec <alias> <name>` reads the definition and picks `run` or `change` from its `mutating`. `exec run`
reads it again and refuses a mutating definition, so a file edited between the two reads can only
fail closed.

Each audit row of `exec run` and `exec change` names the definition (`exec_def`), as a `deploy`
row names its recipe; param values appear only in the args hash.

A read-only definition runs at the `read` profile on purpose: a `read` session is exactly what named
exec is meant to replace raw `docker exec` reads for. `mutating = false` is not taken on the author's
word: a definition declared so whose argv sshepherd knows writes is refused when it is checked, and
one it cannot confirm only reads (a program it does not read for writers, a listed program's verb or
option off its allowlist, an unlisted wrapper option or variable) runs with an
`EXEC_READONLY_UNVERIFIED` warning, or is refused under `strict_readonly = true` (see
[A read-only definition must not write](#a-read-only-definition-must-not-write-decision-d2),
[Warn by default](#warn-by-default-strict_readonly-refuses) and
[What a read-only definition can run](#what-a-read-only-definition-can-run)).

`--dry-run` never executes; plan or `DRY_RUN_UNSUPPORTED`. `exec run` and `exec change` return
their plan: the remote command, and for `exec run` also `alias` and `definition {name, argv,
container, read_only}` with the params bound; a definition that may write carries its warning.

## The definition file

`~/.config/sshepherd/exec/<alias>.toml` (`SSHEPHERD_EXEC_DIR` overrides the directory). It is refused
unless it is a regular file (not a symbolic link), owned by the user running sshepherd, and has no
group or other permission bits (`chmod 600`). It is read and checked whole on every call: one
malformed definition stops every definition of that alias.

```toml
[app-artisan]
summary = "Read-only artisan commands in the app container"
argv = ["php", "artisan", "{cmd}"]
mutating = false
allow_shell = true                  # php runs whatever artisan does; the human vouches these only read
container = "myapp"                 # optional: runs as docker exec myapp <argv>

[app-artisan.params.cmd]
type = "enum"
values = ["migrate:status", "route:list", "about"]

[show-config]
argv = ["cat", "{file}"]
mutating = false

[show-config.params.file]
type = "path"
under = "/opt/myapp/config"

[restart-worker]
argv = ["docker", "restart", "{c}"]
mutating = true

[restart-worker.params.c]
type = "container"
```

| Field | Required | Meaning |
|---|---|---|
| `argv` | yes | the command as an argv array, 1-64 elements; never one shell string. `argv[0]` is a literal program |
| `mutating` | yes | `true` sends it through `exec change` (`--yes`, profile `deploy`) |
| `summary` | no | shown by `exec list` |
| `container` | no | run inside this container; it must be in the alias's `containers = [...]` in `targets.toml` |
| `allow_shell` | no | `true` lets argv run a shell or interpreter (the list under [Code runners](#code-runners-need-allow_shell)), or take a param where [rule A7](#a-param-follows-only-a-data-only-program-rule-a7) refuses one (a wrapper or unlisted program as argv[0], an option not spelled exactly); off by default |
| `sudo_strict_writers` | no | `true` makes [decision A10](#sudo-decision-d1) trust only root and the target user as writers of a sudo `path` component, refusing a folder a system account (syslog, www-data) can change; off by default |
| `strict_readonly` | no | `true` refuses a `mutating = false` definition sshepherd cannot confirm only reads, instead of running it with a [warning](#warn-by-default-strict_readonly-refuses); off by default |
| `timeout` | no | this definition's budget in seconds, 1-1800 (default 120); `--timeout <sec>` on the call still overrides it, up to 3600 |
| `params.<name>` | no | at most 16, at most 7 of them `path`; each one must be used in argv |

A param fills one whole argv element, written exactly `"{name}"`. `"--file={name}"` is a definition
error: splicing a value into a larger string is how one value becomes two meanings.

### Param types

| `type` | Fields | A value passes when |
|---|---|---|
| `enum` | `values = [...]` | it is one of the values |
| `int` | `min`, `max` (whole numbers, 0 <= min <= max) | it is a whole number in range |
| `path` | `under = "/abs/dir"` | it is absolute, has no `.`/`..` segment, lies under `under`, AND its `realpath` on the host (inside the container when the definition names one) still lies under `realpath(under)` |
| `regex` | `pattern = '...'` | it matches the whole pattern. The pattern must compile on its own (every `(` and `[` closed), so a top-level `\|` can never escape the whole-value anchor |
| `container` | — | it is in the alias's declared `containers` |

`default` (any type) is used when the call omits the param, and is checked like a passed value when
the file is read. A param without a default is required.

## Code runners need `allow_shell`

The human writes the definition, so this list is defence in depth: it stops a value the agent
passes from becoming code in a program that would run it. A definition is refused
(`VALIDATION_ERROR`, no ssh call) unless it has `allow_shell = true` when its argv runs code.
Names match by basename, case-sensitive, with a version suffix dropped (`/usr/bin/python3.11` is
`python`, `php8.2` is `php`), at any position in argv, so `docker exec app perl -e ...` is caught
as well as `perl -e ...`.

One case warns instead of refusing. A `mutating = false` definition with no param, whose only code
runner is a language interpreter as the program itself (`awk "{print $1}" f`, `node -v`,
`python3 --version`), runs with `EXEC_READONLY_UNVERIFIED`; `strict_readonly = true` refuses it.
Shells, `ssh`, `watch`, `script`, code-running options (`find -exec`) and an interpreter behind
another runner (`docker exec app perl`) stay refused. Inline code that is plainly seen to write
(`system("rm ...")`, a pipe into `tee`, `os.remove(...)`) is refused either way.

| Refused | Programs |
|---|---|
| always | shells: `sh` `bash` `dash` `zsh` `ksh` `ksh93` `mksh` `lksh` `pdksh` `oksh` `rbash` `rksh` `posh` `yash` `hush` `ash` `fish` `csh` `tcsh` `busybox` (any applet, `busybox awk` included) `su` |
| always | interpreters: `perl` `python` (`python2`, `python3`, `python3.x`) `pypy` (`pypy3`) `ruby` `irb` `node` `nodejs` `deno` `bun` `lua` `tclsh` `wish` `expect` `awk` `gawk` `mawk` `nawk` `pwsh` `powershell` `Rscript`; `script` and `watch` (each runs its command through `sh -c`); and `ssh` (its command runs in the remote shell) |
| with a code option | `php -r`/`-B`/`-R`/`-E` (and `--run`, `--process-begin`, `--process-code`, `--process-end`) before the script; `php artisan ...` runs |
| | `find` with `-exec`, `-execdir`, `-ok`, `-okdir` or `-delete` |
| | `git` with `-c` or `--exec-path`/`--config-env` before the subcommand, `--upload-pack`/`--receive-pack`/`--exec`/`--open-files-in-pager`, `grep -O`, or any `core.*` argument |
| | `tar` with `--to-command`, `--use-compress-program`, `--checkpoint-action`, `--info-script`, `--new-volume-script`, `--rsh-command`, `--rmt-command` (any unambiguous abbreviation), or `I`/`F` in a short-option cluster (`-I`, `-xIf`, old-style `xIf`) |
| | `rsync` with `-e`/`--rsh` or `--rsync-path`; `scp` with `-S`, `-o` or `-F` |
| | GNU `sed` whose script holds the `e` command or an `s///e` flag, or whose script (or `-f` file) is a param, or whose options are not all spelled exactly as in the `sed` row of the [data-only table](#a-param-follows-only-a-data-only-program-rule-a7) (an abbreviation such as `--expr`, `--line`, `--li`). The options are read by the same reader rule A7 uses, so a value-taking letter at the end of a cluster (`-nl 5`, `-sl 5`) consumes the next item and that item is never taken for the script. The script is found both ways sed can parse: GNU moving options past operands, and option parsing stopping at the first operand (under `POSIXLY_CORRECT`, from an `env` prefix or the host's login environment), so `["env", "POSIXLY_CORRECT=1", "sed", "-n", "1e id", "/etc/hostname", "-e", "p"]` is refused |
| | `env -S`/`--split-string` |
| | `sort --compress-program` (any unambiguous abbreviation): sort starts that program on its temporary files |
| | a literal `git` that another program would start (`nice git ...`, `timeout 30 git ...`, `nohup git ...`, `stdbuf -oL git ...`, `env GIT_DIR=... git ...`, `ionice git ...`): the git guardrails below are applied only where `git` itself is argv[0] or follows the sudo lead (`sudo [-n] [-u <user>] git ...`), since a wrapper in between can change git's environment (`env -i`, `env GIT_ALLOW_PROTOCOL=...`) or the repository it reads. A data-only program naming `git` as data (`grep git ...`) is not affected |

In a definition with no param, wrappers are followed to the program they start: `env` (options,
`-a`/`--argv0` included, and `NAME=value`), `nice`,
`timeout` (options, then the duration), `stdbuf`, `nohup`, `xargs` (`--eof`, `--replace` and
`--max-lines` take a value only as `=value`), `setsid`, `sudo` (options and
`NAME=value`), `doas`, `chroot` (options, then the new root). A wrapper whose program is a param
(`["env", "{prog}"]`) is refused — the caller would pick the program — and so are the wrappers that
start a shell themselves: `sudo -s`/`-i`/`--shell`/`--login`, `doas -s`, and `chroot <root>` with
no program.

A value is refused (`INVALID_ARGS`) when it names a shell or interpreter from the first two rows,
unless the definition has `allow_shell = true`.

### A param follows only a data-only program (rule A7)

The lists above name programs known to run code; no such list is ever complete (`ionice`,
`taskset`, `chrt`, `flock`, `runuser`, `setpriv`, `unshare`, `nsenter`, `time`, a site's own
script all start the program they are given), and a wrapper's own option parsing is one more
place a value can turn into a program (`xargs --max-lines`, `env -a`, GNU long-option
abbreviations). So a definition with a param, and without `allow_shell = true`, is refused
(`VALIDATION_ERROR`, no ssh call) unless all of this holds:

1. **argv[0] is a data-only program** (by basename, version suffix dropped), with no wrapper before
   it, except `sudo` in one of two literal shapes ([sudo](#sudo-decision-d1)). `nice`, `timeout`,
   `xargs`, `stdbuf`, `nohup`, `setsid`, `doas`, `chroot`, `ionice`, `flock`, `docker exec` and every
   program not in the table below need `allow_shell = true` as soon as the definition has a param. `env` is a wrapper like the others, `NAME=value` items
   included: `env POSIXLY_CORRECT=1` changes how the next program parses its arguments, so
   `["env", "LC_ALL=C", "grep", "-r", "x", "{dir}"]` needs `allow_shell = true` too.
2. **Every literal option is spelled exactly as one the program has.** Each program below has a
   table of its short letters and full long names; a long option written as an abbreviation
   (`--expr`, `--fi`, `--show`), an unknown option, or a value glued onto a long option that takes
   none is refused. A short cluster is read letter by letter (`-sh`, `-ne`), a value-taking letter
   consuming the rest of the cluster or the next item.
3. **A param is an operand or the value of a data option, never code.** A value starting with `-`
   is already refused, so a param is never itself an option. It may fill the value of an option
   that takes data (`tail -n {n}`, `du --max-depth {d}`, `find -name {pattern}`), never the value of
   one that reads code or a script: `sed -e`/`--expression`, `sed -f`/`--file`.
4. **No option after the first operand.** GNU getopt reads options anywhere, but under
   `POSIXLY_CORRECT` (set by an `env` prefix or by the host's own login environment) and in busybox
   and BSD tools option parsing stops at the first operand, so `["sed", "-n", "{s}", "{f}", "-e",
   "p"]` would hand `{s}` to sed as its script there. Every option, and `--`, comes before the first
   operand (`["sed", "-n", "-e", "p", "{f}"]`, `["cat", "-n", "{f}"]`); for `docker` and
   `systemctl` and `git`, before the first operand after the subcommand. `find` (its expression is
   not options) and `php` (everything after the script is the script's) keep their own rules.

| Data-only program | Options (exact spellings, `-x` short, `--name` long) and constraints |
|---|---|
| `cat` | `-AbeEnstTuv`; `--show-all` `--number-nonblank` `--show-ends` `--number` `--squeeze-blank` `--show-tabs` `--show-nonprinting` |
| `tac` | `-b` `-r` `-s V`; `--before` `--regex` `--separator V` |
| `head` | `-q` `-v` `-z` `-c V` `-n V`; `--quiet` `--silent` `--verbose` `--zero-terminated` `--bytes V` `--lines V` |
| `tail` | `-f` `-F` `-q` `-v` `-z` `-c V` `-n V` `-s V`; `--retry` `--quiet` `--silent` `--verbose` `--zero-terminated` `--bytes V` `--lines V` `--max-unchanged-stats V` `--pid V` `--sleep-interval V` `--follow[=V]` |
| `ls` | `-aAbBcCdDfFgGhHiklLmnNopqQrRsStuUvxXZ1` `-I V` `-T V` `-w V`; the GNU long names (`--all`, `--human-readable`, `--sort V`, `--color[=V]`, ...; see `DATA_PROGRAMS` in `src/ops/exec.ts`) |
| `du` | `-0abcDHhklLmPSsx` `-B V` `-d V` `-t V` `-X V`; `--null` `--all` `--apparent-size` `--bytes` `--total` `--dereference-args` `--human-readable` `--inodes` `--count-links` `--dereference` `--no-dereference` `--separate-dirs` `--si` `--summarize` `--one-file-system` `--block-size V` `--max-depth V` `--files0-from V` `--threshold V` `--time-style V` `--exclude-from V` `--exclude V` `--time[=V]` |
| `df` `stat` `wc` `zcat` `md5sum` `sha1sum` `sha256sum` `readlink` `realpath` `id` `uname` `uptime` `free` `ps` `touch` `mkdir` `rmdir` `rm` `cp` `mv` `ln` `chmod` `chown` `journalctl` | each its GNU coreutils / procps / systemd options, exact spellings only (the table per program is `DATA_PROGRAMS` in `src/ops/exec.ts`). Left out on purpose: `journalctl --vacuum-*`/`--rotate`/`--flush`/`-M`, mode-style `chmod -w` (write `chmod a-w`). `journalctl --cursor-file V` writes the cursor to V when it exits, so it is accepted only in a `mutating = true` definition. A `ps` param may only be the value of one of its data options (`-p`, `-o`, `-u`, `-C`, `--pid`, ...): procps reads a bare word as BSD options, and `["ps", "{x}"]` with `x=axeww` would print every process's environment. The writers here (`touch` ... `chown`, `sed -i`) need `mutating = true` (decision D2) |
| `grep` `egrep` `fgrep` | `-EFGPiywxzsvcLloqbHhnTZUarR` `-e V` `-f V` `-m V` `-A V` `-B V` `-C V` `-d V` `-D V`, the GNU long names, `--color[=V]`; `-e`/`-f` are data here (a pattern) |
| `echo` | `-n` `-e` `-E` |
| `sed` | `-n` `-E` `-r` `-s` `-u` `-z` `-b` `-l V` `-i[SUFFIX]`; `--quiet` `--silent` `--debug` `--posix` `--regexp-extended` `--separate` `--sandbox` `--unbuffered` `--null-data` `--follow-symlinks` `--binary` `--line-length V` `--in-place[=SUFFIX]`; `-e`/`--expression` and `-f`/`--file` read code, so their value must be literal. The script (every `-e`, or the first operand when there is none) must be literal and must not run a command or touch a file: no `e`, `r`, `R`, `w`, `W`, `s///e`, `s///w` |
| `find` | leading `-H` `-L` `-P` `-O0`..`-O3`; start points (a param may be one); then only these words: tests taking a value (a param may fill it) `-name` `-iname` `-path` `-ipath` `-wholename` `-iwholename` `-regex` `-iregex` `-regextype` `-lname` `-ilname` `-type` `-xtype` `-size` `-perm` `-user` `-group` `-uid` `-gid` `-links` `-inum` `-samefile` `-newer` `-anewer` `-cnewer` `-newerXY` `-atime` `-amin` `-ctime` `-cmin` `-mtime` `-mmin` `-used` `-fstype` `-maxdepth` `-mindepth` `-printf` `-files0-from`, and `-print` `-print0` `-ls` `-prune` `-quit` `-true` `-false` `-empty` `-readable` `-writable` `-executable` `-nouser` `-nogroup` `-xdev` `-mount` `-depth` `-daystart` `-follow` `-noleaf` `-ignore_readdir_race` `-noignore_readdir_race` `-not` `-and` `-or` `-a` `-o` `(` `)` `!` `,`. `-exec` `-execdir` `-ok` `-okdir` `-delete` `-fprint` `-fprint0` `-fprintf` `-fls` and any other word are refused |
| `php` | argv[1] is a literal script path, not an option and not a param (`php artisan {cmd}`, `php /srv/a.php {x}`); no php option at all (`-d`, `-n`, `-r`, `--`, ...). What follows the script is the script's own arguments |
| `docker` | argv[1] is one of `logs` `inspect` `ps` `stats` `top` `port` `diff` `history` `images` `restart` `start` `stop` `kill` `pause` `unpause` `wait`, written literally (no global option such as `-H`/`--context` before it); after it only that subcommand's options: `logs` `-f` `-t` `-n V` `--details` `--follow` `--timestamps` `--since V` `--tail V` `--until V`; `inspect` `-s` `-f V` `--size` `--format V` `--type V`; `ps` `-a` `-l` `-q` `-s` `-f V` `-n V` `--all` `--latest` `--no-trunc` `--quiet` `--size` `--filter V` `--format V` `--last V`; `stats` `-a` `--all` `--no-stream` `--no-trunc` `--format V`; `history` `-H` `-q` `--human` `--no-trunc` `--quiet` `--format V`; `images` `-a` `-q` `-f V` `--all` `--digests` `--no-trunc` `--quiet` `--filter V` `--format V`; `restart`/`stop` `-s V` `-t V` `--signal V` `--time V`; `start` `-a` `-i` `--attach` `--interactive` `--detach-keys V`; `kill` `-s V` `--signal V`; `top` `port` `diff` `pause` `unpause` `wait` none |
| `systemctl` | argv[1] is one of `status` `show` `cat` `is-active` `is-enabled` `is-failed` `list-units` `list-timers` `start` `stop` `restart` `try-restart` `reload` `reload-or-restart`, written literally (so `--user` comes after the verb); then `-a` `-q` `-l` `-n V` `-o V` `-p V` `-t V` `-P V` `--all` `--quiet` `--full` `--no-pager` `--no-legend` `--plain` `--value` `--now` `--no-block` `--no-ask-password` `--system` `--user` `--failed` `--show-types` `--lines V` `--output V` `--property V` `--type V` `--state V` `--job-mode V`. `-H`/`--host` and `-M`/`--machine` are refused |

| `git` | only `-C <literal directory>` (repeatable) before the subcommand: no `-c`, `--git-dir`, `--work-tree`, `--exec-path`, `--config-env`, no param there. The subcommand is written literally and is one of `log` `show` `diff` `status` `rev-parse` `ls-files` `ls-tree` `cat-file` `blame` `branch` `tag` `describe` `shortlog`; after it only that subcommand's options by exact spelling (`GIT_SUBCOMMANDS` in `src/ops/exec.ts`, each read in its git 2.39 manual), e.g. `log`/`show` `-n V` `--max-count V` `--since V` `--author V` `--grep V` `--format V` `-p` `--stat[=V]` `--name-only` `--oneline`. Refused there: `--output`, `--ext-diff`, `--textconv`, `-O<file>`, `--show-signature`, `--no-index`, `cat-file --filters`/`--batch*`, `describe --dirty`/`--broken`, `--recurse-submodules`, and every `branch`/`tag` option that deletes, moves, copies, creates, signs or verifies; a `branch`/`tag` operand is accepted only with `-l`/`--list`, since otherwise it names one to create. A param is an operand (a ref, a `ref:path` object, a path) or the value of a data option. `["git", "{sub}"]` is refused |

A command inside a container is declared with `container = "<name>"` and the program itself as
`argv[0]`, never as `docker exec <c> ...`. A definition with no param is not affected by this
rule: `["git", "log", "-n", "1"]` and `["nice", "-n", "10", "du", "-sh", "/srv"]` run.

### git runs with its config's commands switched off

Whenever a definition runs one of the read-only git subcommands above (with or without a param),
sshepherd, never the definition, wraps it in one `sh -c` that sets `GIT_PAGER=cat`,
`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_OPTIONAL_LOCKS=0` (so `git status` does
not rewrite the index), `GIT_TERMINAL_PROMPT=0`, `GIT_ALLOW_PROTOCOL=` (empty: no transport at all,
which a repository's own `protocol.<name>.allow` cannot widen the way it widens `-c
protocol.allow=never`, so a partial clone's lazy fetch of a missing object cannot start the
`remote.<name>.uploadpack` or `ext::` url its config names) and `GIT_NO_LAZY_FETCH=1` (git 2.44+
does not even try that fetch; older git ignores it), unsets `GIT_EXTERNAL_DIFF`,
`GIT_CONFIG_PARAMETERS` and `GIT_CONFIG_COUNT`, and runs git with `--no-pager -c core.fsmonitor=false
-c core.hooksPath=/dev/null -c core.pager=cat -c log.showSignature=false -c diff.external= -c
credential.helper= -c core.askPass= -c core.sshCommand= -c core.alternateRefsCommand= -c
protocol.allow=never -c gpg.program=false` (and the `gpg.openpgp`, `gpg.x509`, `gpg.ssh` programs),
the same set the git ops use. A repository's `.git/config` can also name drivers of its own
(`filter.<name>.clean|smudge|process`, run on worktree files by `status`, `diff` and `blame`;
`diff.<name>.textconv|command`, run by `log -p`, `show` and `diff`), so the script lists
`git config --list --name-only` first and empties each of those keys with one more `-c`, then adds
`--no-ext-diff --no-textconv` after `log`, `show` and `diff`, `--no-textconv` after `blame`, and
`--ignore-submodules=all` after `status` and `diff` (a submodule's config names drivers of its
own). A config that cannot be listed, or a driver whose name holds `=` (a `-c` cannot name it), is
refused (`VALIDATION_ERROR`, git does not run). A `git -C <dir>` path param is not useful on Linux:
the path guard hands git `/proc/self/fd/<n>/<name>`, which is outside the repository; use an
`enum` or `regex` param for a git path.

### sudo (decision D1)

A definition with a param may start with `sudo` in exactly one shape, written literally:
`["sudo", "<program>", ...]`, `["sudo", "-u", "<user>", "<program>", ...]`, each optionally with
`-n` right after `sudo` (`["sudo", "-n", "-u", "<user>", "<program>", ...]`). No other sudo option
(`-E`, `--preserve-env`, `-i`, `-s`, `-g`, `-C`, `-D`, `-R`, `-T`, `-h`, `--`), no
`NAME=value`, no param as the user, and no second wrapper (`sudo env ...`, `sudo timeout ...`,
`sudo sudo ...`) after it. The program after it must itself be data-only, and every rule above
applies to it. Every param of such a definition must be typed `path` (with its `under`), `int` or
`enum`; a `regex` or `container` param is refused (`VALIDATION_ERROR` naming the allowed types).
With a `path` param the login user's shell runs `sudo [-n] [-u <user>] realpath -e -- <value>` and
`sudo [-n] [-u <user>] realpath -e -- <under>`, requires the first result to lie under the second
(`VALIDATION_ERROR`, the program does not start, when it does not or when either cannot be
resolved), then runs `sudo [-n] [-u <user>] <program> ...` with the RESOLVED path in place of the
value. Both `realpath` calls run as the user the program runs as, so they see what it sees, and a
symbolic link under `under` that leads out of it is refused. The host's sudoers needs exactly the
program and `realpath` for that user, never `sh` (e.g. `limited ALL=(root) NOPASSWD:
/usr/bin/tail, /usr/bin/cat, /usr/bin/realpath`); a definition run with `-n` fails at once instead
of waiting for a password when the sudoers asks for one. sudo closes every descriptor above 2, so
the opened-directory step of [How a `path` value reaches the command](#how-a-path-value-reaches-the-command)
does not apply. Instead, decision A10: after both `realpath` calls the shell lists every component
of the resolved path (`/`, each directory down to the file's parent, and the file itself) with
`ls -ldn` and refuses (`VALIDATION_ERROR` naming the component, the program does not start) any
component owned by someone other than a trusted writer, writable by others, group-writable by a
group anyone but a trusted writer is in, or carrying an ACL (`+`). A trusted writer is root, the
target user, or a system account: a uid below the host's `UID_MIN` (read from `/etc/login.defs`,
1000 when the file is missing or names none, no system account at all when its value is not a
number) that `getent passwd` lists, and that is neither `nobody` nor uid 65534; a uid `getent
passwd` does not list is not trusted. Service accounts are not login users, so a stock Ubuntu
`/var/log` (`root:syslog 0775`) and `/var/log/nginx` (owned by `www-data`) read through sudo, while
a folder a login user (uid at or above `UID_MIN`) can write stays refused. The trade-off: a
compromised service account could still race a read in a folder it owns; `sudo_strict_writers =
true` on the definition closes that by trusting root and the target user only (and does not read
`/etc/login.defs`). A group's members are read
on the host in the same shell: the member names of EVERY group entry with that gid (the line
`getent group <gid>` returns, which proves the gid exists, and every line of `getent group` with no
key, since `getent group <gid>` stops at the first of two lines sharing a gid), each line read by
position as `name:password:gid:members` (musl prints `svc:!:1001` with no fourth field when the
list is empty), and every user `getent passwd` gives that gid as its primary group (compared by
uid); a gid getent does not know, a failing or missing `getent` (either form), or any member that
is not a trusted writer (a member name is matched to its uid through `getent passwd`) means the
group is not trusted. The
login user lists first; a component it cannot list is accepted without a look only when its parent
is searchable by its owner alone or by a trusted group, and is otherwise listed by `sudo [-n] [-u
<user>] ls -ldn`, so that case needs `ls` in the sudoers, and is refused when neither can list it.
A user directory whose NSS source does not enumerate (`sssd` with `enumerate = false`) is missing
from `getent passwd`, so a primary-group member there stays unseen. Since nobody but a
trusted writer can then rename or replace anything on the path, the gap between the check and the
program's own open is closed against every login user; the trusted writers themselves stay outside
the guarantee. A `git` behind sudo keeps the earlier
shape (`sudo [-n] [-u <user>] sh -c '<git guardrails>; exec git ...'`), since sudo resets the
environment those guardrails set, so a host running one needs `sh` in its sudoers. Other wrappers, and every sudo shape other than these two, still need
`allow_shell = true` with a param; a definition with no param keeps the wrapper walk of
[Code runners](#code-runners-need-allow_shell).

**Behaviour change (fix S).** Decision A10 trusts system accounts (uid below `UID_MIN`, not
`nobody`) as writers beside root and the target user, so a sudo `path` param under a service-owned
log folder runs again; a definition that wants the earlier rule sets `sudo_strict_writers = true`.

**Behaviour change (fix I).** Before rule A7 a param could follow a program the wrappers above
started, and any option of a data-only program passed. Now a definition with a param behind
`nice`, `sudo`, `timeout`, `xargs`, `stdbuf`, `nohup`, `setsid`, `doas` or `chroot`, with a php
option before the script, with a docker global option, with `systemctl --user` before the verb, or
with an abbreviated or unlisted option needs `allow_shell = true` (or the value written into the
definition).

**Behaviour change (fix W).** A `mutating = false` definition sshepherd cannot confirm only reads
now runs with a warning instead of being refused. Wherever a note below says such a definition is
refused or needs `mutating = true` / `allow_shell = true`, that holds only for a known write, for a
code runner without `allow_shell`, and for a definition with `strict_readonly = true`.

**Behaviour change (fix N).** With `mutating = false`, curl takes only the options on the
read-only list in [decision D2](#a-read-only-definition-must-not-write-decision-d2), and sshepherd
runs it as `curl -q ...` so `~/.curlrc` is not read. A read-only curl definition can no longer pass
`-d`/`--data*`, `-F`, `-u`/`--user`, `-o`, `-O`, `-D`, `-c`, `-T`, `-K`, `--variable`, any
`--expand-<option>` but `--expand-header` and `--expand-url`, `--no-<option>`, an abbreviated
option or `--name=value`, a method other than GET/HEAD/OPTIONS, `-H @file`, or a `-w` format
calling a `%name{}` function such as `%header{`; it no longer reads the host's `~/.curlrc`.
Decision A10 no longer trusts a group because it is the target user's only group: a group-writable
component (or a group-searchable parent of a component the login user cannot list) is accepted only
when `getent` shows no member other than the target user, and refused when `getent` is missing.

**Behaviour change (fix M).** A sudo definition with a `path` param is refused when a component of
the resolved path can be changed by someone other than root or the target user (decision A10), and
a path whose resolved name holds a line break is refused on every path param. With `mutating =
false`, the curl writers listed under [decision D2](#a-read-only-definition-must-not-write-decision-d2) and
`-K`/`--config` are refused.

**Behaviour change (fix L).** A literal `git` behind a wrapper (`["nice", "-n", "5", "git", ...]`,
`["timeout", "30", "git", ...]`, `["env", "GIT_DIR=...", "git", ...]`) now needs `allow_shell =
true`; `sudo [-n] [-u <user>] git ...` keeps running with the git guardrails. A literal `sort
--compress-program=...` needs `allow_shell = true`. With `mutating = false`, `git describe
--dirty`/`--broken`, `uniq IN OUT`, `curl -o`/`-O`, `gzip` (and the other compressors) without
`-c`/`-t`/`-l`, `kill`/`pkill`/`killall`, `sysctl -w`, `date -s`, `ip addr add`/`ip link set` and
`logrotate` are refused. A sudo definition with a `path` param no longer runs `sudo sh -c`: the
host's sudoers needs `realpath` beside the program (and no longer needs `sh`), and `-n` is accepted
right after `sudo`. Every exec git run sets `GIT_ALLOW_PROTOCOL=` and `GIT_NO_LAZY_FETCH=1`.

**Behaviour change (fix K).** Decision D1: `git` and `sudo` take a param inside the rules above
without `allow_shell` (`["git", "-C", "/opt/app", "log", "-n", "{n}", "{ref}"]`,
`["sudo", "tail", "-n", "{n}", "{log}"]`); before, either needed `allow_shell = true`. Decision D2:
a definition declared `mutating = false` whose argv writes is refused (below). A literal `sed`
whose options are not spelled exactly (`--expr`, `--line`, `--li`) is now refused rather than
read by a second, looser reader, and `ps` takes a param only as an option's value.

**Behaviour change (fix J).** A definition with a param behind `env` now needs `allow_shell = true`,
`NAME=value` items alone included (`["env", "LC_ALL=C", "cat", "{file}"]`). An option written after
the first operand in a definition with a param is refused (`["sed", "{file}", "-e", "p"]`: write
`["sed", "-e", "p", "{file}"]`). `date` and `hostname` left the data-only list, since given an
operand each tries to set the clock or the host name: `["date", "{fmt}"]` and `["hostname", "{n}"]`
need `allow_shell = true`, while `["date", "+%F"]` and `["hostname"]` with no param still run. A
literal `sed` script that runs a command when sed stops parsing options at the first operand is
refused as well.

## A read-only definition must not write (decision D2)

This check reads the definition's text, under every shell reading and into scripts handed to
interpreters. It is not a sandbox: it catches an unmistakable write, not one built at run time.

A definition with `mutating = false` whose argv writes a file or changes the host is refused
(`VALIDATION_ERROR`, no ssh call) with "mark it mutating (then it needs --yes and is audited)", with
a param or without. What counts as a write is one table, `KNOWN_WRITE_FORMS` in
`src/known-writes.ts`, which `probe run` and `recipe lint` read too, so the same command gets the same
verdict in each. The program checked is the one argv's wrappers start (`nice rm ...`, `sudo rm ...`,
`ionice -c3 rm ...`, `flock /tmp/l rm ...`), and the same reading follows `sh -c "<script>"`,
`docker exec <c> ...` and `find -exec ...`. `allow_shell = true` does not lift it: `["sh", "-c",
"touch /srv/x"]` is refused. It lifts the warnings only, so a script that hides what it does
(`python3 -c ...`, a script file) runs, and the human who set `allow_shell` vouches for it.

**How the text is read.**

1. **Every reading.** Where bash, dash and busybox ash parse text differently (`((`, `[[`, `$'...'`,
   `&>`) it is read each way, and a write found under any of them refuses. One exception warns: a
   `>` inside what bash reads as one well-formed test or arithmetic (`[[ $a > b ]]`) is a
   comparison there and a redirect under dash.
2. **A script handed on is a script.** What a shell gets (`-c`, `-s`, heredoc, herestring, a pipe
   from `echo`, `printf` or `cat`, `<(...)`), and what `env -S`, `ip netns exec`, `su -c`,
   `sudo -s`, `ssh`, `watch`, `script -c`, `eval`, `trap`, `alias`, `tar --to-command`, `git -c`
   command settings, command variables (`GIT_EXTERNAL_DIFF=`, `PAGER=`), SQL shell escapes and
   `system("...")` in awk, python, perl, ruby, php or node hand on, is unescaped and judged the
   same way (to `PROBE_GUARD_MAX_DEPTH` levels).
3. **Certain or warned.** Nothing is reported only when every word was read with certainty. A
   script file, an unknown program, an unclosed quote, arguments filled at run time, or a value
   bash would run as an array subscript warns.

**Forms, not programs.** `tee` with no file (or `/dev/null`), `kill -0` and `kill -l`,
`wget -qO-` / `-O -` / `--spider`, `curl -o /dev/null` / `--output /dev/null`, `docker cp c:/f -`
and a SQL keyword inside a string literal are not writes.

**Only programs sshepherd reads (fixes O and Q).** Without `allow_shell`, a `mutating = false`
definition runs without a warning only a program of `READ_ONLY_PROGRAMS` (see "What a read-only
definition can run" below), alone or after the wrappers `env` `nice` `timeout` `stdbuf` `nohup`
`xargs` `setsid` `sudo` `doas`, each passed only the options on its table below (fix O2). Every other
program draws the warning naming it, because behind a program sshepherd does not parse
(`ionice -c3 curl -o x`, `flock /tmp/l sort -o x`, `taskset 1 gzip x`, `php artisan cache:clear`,
a site's own script) any writer runs unseen.

A wrapper that starts no program (`["env"]`, `["sudo", "-n", "-l"]`) runs. Behind a program sshepherd
does not know, any item naming a writer program counts as a write (`nsenter -t 1 -m rm ...`).

**Only listed wrapper options (fix O2).** Without `allow_shell`, a `mutating = false` definition
passes each wrapper without a warning only these options, spelled exactly (an abbreviation such as
`nice --adj=5` or a cluster such as `sudo -nE` is not read), each value in the shape named; any other
option, or a value of another shape, draws the warning naming the wrapper and the option (`sudo -e` /
`--edit`, which is sudoedit and writes, stays refused), because an unread option can
change what the wrapper does (`sudo -e cat /etc/x` is sudoedit, which writes `/etc/x`; `env -C` and
`sudo -D` move the directory every relative path names; `sudo -E` keeps the caller's whole
environment). The table is `READ_ONLY_WRAPPERS` in `src/ops/exec.ts`:

| Wrapper | Takes | Warned or refused examples |
|---|---|---|
| `sudo` | `-n`, `-u <user>` (a separate literal user, the sudo param rule's shape: no `-u<user>`), `--`, `NAME=value` from the variable list below, or exactly `sudo -n -l` (lists privileges, starts nothing) | `-e`/`--edit`, `-s`, `-i`, `-E`, `--preserve-env`, `-H`, `-g`, `-C`, `-D`/`--chdir`, `-R`/`--chroot`, `-l` in any other form |
| `doas` | `-n`, `-u <user>`, `--` | `-C`, `-s` |
| `env` | `NAME=value` from the variable list below, `--` | `-i`, `-u`, `-0`, `-S`/`--split-string` (re-parses a string, already refused as a code runner), `-C`/`--chdir`, `-P`, `-a`/`--argv0` |
| `nice` | `-n <niceness>`, `--adjustment=<niceness>` (an integer, at most two digits), `--` | `--adj=5`, `-5` |
| `timeout` | `-s <signal>` (`KILL`, `SIGTERM`, `9`), `-k <duration>`, `--preserve-status`, `--foreground`, `--`, then a `<duration>` operand (`5`, `2.5`, `30s`, `1m`) | the long value forms `--signal=`, `--kill-after=`, `-v`, a duration of any other shape |
| `stdbuf` | `-i`/`-o`/`-e <mode>`, separate or glued (`-oL`, `-o 0`, `-o 4K`), `--` | `--output=L` and the other long forms |
| `nohup` | `--` only | any option |
| `setsid` | `-w`, `--` | `-f`, `-c` |
| `xargs` | `-0`, `-r`, `-n <count>`, `--` (sshepherd starts the command with stdin closed, so xargs appends nothing) | `-a`/`--arg-file` (appends arguments read from a host file the writer check never sees), `-I`, `-i`, `-d`, `-E`, `-P`, `-s`, `-p`, `-o` |
| `chroot` | nothing: it changes what every later path names | every form |

**Only listed variables (fix O).** Without `allow_shell`, a `NAME=value` that `env` or `sudo` sets in
a `mutating = false` definition must be one of `LANG` `LANGUAGE` `LC_ALL` `LC_CTYPE` `LC_COLLATE`
`LC_MESSAGES` `LC_MONETARY` `LC_NUMERIC` `LC_TIME` `LC_ADDRESS` `LC_IDENTIFICATION`
`LC_MEASUREMENT` `LC_NAME` `LC_PAPER` `LC_TELEPHONE` `TZ` `TERM` `COLUMNS` `LINES` `NO_COLOR` (any
literal value), or `PAGER=cat`, `GIT_PAGER=cat`, `SYSTEMD_PAGER=cat` (exactly that value); any other
name draws the warning naming it, since it can make the program write or read a file it was not handed
(`SSLKEYLOGFILE=<file> curl` writes a TLS key log; `CURL_HOME`, `HOME` and `XDG_CONFIG_HOME` pick
the `.curlrc` curl reads; `GIT_*`, `LD_*`, `PATH`, `POSIXLY_CORRECT` likewise). The table is
`READ_ONLY_ENV` in `src/ops/exec.ts`.

Writers, refused in any `mutating = false` definition: the programs `rm` `rmdir` `unlink` `mv`
`cp` `ln` `link` `tee` `dd` `sponge` `truncate` `touch` `mkdir` `mknod` `mkfifo` `chmod` `chown`
`chgrp` `install` `shred` `split` `csplit` `patch` `wget` `logrotate`, and `kill` `pkill` `killall`
(each signals processes). Every program in `READ_ONLY_PROGRAMS` is held to its allowlist instead
("What a read-only definition can run" below). curl's is an allowlist because each list of curl's
writers missed one (curl 8.3 added an `--expand-<option>` form of every option). The list, long
names matched exactly (no abbreviation, no `--name=value`, no `--no-<name>`), short letters
alone or clustered: `-q`/`--disable`, `-s`/`--silent`, `-S`/`--show-error`, `-f`/`--fail`,
`--fail-with-body`, `-L`/`--location`, `--max-redirs N`, `-m`/`--max-time N`,
`--connect-timeout N`, `--retry N`, `-I`/`--head`, `-i`/`--include`, `-G`/`--get`,
`-X`/`--request` with `GET`, `HEAD` or `OPTIONS`, `-H`/`--header` and `--expand-header` with a
value not read from a file (`@file`), `-A`/`--user-agent`, `-e`/`--referer`, `-b`/`--cookie`,
`--compressed`, `-k`/`--insecure`, `-4`/`--ipv4`, `-6`/`--ipv6`, `--resolve`, `--noproxy`,
`-x`/`--proxy`, `--url`, `--expand-url`, `-w`/`--write-out` with a format not read from a file
and calling no `%name{}` function (`%{http_code}` reads, `%output{` writes a file),
`-v`/`--verbose`, `--trace-time`, `--ssl` and `-V`/`--version`; items after `--` are urls. The
`-X`, `-H` and `-w` values are written into the definition, never a param. `-u` is refused
(a password in argv), and `-k` and `-x` stay since neither writes. sshepherd adds `-q` right
after `curl`, since curl reads `~/.curlrc` (which can name `output`) unless `-q` comes first.

The same definitions with `mutating = true` pass this check and run through `exec change --yes`.

### Warn by default, `strict_readonly` refuses

A `mutating = false` definition that falls outside what sshepherd reads (an unlisted program, verb,
option, operand, wrapper option or variable, or a program named by its path) **runs**. Its envelope
carries `warnings: [{code: "EXEC_READONLY_UNVERIFIED", def, reason, message, hint}]`, the audit row
carries `warning_codes`, and the exit code is the command's own. The warning does not expire.
`strict_readonly = true` on the definition turns the same finding into `VALIDATION_ERROR` with no ssh
call.

A **known write is refused either way** (`VALIDATION_ERROR`), alone, behind a wrapper, inside `sh -c`,
`docker exec` or `find -exec`, or handed to an unknown program:

- the writer and signal programs above, and the host changers `reboot` `shutdown` `poweroff` `halt`
  `useradd` `userdel` `usermod` `groupadd` `groupdel` `passwd` `chpasswd` `mkfs*` `mkswap` `swapon`
  `swapoff` `rsync` `scp`;
- in a script, a redirection into anything but `/dev/null`, stdout or stderr;
- `perl -i` (also in a cluster, `-pi`; any other `perl` runs with the warning); `sed -i` and a script with `w`/`W`/`e`; `sort -o`/`--compress-program`; a second `uniq` operand;
  `find -delete`/`-fprint*`/`-fls`;
- `tar` that unpacks (except with `-O`) or creates or edits an archive file, and `--index-file`;
  `gzip`, `bzip2`, `xz`, `zstd` and their `un*` names given a file without `-c`, `-l` or `-t`;
  `zstd -o`;
- a state-changing `systemctl`, `docker`, `docker compose`, `kubectl`, `pm2`, `supervisorctl` or
  package-manager verb (`restart`, `up`, `delete`, `install`, ...), `service <name> restart`,
  `docker compose config -o`;
- a writing `git` subcommand (`push`, `pull`, `fetch`, `commit`, `reset`, `checkout`, ...), `git
  stash` other than `list`/`show`, `git branch`/`tag` that creates, moves or deletes, `--output`,
  `describe --dirty`;
- `curl` writing a file or sending a body or another method (`-o`, `-O`, `-D`, `-c`, `-T`, `-d`,
  `-F`, `-X POST`, `%output{`, ...);
- `ip add|del|set|flush|replace|-batch`; `sysctl -w`/`-p`/`-f`/`name=value`; `date -s` or a time to
  set; `hostname <name>`; `crontab` without `-l`, or with `-r`/`-e`; `ss -K`/`-D`; `dmesg -C`/`-c`/`-n`;
  `journalctl --vacuum-*`/`--rotate`/`--flush`/`--sync`/`--cursor-file`;
- SQL that writes given to `psql`, `mysql`, `mariadb` or `sqlite3`; `redis-cli` commands that change
  data; `php artisan migrate` and its like; `nginx` without `-t`, or with `-s`; `sudo -e`.

That list names what sshepherd recognises, not everything that can write: a human who needs the
guarantee sets `strict_readonly = true`.

**Behaviour change (fix O).** A `mutating = false` definition without `allow_shell` that runs a
program outside `READ_ONLY_PROGRAMS` (`php ...`, `ionice`, `flock`, `taskset`, `chrt`, `runuser`,
`jq`, `lsof`, `tr`, `cut`, `base64`, a site's own script such as `/opt/app/bin/report`) runs with a
warning; set `strict_readonly = true` to refuse it. So does one whose `env`/`sudo` sets a variable
outside `READ_ONLY_ENV` (`env POSIXLY_CORRECT=1 cat ...`, `env A=1 ...`). Decision A10 now reads
every group line sharing the gid, and accepts musl's member-less `name:!:gid` line instead of
refusing it.

**Behaviour change (fix O2).** A `mutating = false` definition without `allow_shell` that passes a
wrapper an option outside `READ_ONLY_WRAPPERS` (`sudo -E`, `sudo -H`, `sudo -D`, `env -i`, `env -u`,
`env -C`, `nice --adj=5`, `timeout --kill-after=1 5 ...`, `timeout --signal=KILL ...`,
`stdbuf --output=L`, `xargs -a <file>`, `xargs -I`, `chroot`) runs with a warning; set
`strict_readonly = true` to refuse it. `sudo -e`/`--edit` stays refused.

## What a read-only definition can run

A `mutating = false` definition runs a program from one table, `READ_ONLY_PROGRAMS` in
`src/ops/exec.ts` (fixes O and Q), alone or after the wrappers above. Every entry is one of two
kinds, and there is no writer denylist left: six audits in a row each found a writer that a
hand-kept list of writing options had missed.

- **A pure reader**, no option of which writes a file or changes the host: `cat` `tac` `head`
  `tail` `ls` `du` `df` `stat` `wc` `grep` `egrep` `fgrep` `zcat` `md5sum` `sha1sum` `sha256sum`
  `readlink` `realpath` `echo` `id` `uname` `uptime` `free` `ps` `pgrep` `whoami` `nproc` `sleep`
  `true`.
- **An allowlist**: the verbs (the first operand) and options a read-only run of the program
  takes. Anything else draws the warning naming the program and the option or verb, and a known
  write among it is refused (see [Warn by default](#warn-by-default-strict_readonly-refuses)).
  Options are matched by exact spelling: no GNU abbreviation, a `--name=value` form only
  where `--name=` is listed, a short cluster (`-tlnp`, `-rn`) only of options that take no value,
  optionally ending in one that takes the next item (`-nEe p`). A value must fit the shape named;
  a param may fill a value or an operand, its own type then holds it (a param never starts with
  `-`). Except where the table says "anywhere", every option comes before the first operand,
  because under POSIXLY_CORRECT or in busybox an option there is an operand (`uniq IN -c` would
  write a file named `-c`). git, curl and find keep their own allowlist readers.

Each program is named by its bare name, wrappers included: `/tmp/x/cat`, `/usr/bin/sudo -n cat`
and `sudo -n /bin/cat` draw the warning "give the bare program name, or set mutating = true /
allow_shell", since a path names any program whose basename merely spells a listed one. sshepherd
does not resolve paths. A path to a program outside the table (`/opt/app/bin/report`) is warned as
an unlisted program.

The allowlist is checked in an `allow_shell = true` definition too (`sed -i` with `allow_shell` is
still refused). A program outside the table under `allow_shell` is not read, as before.

| Program | Verbs | Options (value shape) | Operands | Warned or refused examples |
|---|---|---|---|---|
| `sed` | none | `-n` `-E` `-r` `-s` `-u` `-z`, `-e`/`--expression <script>`, `--expression=<script>`, `-l`/`--line-length <number>`, `--line-length=<number>`; anywhere | the script (when no `-e` comes first), then files | `-i`, `--in-place`, `-f`/`--file`, `--posix`, every other long option; a script with `e` `r` `R` `w` `W` `s///e` `s///w`, checked in every `-e` and in the first operand |
| `sort` | none | `-r` `-n` `-h` `-u` `-f` `-b` `-V` `-s` `-z` `-M`, `-k <key>`/`-k<key>` (`2`, `2,2`, `1.3n`), `-t <separator>`/`-t<separator>` (one character or `\0`) | files | `-o`, `--output`, `-T`, `-S`, `--compress-program`, `--files0-from`, `--random-source`, every long option |
| `uniq` | none | `-c` `-d` `-u` `-i` `-z`, `-f`/`-s`/`-w <number>` | at most one (no OUTPUT) | a second operand, an option after the operand, every long option |
| `find` | none | the find words of rule A7: leading `-H` `-L` `-P` `-O0`..`-O3`, then tests and actions on its list (`-name`, `-type`, `-mtime`, `-maxdepth`, `-print`, `-print0`, `-printf`, `-ls`, `-prune`, ...) | start points | `-exec`, `-execdir`, `-ok`, `-okdir`, `-delete`, `-fprint`, `-fprint0`, `-fprintf`, `-fls`, `-D`, every unlisted word |
| `journalctl` | none | `-u`/`--unit <unit>`, `--unit=`, `-n`/`--lines [count]` (`5`, `+5`, `all`, taken only when it fits), `--lines=`, `--since`/`--until <time>` and `=` forms, `-p <priority>` (`err`, `3`, `warning..err`), `--priority=`, `-o`/`--output <format>` (`short` `short-iso` `short-precise` `json` `json-pretty` `cat` `verbose`), `--output=`, `-b [boot]` (`0`, `-1`, a boot id), `-b<boot>`, `--grep <pattern>`, `--grep=`, `--cursor`/`--after-cursor <cursor>` and `=` forms, `--no-pager` `--utc` `--no-hostname` `-k` `--dmesg` `-r` `--reverse` `-x` `-q` | matches (`_PID=1`), paths | `-f` (never ends), `--vacuum-*`, `--rotate`, `--flush`, `--sync`, `--setup-keys`, `--update-catalog`, `--relinquish-var`, `--cursor-file`, `--file`, `-D`/`--directory`, `-o export` |
| `systemctl` | `status` `show` `cat` `is-active` `is-enabled` `is-failed` `list-units` `list-unit-files` `list-timers` (none lists units) | `--no-pager` `--no-legend` `--plain` `--full` `-l` `--all` `-a` `--quiet` `-q`, `-n`/`--lines <number>`, `-t`/`--type <list>`, `--state <list>`, `-o`/`--output <format>`, `-p`/`--property <list>`, and the `--lines=` `--type=` `--state=` `--output=` `--property=` forms; anywhere | units | every other verb (`enable`, `restart`, `list-dependencies`, `is-system-running`), every other option (`--message`, `--root`, `-H`, `-M`, `--boot-loader-entry`, `--reboot-argument`, `--drop-in`), so a value option can no longer shift the verb |
| `docker` | `ps` `logs` `inspect` `images` `stats` `version` `info` `top` `port` `compose`; no option before the verb | `ps`/`images`: `-a` `--all` `-q` `--quiet` `--no-trunc`, `--format <template>`, `-f`/`--filter <filter>` and `=` forms; `logs`: `--tail`/`-n <count or all>`, `--since`/`--until <time>`, `-t`/`--timestamps`; `inspect`: `--format`/`-f <template>`; `stats`: `--no-stream` `-a` `--all` `--no-trunc` `--format`; `version`/`info`: `--format`/`-f`; anywhere after the verb | `logs` one container, `top` one container (no ps options), `port` up to two, `ps`/`version`/`info` none | `exec`, `cp`, `export`, `save`, `events`, `diff`, `history`, `container ...`, `--context`, `-H`, `--config`, `logs -f` |
| `docker compose` | `ps` `logs` | before the verb `-f`/`--file <path>`, `-p`/`--project-name <name>`; `ps` as docker `ps`; `logs` as docker `logs` plus `--no-color` `--no-log-prefix` | services | `config` (its `-o` writes a file), `--file=`, every other verb |
| `ip` | `addr` `address` `link` `route` `rule` `neigh`, each with `show` `list` `ls` or nothing; `netns list` | before the object: `-j` `-br` `-4` `-6` `-s` `-d` `-c` `-o`, no cluster | words after the command (`dev lo`, `table main`) | `-batch`/`--batch`, `-b`, `-force`, `-n`, every other option; `add`, `del`, `set`, `flush`, `get`; `netns exec`; abbreviated objects (`ip a`) |
| `ss` | none | `-t` `-u` `-l` `-n` `-p` `-a` `-x` `-w` `-4` `-6` `-s` `-H` `-o` `-e` `-i` `-m`, clustered as `-tlnp` | the filter | `-K`/`--kill`, `-D`/`--diag`, every long option |
| `date` | none | `-u` `--utc` `-R` `--debug`, `-I[date|hours|minutes|seconds|ns]`, `-d <string>`, `--date=<string>` | at most one, a `+FORMAT` | `-s`/`--set`, `-f`/`--file` (only reads, refused to keep the list small), `-r`, a time to set |
| `hostname` | none | `-f` `-s` `-i` `-I` `-d` `-A` | none | an operand (sets the name), `-F`, `-b`, every long option |
| `sysctl` | none | `-a` `-n` `-e` `-N` `-q` `-b` | names with no `=` | `-w`, `-p`, `-f` (procps-ng's `-p`), `--load`, `--system`, `-r`, `name=value` |
| `crontab` | none | `-l` (required), `-u <user>` | none | `-r`, `-e`, `-i`, a file, `-u` without `-l` |
| `git` | the read-only subcommands of rule A7 | as rule A7 and decision D1, unchanged | as there | as there; a path-qualified `git` and a git behind a wrapper are refused as above |
| `curl` | none | the list in decision D2 above, unchanged | urls | as there |

`tar`, `gzip`/`gunzip`, `xz`/`unxz`, `bzip2`/`bunzip2` and `zstd`/`unzstd` left the table: each
wrote through an option the writer list had missed (`tar --index-file`, `zstd -c -o FILE`), so a
definition running one to list or stream runs with a warning (set `strict_readonly = true` to refuse
it) and one that writes files is refused as a known write. `zcat` stays, as a pure reader of gzip input to stdout.

A systemctl unit is never read as a program: `systemctl status ssh` used to be refused because
`ssh` is on the interpreter list, which sshepherd checked against every literal item. The items
after the verb of the systemctl that argv's wrappers start are now skipped by that check (in any
definition, `mutating = true` too, so `systemctl restart ssh` no longer needs `allow_shell`); the
verb itself and every item before it are still checked.

**Behaviour change (fix Q).** A `mutating = false` definition runs with a warning (set
`strict_readonly = true` to refuse it; known writes are refused either way) when it:

- names any program or wrapper by a path (`/usr/bin/cat`, `/usr/bin/sudo`, `sudo /bin/cat`);
- runs `tar`, `gzip`, `gunzip`, `xz`, `unxz`, `bzip2`, `bunzip2`, `zstd` or `unzstd` in any form
  (`tar -tf`, `gzip -c` included);
- passes `sed`, `sort`, `uniq`, `journalctl`, `systemctl`, `docker`, `ip`, `ss`, `date`,
  `hostname`, `sysctl` or `crontab` an option, verb or operand outside the table above, among them
  `sed -f`, `sed --posix`, a sed script with `r`/`R`, `sort -S`/`-T`, `uniq --count`, `journalctl
  -f`/`--file`/`-D`, `systemctl list-dependencies`/`is-system-running`/`list-sockets`/`list-jobs`
  and every systemctl option off the list, `docker diff`/`history`/`container ...`/`image
  ...`/`network ...`/`volume ...`/`compose config|images|top|ls|version`, `docker logs -f`, `ip
  get`/`lst`/`help` and abbreviated objects, `date -r`/`-f`, `sysctl -r`;
- puts an option after an operand, except for `sed`, `systemctl` and docker's verbs;
- runs `find` with a word not on rule A7's list (it was a denylist before).

`systemctl status ssh` (and any unit named like an interpreter) now runs.

## What every value passes first

Before its type, every value is refused (`INVALID_ARGS`, no ssh call) when it:

- is empty or over 512 bytes (UTF-8);
- contains a NUL, a line break, a tab or any other control character;
- starts with `-` (the program would read it as an option);
- contains a shell metacharacter: `;` `&` `|` a backtick `$` `<` `>` `(` `)` `{` `}` `[` `]` `*` `?` `!` `~` `#`, a quote or a backslash;
- names a shell or interpreter, unless the definition has `allow_shell = true`.

Each value then travels as one single-quoted word.

## How a `path` value reaches the command

The check and the command run in ONE `sh -c` where the command runs (inside the container when the
definition names one; `docker exec <c> sh -c ...`, so the container needs a `sh`, a `test` and a
`realpath` — busybox's are enough). The script resolves `under` and the value with `realpath`,
refuses a value whose resolved path is not under the resolved root (`VALIDATION_ERROR`, the
command never starts), and then:

- on a host with `/proc/self/fd` (Linux, containers included) it opens the resolved directory —
  the file's own directory for a file — on descriptor 3 + N, checks that what it opened is still
  under the root, and hands the command `/proc/self/fd/<3+N>/<name>` (`/proc/self/fd/<3+N>/.` for a
  directory). A directory renamed or swapped for a link after the check cannot redirect the
  command: it reaches the directory already opened. The command sees that path in its own output
  and errors (`grep -r` prints file names under it);
- elsewhere the command receives the resolved path itself, and the window between the check and
  the command's own open stays open.

A resolved name is read through a sentinel, so a name ending in a line break is never handed on
as its trimmed sibling: exactly one trailing line break (realpath's own) is dropped, and a resolved
value or root that still holds a line break is refused (`VALIDATION_ERROR`), with or without sudo.

Outside the guarantee: a concurrent writer under `under` replacing the final name itself (a file
swapped for a link in the directory already opened), and hard links — a hard link under `under` to
a file outside it is the same file, and `realpath` cannot tell.

## Output

`data` is `{name, lines, lines_returned}`: the command's stdout, scrubbed like every other op
(secret-shaped values, PEM key bodies, runs of env-file lines, addresses and the alias identity). A
failing command returns `COMMAND_FAILED` with `remote_exit` and a scrubbed `stderr_tail`. The budget
is 120 s, or the definition's own `timeout`; `--timeout <sec>` overrides either per call.

## Errors

| Code | When |
|---|---|
| `VALIDATION_ERROR` | no file for the alias, a symlinked / foreign-owned / group- or other-readable file, an undeclared name (`did_you_mean`, `next: exec list`), a shell or other code runner without `allow_shell`, an undeclared `container`, a mutating definition through `exec run` (`next: exec change ... --yes`), a `mutating = false` definition that sshepherd knows writes, or, under `strict_readonly = true`, one it cannot confirm only reads, a sudo definition with a `regex` or `container` param, a path outside `under` (locally or after `realpath`) or missing on the host, a git config whose commands cannot be switched off |
| `CONFIG_PARSE_ERROR` | the file is not valid TOML, or a definition is malformed (unknown field, wrong type, more than 16 params or 7 `path` params, a `timeout` outside 1-1800, a regex that does not compile on its own, a spliced or undeclared `{param}`, a refused default) |
| `INVALID_ARGS` | a value failed a gate or its type, an unknown or repeated param, a missing required one, more than 16 `--param` |
| `CONFIRMATION_REQUIRED` | `exec change` without `--yes` |
| `EXEC_READONLY_UNVERIFIED` | a warning in `warnings[]`, not an error: a `mutating = false` definition ran although sshepherd cannot confirm it only reads |
| `PROFILE_DENIED` | `exec change` under `SSHEPHERD_PROFILE=read` |
