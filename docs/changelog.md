# sshepherd Changelog

## v0.4.0 — Release: safer exec, honest dry runs, no skipped steps

This release rolls up everything listed under the 0.4.0-rc versions below. The changes that can affect something you already do:

- Read-only exec definitions and probes run a command sshepherd cannot vouch for, with a warning. Commands that unmistakably write are refused. `strict_readonly = true` on a definition refuses anything unconfirmed.
- `--dry-run` never runs anything. ACTION: `db exec --dry-run` no longer rehearses SQL; use `db exec ... --rollback --yes`.
- A `healthcheck` or `http-probe` step no longer skips the steps behind it. ACTION: recipes with steps after a healthcheck now run those steps; check they are safe to run, and whether earlier deploys missed them.
- A damaged run history stops `deploy` with `RUN_STATE_CORRUPT`. ACTION: restore the named file, or move it aside.
- Two recipe files using one name are refused (`RECIPE_NAME_CONFLICT`). ACTION: give one of them its own `name`.
- A guard for Claude Code now refuses raw `ssh` calls that would read a secret, pass a literal password or switch the host key check off, and names the sshepherd command to use instead. ACTION: run `sshepherd hosts trust <alias>` once for a server you reach with `StrictHostKeyChecking=no`.

## v0.4.0-rc.33 — A rollback can no longer pick up another recipe's images

- Each recipe now keeps its own run history, even when two names differ only in punctuation or capitals.
- Two recipe files using one name are refused by `deploy run`, `rollback` and `wait`, and reported by `recipe lint`. Give one of them its own `name`; this also applies to a project copy of a recipe you keep centrally.

## v0.4.0-rc.32 — A mistyped command can no longer run by accident

- A command with an extra word is now refused before anything touches the server. This includes `--dry-run` typed after `--`, which used to run the change for real.
- A read-only command definition that edits files with `perl -i` is now refused, like `sed -i`.
- Asking to run migrations on a recipe that has none now says so plainly.

## v0.4.0-rc.31 — A shorter guide that starts from what you want to do

- The skill guide now opens with a list of every command beside the task it is for, and is a third of its former length.
- The reference pages match 0.4.0: error codes, connection reuse, the one-change-at-a-time lock, deploy recovery and background deploys.
- No command changed.

## v0.4.0-rc.30 — Move your recipes to the new format without touching the originals

- `sshepherd recipe migrate --dry-run` shows what would change; `--out <folder>` writes a migrated copy. Your current config is only read.
- Read-only recipes become probes (no `--yes`), copies that differ only by server become one recipe, and production database targets are limited to reading.
- `recipe migrate --verify <server> <probe>` checks that a new probe shows the same output as the recipe it replaces.
- `SSHEPHERD_CONFIG_DIR` points sshepherd at another config folder.
- Action: review the migrated copy before swapping it in with `scripts/landing-config-swap.sh`.
- A deploy step ending in a line break, a heredoc or a comment now runs instead of failing with a shell syntax error.
- `deploy gc --dry-run` never connects to a server; run `deploy gc --alias <server>` without `--yes` to preview what it would remove there.

## v0.4.0-rc.29 — Hidden writes are caught, ordinary reads run

- A command that writes is now refused however it is wrapped: inside shell syntax that Debian, Alpine and bash read differently, or handed to another shell or program (`env -S`, `ssh`, `su -c`, a heredoc or pipe into `sh`, `psql \\!`, `tar --to-command`, git external commands). Probes, `recipe lint` and read-only exec definitions use the same check.
- No longer refused: `tee` with no file, `kill -0` and `kill -l`, `wget -qO-` and `--spider`, `curl --output /dev/null`, `docker cp ... -`, and SQL words inside a quoted string.
- A read-only exec definition that runs `awk`, `node -v` or `python3 --version` with no parameter now runs with a warning instead of requiring `allow_shell`; set `strict_readonly = true` to keep it refused.
- More commands are recognised as writes (firewall, mount, time and host name, git config and remote changes, database dumps to a file, archive extraction).
- Some commands that only read now carry a warning, for example `(( n > 5 ))`, which plain `sh` would treat as writing a file.

## v0.4.0-rc.28 — `--dry-run` never runs anything

- `--dry-run` now never executes. Commands that change something, and `exec run`, show what they would do; every other command refuses it with `DRY_RUN_UNSUPPORTED`. Before, `exec run ... --dry-run` ran the command on the server.
- Action required: to rehearse SQL with a rollback, use `db exec ... --rollback --yes` (was `--dry-run`). `--dry-run` now only shows the planned command.
- Action required: to see a host's key fingerprints, use `hosts fingerprints <alias>` (was `hosts trust <alias> --dry-run`).

## v0.4.0-rc.27 — `deploy gc` says what it moved when it cannot finish

- If `deploy gc --yes` cannot move a recipe (no write permission, full disk, `.archive/` unusable), it now stops with a clear error naming the recipe and the recipes folder, instead of reporting an internal bug. The result lists the recipes already moved and the one that failed; fix the cause and run it again.
- The same applies when old run records cannot be trimmed: you still see which recipes were moved.

## v0.4.0-rc.26 — See which recipes you still use, and put the rest away

- `deploy list` shows every recipe with how many times it ran and when it last did; `deploy list --stale` shows the ones with no run and no edit in 60 days. Run history starts with 0.4.0, so at first every recipe reads as never run and age is judged by the file's last edit.
- `deploy gc` shows what it would put away; with `--yes` it moves those recipes into `recipes/.archive/`. No recipe is deleted: move a file back to restore it.
- `deploy gc --alias <server>` also clears old deploy logs left on that server.
- The log of a background `build` step no longer grows without limit: it keeps the first 1 MiB and the last 4 MiB.

## v0.4.0-rc.25 — A damaged deploy history is no longer silently replaced

- If the saved history of a recipe on your machine is damaged, `deploy run`, `wait`, `rollback`, `list` and `gc` now stop with `RUN_STATE_CORRUPT` and leave the file as it is. The message names the file: restore it, or move it aside to start that recipe over.
- The logs a background deploy (`deploy run --detach`) leaves on the server no longer grow without limit: each keeps the first 1 MiB and the last 4 MiB.

## v0.4.0-rc.24 — Deploys you can leave, resume and undo

- Every `deploy run` now returns a `run_id` and each step with its status and duration. A failure names the step and shows the last lines of its error output, with secrets masked.
- `deploy run --detach` starts the deploy on the server and returns at once; `deploy wait --run <id>` reports how it went, including when it is still running, failed, or the process on the server disappeared. No more `nohup` loops.
- `deploy run --from-step <name> --run <id>` continues a run from a step. It refuses to skip a step that did not succeed in that run unless the recipe marks it `idempotent = true`.
- `deploy rollback` now puts back the exact image a `snapshot-tag` step recorded and checks the containers run it. Without a snapshot it uses the recipe's `[rollback]` block as before.
- Fixed: a recipe with a `healthcheck` or `http-probe` step stopped right after that step succeeded, skipped everything behind it and still reported success. ACTION: if a recipe has steps after one of these, they run now; check they are safe to run, and whether earlier deploys missed them.
- Fixed: a step that ended with `exit` was not named as the failed step.
- Fixed: deploys with upload, snapshot, build or database steps now mask the server's name and user in their output and return the error output.

## v0.4.0-rc.23 — Probes catch commands hidden in more shell syntax

- `probe run` now refuses a command that writes or deletes when it sits inside a heredoc (`<<EOF`), `((...))`, `[[...]]` or a `function name { ... }` block. Before, some of these ran without any warning. `recipe lint` and read-only exec definitions use the same check.
- Text in a quoted heredoc (`<<'EOF'`) is still only text.

## v0.4.0-rc.22 — One rule for "does this write?"

- Read-only exec definitions, `probe run` and `recipe lint` now share one list of commands that write, so a command gets the same answer everywhere.
- Now also refused: unpacking or creating archives with `tar`, compressing or decompressing a file in place (`gzip file`, `unxz a.xz`), a known write behind `ionice` or `flock`, and a script under `allow_shell` that plainly writes. `tar -t`, `gzip -dc` and similar still run with a warning.
- `docker exec` and `find -exec` are judged by the command they start.
- Action: a `mutating = false` definition that now gets refused should say `mutating = true`.

## v0.4.0-rc.21 — Read-only commands sshepherd cannot vouch for now run with a warning

- A command you declared with `mutating = false` is no longer refused just because sshepherd does not know the program, option or variable. It runs, and the result carries a warning (`EXEC_READONLY_UNVERIFIED`) saying what could not be confirmed.
- Commands sshepherd knows write or change the server (`rm`, `tee`, `sed -i`, `docker restart`, `git push`, `curl -o` and similar) are still refused.
- New per-definition option `strict_readonly = true` refuses anything unconfirmed, as before.

## v0.4.0-rc.20 — Read-only probes and a recipe checker

- New `sshepherd probe run <name> [--alias <a>] [--param k=v]` runs a check from `~/.config/sshepherd/probes/<name>.toml` (same format as a recipe) without `--yes`. A command sshepherd knows writes (`rm`, `tee`, `mv`, writing into a file, `git push`, `docker restart`, `systemctl restart`, `curl -d`, SQL that writes, ...) is refused with `PROBE_NOT_READ_ONLY` before anything reaches the server. A command it cannot vouch for (a script, `python3`, `awk`, `psql` with a SELECT) runs and the result carries a `PROBE_READONLY_UNVERIFIED` warning. The check catches mistakes; it is not a sandbox against a script written to hide what it does.
- Probes can use `shell`, `compose`, `healthcheck`, `http-probe` and `wait` steps. `sql`, `http`, `wait-until` and `env-check` steps still need a deploy recipe.
- New `sshepherd recipe lint <name>|--all` checks recipe files and runs nothing: files that do not load, shell steps that do not say whether they change anything, steps that say they do not but do, unflagged SQL writes, steps too long to be inline, literal secrets, hardcoded commit hashes, missing description or rollback, and a folder missing from the allowlists. Errors exit 2 and list every finding; warnings alone exit 0; exit 1 means the check itself failed. `SSHEPHERD_RECIPES_DIR` checks another folder. A large set needs `--max-bytes 2097152` to print every finding.

## v0.4.0-rc.15 — Recipe format 2: typed parameters, several servers, more step kinds

- Recipes can now use format 2. Parameters are typed and passed as `--param tag=v1.4 --param services=api,web`; `--dry-run` shows the commands with the values filled in. One recipe can serve several servers (`hosts = [...]` or `alias = "*"`) and you pick one with `--alias`. A list parameter merges paired recipes. Existing recipes keep working unchanged.
- A parameter can no longer turn into shell code: shell metacharacters and line breaks are refused, `${name}` inside quotes, `$(...)`, backticks and a nested shell are refused when the recipe is loaded (the error names the recipe, step and parameter), and a parameter in command position, also right after `nohup`, `nice`, `timeout`, `sudo`, `setsid`, `stdbuf` or `env`, is refused. A parameter can never name the program to run. `references/recipes-v2.md` lists the allowed and refused placements.
- New step kinds: `upload` and `image-load` (sha256-checked files that sit next to the recipe), `snapshot-tag` (tags the current image as `pre-<run_id>` and records it for rollback), `recreate`, `build` (runs detached and returns its log path), and `migrate` with a service and arguments. A step can also be `script = "..."`: the file's sha256 appears in `--dry-run` and a file that changed since is refused.
- `deploy run` and `deploy migrate` audit rows record the sha256 of every script, upload and image-load file by step name, never contents; dry-run rows too.
- Deploy recipes (format 2) can run SQL against a pg-target: read-only queries with a row cap, or governed writes as the target's write role.
- New `http`, `wait-until` and `env-check` recipe steps: call a local URL with a header filled from the server's `.env`, wait for a URL, port, file or finished build, and check required env keys. Values never leave the server.
- `path-under-workdir` params now run: each value is checked on the server before any step, and a symlink out, a newline name or a folder another user can write is refused.
- Recipe loading reads `#` comments the way the shell does, and a param can no longer name the program after flock, chroot, doas, ionice, unshare, nsenter, taskset, chrt, su, runuser, setpriv, `find -exec`, docker/compose exec|run or `kubectl exec --`.

## v0.4.0-rc.18 — See how often raw ssh is used, and a guard for it (guard not installed yet)

- New `just ssh-usage [--since YYYY-MM-DD]` counts, across your local Claude Code session transcripts, how many shell calls went through raw `ssh`/`scp`/`rsync` and how many through sshepherd, and how many of the raw ones a guard would have refused (reading secret files, switching host-key checking off, passing a password on the command line). It prints counts only, never commands or output, and `--out` refuses a path inside the repository.
- The guard itself is a Claude Code hook that refuses raw `ssh` calls which would expose a secret or skip host-key checks, and for the rest points to the sshepherd command that covers the job. It is configured by `~/.config/sshepherd/guard.toml`. Passwords held in an environment variable (`sshpass -p "$VAR"`) are allowed with a hint; a literal password, or one assigned in the same command, is refused. It catches accidents, not deliberate evasion.
- The hook is not installed yet: it goes in at the 0.4.0 release, together with its Claude Code settings entry and a short note that tells the agent which sshepherd command to use. Nothing in your Claude Code setup changes before that.
- Before the guard goes in, run `sshepherd hosts trust <alias>` once for every server you reach today with `StrictHostKeyChecking=no`; otherwise those calls will be refused.

## v0.4.0-rc.14 — Preview every change, one change per server at a time, sync folders, pull repositories

- Every command that changes something now takes `--dry-run`: it shows the exact command it would run on the server (file contents and request bodies appear only as their size and sha256) and how to undo it, runs nothing, and needs no `--yes`. `deploy run`, `hosts trust` and `db exec` keep the dry run they already had.
- Every `--dry-run` is now written to the audit log with `outcome: "dry-run"`, and every row of a change carries a `run_id`.
- Only one change runs on a server alias at a time, from any machine or session. A second one gets `LOCK_HELD` with the run_id of the change in progress and runs nothing; run it again once that one is done. A lock left behind by a crash is cleared by the next change once it is older than its timeout plus 60 seconds, and that is recorded in the audit log (`lock_reclaimed`). Commands that only read never wait for it.
- New `sshepherd files sync <alias> ./site /opt/myapp/site --yes` copies a local folder to an allowlisted folder on the server. It only adds and updates files, never deletes, skips files that are already identical, checks every file by sha256 on the server, and returns counts and the added and overwritten paths, never file contents. Symlinks that lead out of the folder are refused. The default limit is 500 MiB (`--max-size` to change it).
- New `sshepherd git pull <alias> /opt/myapp --yes` brings a repository on the server up to date by fast-forward only. It never rebases or merges; when the branch has diverged or local changes are in the way, it changes nothing and tells you to look with `git log` and `git diff-stat`. Remote URLs come back without credentials.
- Behaviour change: `db exec` files are allowed 2 KiB less command length than before (128,000 bytes), to make room for the lock.
- A damaged or hostile lock record on a server (huge numbers, leading zeros, a start time in the future) no longer blocks that server: it is treated as missing or stale and cleared on schedule, and a waiting change gives up with `LOCK_HELD` at its deadline instead of waiting on bad data. On a busybox host, a change that timed out keeps the lock until the stale margin passes.
- `files sync` now keeps the mode and owner of a file it overwrites (a new file gets the source mode, without setuid/setgid/sticky), and it refuses to run when the destination folder is writable by other users, listing them as `unsafe_directories`. It never writes into a `.git` folder. A large sync is sent in several calls.
- `git pull` refuses a repository whose config would run a program (such as a hostile `core.fsmonitor`, `core.sshCommand`, filter or hook setting, also hidden in an included file) and names the key in the error. Git reads on a server never fetch missing objects on their own.
- A session killed on the server is now reported as "connection was lost or the remote session was killed (not a timeout)" instead of a timeout.
- A lock left behind when the server clock jumped back is now reclaimed about an hour after it is first seen. A planted pipe, device or oversized holder file can no longer hang a change command, and a lock folder that cannot be created (a full, read-only or unwritable `/tmp`) stops the change within a second with that reason; the error is not retryable, also through `files sync`.
- `files sync` no longer writes into a destination folder that another user can write to, sticky or not (it is listed as `unsafe_directories`); each file goes through a random temporary file, so a planted symlink cannot redirect a sync run as root, and the temporary file is removed if the run is cut. A large sync reports each file in a few bytes, and if the report is cut it fails with the number of files whose state is unknown instead of claiming success. Names up to 250 bytes work.
- `git pull` also refuses a repository whose own config sets `core.worktree`, a credential helper, an alternate-refs command, an askpass or editor program, merge, diff or gpg programs, include paths, a custom CA, or `sslVerify = false`, and names the key.
- A failed `files sync` step now reports `error.remote_exit` and `error.stderr_tail` at the top level of the error, like every other command.

## v0.4.0-rc.13 — Governed database writes and verified backups

- New `sshepherd db exec <target> --file ./change.sql --dry-run` runs a change file in one transaction, reports how many rows each statement touched, then rolls everything back. Run it again with `--yes` instead of `--dry-run` to commit.
- `db exec` connects as the target's `write_role`, a new `targets.toml` field, and never as the read-only login. A target without `write_role` is refused with a message naming the field.
- Statements that change the schema or privileges (`DROP`, `ALTER`, `TRUNCATE`, `CREATE`, `GRANT`, `DO`, ...) are refused with `DDL_REFUSED` unless you add `--allow-ddl`. `BEGIN`/`COMMIT`, psql backslash commands and `SET ROLE` in the file are always refused.
- Every real `db exec` run is in the audit log with the SQL's sha256 and the table names. The SQL text is kept only in a private file (`sql/<sha256>.sql` in the sshepherd state directory, owner read/write only), for 90 days and 200 MB at most.
- New `sshepherd db backup <target> --keep 7 --yes` writes a `pg_dump` file on the server and returns its path, size, sha256 and how many tables it holds. It keeps the newest 7 dumps of that target (and at most 5 GiB) and deletes older ones, never any other file.
- New `sshepherd db backup-verify <target>` restores the newest dump into a temporary database, compares the row count of every table with the live database, and deletes the temporary database again. `verified: true` means the restore had no errors and every count matched.
- New optional `targets.toml` fields: `write_role`, `backup_dir`, `backup_keep`, `backup_max_bytes` (see `targets.example.toml`).
- `db exec --dry-run` needs the `deploy` profile and is written to the audit log with `dry_run: true`. It runs the statements for real and then issues `ROLLBACK`; it is not a simulation. Sequences still advance, touched rows are locked while it runs, and triggers with outside effects fire, so avoid it on a busy production database.
- The database timers are set again before every statement, so a statement cannot lift `statement_timeout` or `lock_timeout` for the next one. A server-side watchdog cancels the running statement at the time budget and, 5 seconds later, terminates the backend, so a `db exec` that answers `COMMAND_TIMEOUT` no longer keeps running and committing. Locks it held are released.
- Settings that change how SQL is read (`standard_conforming_strings`, `client_encoding`, `backslash_quote`, `escape_string_warning`) are pinned and any attempt to change them, in any spelling and also from inside another statement, is refused with `VALIDATION_ERROR`. A `COMMIT` hidden in the file is detected and the run fails with `committed: null`.
- `DB_EXEC_MAX_COMMAND_BYTES` refuses a script whose remote command would be too long, with a `VALIDATION_ERROR` before anything runs, instead of failing on the server with "Argument list too long".
- `db backup-verify` removes its temporary database and file even when it is stopped with TERM or KILL, and two backups started in the same second no longer collide.

## v0.4.0-rc.12 — Run your own declared commands on a server, safely

- New `sshepherd exec`: you write the commands an alias may run in `~/.config/sshepherd/exec/<alias>.toml` (chmod 600), each as an argv list with typed values (a fixed list, a number range, a path under a folder, a pattern, or a declared container). The agent can then run `sshepherd exec <alias> <name> --param key=value` and nothing else; free-text commands still do not exist.
- A command marked `mutating = true` needs `--yes` and the `deploy` profile, and every run is written to the audit log. Read-only ones run under the `read` profile.
- Values are refused before anything runs when they could change what the command does: a leading `-`, shell characters, line breaks, more than 16 values, more than 512 bytes, or a path that leaves its folder (also through a symbolic link, checked on the server).
- The file itself is refused if others can read or write it, if it is a link, or if another user owns it.
- `sshepherd exec list <alias>` shows what you declared. Output is masked like every other command. See `references/exec.md` for the format.
- Behaviour change: an exec definition with a parameter is now accepted only when the parameter sits directly after a data-only program (cat, sed, find ...). A parameter behind a wrapper (nice, sudo, timeout, xargs, stdbuf, nohup, setsid, doas, chroot), behind git, after a php or docker global option, or after an abbreviated long option now needs `allow_shell = true`. `env NAME=value <data program>` is still allowed. Details are in `references/exec.md`.
- Shells and script interpreters (sh, bash, perl, python, node, awk, ssh and similar) in a definition need `allow_shell = true`, and so do options that run code (`find -exec`, `tar --to-command`, `sed` `e`/`w` commands, `php -r`). A value that names an interpreter is refused.
- A definition can set its own `timeout` in seconds; `exec list` shows it as `timeout_sec`, and `--timeout` on a call still applies.
- Every exec audit row names the definition that ran (`exec_def`).
- A `path` value is now checked and used in one step on the server, so swapping a path for a link in between no longer reads an outside file, and `path` values work inside alpine containers. Regular-expression patterns with unbalanced brackets or parentheses are refused when the file is loaded.
- Exec definitions are checked more strictly. Options after the first operand (`sed {f} -e p`, `cat {f} -n`) are refused when they come from a value, because GNU tools reorder them; `date` and `hostname` with a value now need `allow_shell = true`; a `ps` value may only be an option value; `journalctl --cursor-file` counts as a write; and `sed` options like `-nl 5` or `--line 5` can no longer smuggle a script.
- A definition with `mutating = false` may not contain a known writer (`rm`, `sed -i`, `docker restart`, `curl -o`/`-D`/`-c`/`--trace`, `sort --compress-program`, `git describe --dirty`, `ip -batch`, `sysctl -p` and the like): it is refused when the file is loaded. Mark such a definition `mutating = true` and run it with `--yes`.
- `git` in a definition is allowed with fences: a literal read-only subcommand (log, show, diff, status, blame, branch/tag list), a fixed option table, values only as operands, and settings that switch off pagers, hooks, filters, external diff and fsmonitor. A value as the subcommand or `-C` is refused. Git reads never fetch through a repository's own protocol settings. `git` behind `nice`, `timeout`, `nohup` or `stdbuf` needs `allow_shell = true`; `sudo git` keeps the fences.
- `sudo` in a definition is allowed as a literal `sudo` or `sudo -u <name>` in front of a data-only program, with values typed as `path` (under a folder), `int` or `enum`. A `path` value is first resolved with `sudo realpath -e` as the target user and must still be under its folder; a symlink out is refused. A change made to the path between that check and the use is a documented limit, relevant only when someone other than the target user can write under the folder.
- A `path` value used through `sudo` is now refused when anyone other than root or the target user could change a folder on the resolved path; the error names the folder. A folder counts as safe when its group has no member besides the target user (group members are read from the server, every line sharing the group id, including the short alpine format; primary-group users count), and if the server cannot list groups the answer is refuse. A resolved name that contains a line break is refused instead of being trimmed into a different file.
- Behaviour change: with `sudo` path parameters, a folder on the resolved path that a login user (uid at or above `UID_MIN`) can write is now refused, naming the folder. Folders writable only by root, the target user or system service accounts (such as the Ubuntu default `/var/log`, `root:syslog`) still work.
- Read-only definitions (`mutating = false`) can no longer write through `curl`: header and cookie dumps, traces, `--stderr`, ETag, HSTS and alt-svc caches, `--libcurl`, uploads, request bodies and `-w %output{` are refused, including the curl 8.3 `--expand-...` spellings, and the refusal names the option. Any other option off the fixed read list (config files among them) runs with a warning. A read-only `curl` also runs with `-q`, so a `~/.curlrc` on the server cannot make it write.
- Behaviour change: sshepherd checks what a read-only definition runs. Pure readers (cat, tail, grep, ps, df, journalctl, docker ps, git log and similar) run cleanly; a few others (ss, sort, hostname, curl, sed, systemctl, docker, git) have an exact list of verbs and options. Anything else, including `php`, `ionice`, `flock`, `tar`, `gzip`, `xz`, `bzip2`, `zstd`, your own site scripts and a program named by its path (`/bin/cat`), runs with a warning (`EXEC_READONLY_UNVERIFIED`, naming what could not be confirmed; also recorded in the audit log); set `strict_readonly = true` on a definition to refuse it instead. Commands sshepherd knows write (`rm`, `sed -i`, `docker restart`, `git push`, `curl -o` and similar) are still refused.
- No action required for such read-only definitions: each runs with a warning; set `strict_readonly = true` to refuse.
- Behaviour change: in a read-only definition, `env` and `sudo` setting anything but locale variables, `TZ`, `TERM`, `COLUMNS`, `LINES`, `NO_COLOR` or a pager that is `cat`, a wrapper option off its list (`sudo -E`, `env -C`, `nice --adj`, `xargs -a`) and `chroot` run with the same warning, or are refused under `strict_readonly = true`. `sudo -e` is always refused.
- A `sed` script can no longer hide a write or a command behind a branch label (`tx w file`, `:x s/^/x/w file`): labels are read the GNU way and the busybox way, and the script is refused where the two disagree.
- `systemctl status ssh` and similar unit checks now run in a read-only definition without `allow_shell`.
- ACTION REQUIRED on hosts that use sudo path definitions: sudoers must allow `<program>` and `realpath` for the user. It must not allow `sh`. Definitions that run `sudo ... git` still need `sudo sh` and so a wider sudoers; prefer a literal git definition without sudo.
- sudo log reads work again on stock Ubuntu: a sudo path param under `/var/log` (root:syslog) or `/var/log/nginx` (www-data) runs, because system service accounts (uid below `UID_MIN`, not `nobody`) count as trusted writers. Folders a login user can write are still refused.
- New per-definition option `sudo_strict_writers = true` keeps the stricter rule (only root and the target user trusted).

## v0.4.0-rc.19 — Add a server in one command

- `sshepherd setup host add <alias> --host <ip> --user <user> --yes` now does the whole onboarding: it registers the alias, creates its key, checks the server's host key, opens the one-time browser form where you type the password, and confirms key login works. The result lists each step it took.
- If the server's host key is not known yet, it stops and shows the fingerprints. Compare one with your provider's console, then run the same command again with `--fingerprint SHA256:...`.
- `sshepherd setup ssh-alias adopt-env <project-dir> --yes` reads the `SSH_*` settings in a project's `.env`, creates an alias per server and installs a key using the password or key already there. It only reports which aliases got a key, never any value from the file. After it, rotate those passwords.
- `sshepherd doctor hosts` lists the aliases whose server still accepts password login, by name only, so you know which ones to harden.
- Fixed: after a successful key install, the command no longer sits waiting until the form's timeout before exiting.
- If every host in `setup ssh-alias adopt-env` fails, the command now returns `INSTALL_FAILED` with each reason instead of `ok`; a partly successful run is still ok.
- A `setup` action whose audit row cannot be written now reports a warning (naming which path failed) instead of an internal error, so a write that already happened is not run twice.

## v0.4.0-rc.11 — Probe local services, wait for a condition, read git state

- New `sshepherd http get <alias> <url>` (or `http <alias> GET <url>`) calls a service on the server itself, from the server: only `127.0.0.1`, `::1` and `localhost` URLs are allowed. It returns the status, the time taken, the response header names (never their values) and the body, capped at 64 KiB with secrets masked.
- `--auth env:KEY@container=NAME` or `--auth env:KEY@file=PATH` sends a key the server already holds, as `Authorization: Bearer ...` or under `--auth-header NAME`. The key is read on the server and never shown, logged or sent back. The container has to be listed in `targets.toml`, and the file has to be on the files allowlist.
- `sshepherd http send <alias> POST|PUT|PATCH|DELETE <url> [--json @body.json] --yes` sends a change the same way. Without `--yes` it returns `CONFIRMATION_REQUIRED`.
- New `sshepherd wait for <alias> --until <condition>` (or `wait <alias> --until ...`) waits for a container to become healthy, a log line, a listening port or a localhost URL status, checking every 2 seconds over one connection. It returns `attempts` and `elapsed_ms`. `--timeout` is 10 to 3600 seconds (default 600).
- New `sshepherd git head|log|diff-stat <alias> <repo>` reads a repository on the server without changing it: branch, commit, dirty state, ahead/behind, recent commits, and changed-file counts. The repository root has to be on the files allowlist. Remote URLs come back with any embedded password or token removed.
- Internal: the test servers now include a local web app, a container with a healthcheck and git repositories, and the leak test covers all three new commands.
- `[<alias>.http] allow = ["host:port"]` in `files-allowlist.toml` lets `http` reach one exact extra `host:port` on the server (no wildcards, no port-less entries); everything else stays localhost-only. `wait` stays localhost-only.
- `http` and the `http-probe` deploy step use the same hardened `curl` call (`--max-time`, `--noproxy`, `--proto`), and `data.body_truncated` says when the body was cut by `--max-bytes`. A JSON secret that sat across the 64 KiB cut is now masked.
- `git head|log|diff-stat` ignore the repository's own clean/smudge filters, textconv, fsmonitor and hooks, so reading a repository cannot run anything it defines. `diff-stat` lists at most 500 files but counts insertions and deletions over all of them, and a branch without an upstream returns `ahead` and `behind` as null.
- `wait` now answers within its `--timeout` even when a probe hangs. Trust messages read `hosts trust (CODE): ...` instead of masked text.

## v0.4.0-rc.9 — Safer database queries, table introspection and a read-only role helper

- Action required: `db query` now returns `data` as an object `{rows, row_count, truncated, masked_columns}` instead of a bare list; read `data.rows`. `schema_version` stays 1 and `docs/schema/db-query.json` describes the new shape. `--fields data.rows` still works.
- A query returns at most 500 rows by default (`--max-rows`, up to 10,000) and sets `truncated: true` when it cut. The database cancels a statement after 60 seconds and gives up waiting for a lock after 2 seconds; both come back as `COMMAND_TIMEOUT`. A query cannot lift these limits from the inside, and one that tries to break out of its wrapper (a trailing `--`, a closing parenthesis, a quote that continues across lines) is refused with `VALIDATION_ERROR` before anything is sent.
- Columns whose name looks secret (`password`, `secret`, `token`, `api_key`, `private_key`, `credential`, `salt`, `hash`, `passwd`, `rolpassword`) come back as `***`, and the envelope lists them in `masked_columns`. A target can set its own `deny_columns` list; an empty list is refused. Password hashes (SCRAM, md5, bcrypt, argon2, crypt) are masked under any column name.
- New `sshepherd db describe <target> <table>` (columns, indexes, `foreign_keys`), `db count <target> <table> [--where-eq col=value]` (returns `{count}`), and `db migrations <target> [--table T] [--dir D]` for prisma and rails (current version and pending files).
- New db target kinds: `host` (psql on the server) and `container-env` (the connection URL stays inside a container's environment and is never shown). a new read-only `setup db-target discover` action inspects the server, and `doctor` names any target that still has no read-only role.
- `sshepherd setup db-target ro-role <target> --print-sql` now prints a tables-only grant by default, which cannot read `pg_authid`. Add `--all-data` for the broader `pg_read_all_data` grant; its SQL comment explains that role hashes become readable. `--tables-only` still works as an alias, and giving both is refused.
- A `targets.toml` table with only `alias` and `containers` is valid for `env` commands; database commands that name it say so and refuse.

## v0.4.0-rc.8 — Log filters, degraded health checks and connection diagnosis

- `logs docker` and `logs service` accept `--grep <pattern>` (up to 512 characters), `--context N` (0 to 20), `--since`, `--until` and `--max-lines` (1 to 100,000). The pattern is searched in the log text only, never in journal metadata. Paging works: take `next_since` from one page and pass it as `--since` for the next; `kept` says whether the page holds the oldest or the newest lines. A failing source keeps its own error message even when `--grep` is set.
- New `sshepherd logs compose <alias> <project_dir>` reads the logs of every container of a compose project. The folder has to be on the files allowlist, and a parent folder's compose file is never picked up.
- Logs larger than 2 MiB keep their newest part. Private key blocks inside a log window are masked by their shape even when the BEGIN and END lines fall outside the window.
- `check` commands no longer fail when the server lacks a tool: sections that could not be read are listed under `degraded`, and `dead_end_risk` is `true` whenever a disk or memory signal is at risk, even if another section is unreadable (`null` only when nothing known is at risk). New `risk_signals` names what is at risk, so a 91 % disk is not hidden.
- New `sshepherd hosts test <alias> --diagnose` runs master, dns, tcp, banner, auth and echo stages and reports a verdict and milliseconds for each, without the host, address or port. A hung shared connection is reported as `control-master-stale` in a few seconds instead of stalling.
- Every `check`, `logs` and `security listeners` command now runs at low CPU and disk priority on the server.
- Masking: ports shown as `:::2222->22/tcp` or `*:2222`, short hostnames in syslog lines and `scp host:/path`, and common user names in login contexts are masked, while package names such as `app@latest` stay readable.
- `deploy run` output that contains three or more consecutive `KEY=value` or `KEY = value` lines is treated as an env block and every value in it is masked, whatever the key is called. Build output that merely looks like an env file is masked too.
- If a command that changes something cannot write its audit row (unwritable log folder, full disk), it still runs and the response carries an `AUDIT_UNWRITABLE` warning that names which path failed and how to fix it.

## v0.4.0-rc.10 — Env key checks, richer service inspection and safe file search

- New `sshepherd env keys <alias> --path <file>` (or `--container <name>`) lists the keys of a `.env` file or a container's environment with `state` (`set` or `empty`) and a length bucket (`0`, `1-8`, `9-32`, `33+`). Values never leave the server. Multi-line quoted values (certificates, JSON, base64), `export`, `KEY = value`, comments and CRLF files are read correctly.
- New `sshepherd env diff` compares a server `.env` file or container with a reference given by `--against` and returns `missing`, `extra` and `empty` keys. A local `--against` file is read the same way, so a multi-line value no longer shows up as a bogus key.
- `env keys --container` and the `env` field of `services inspect` only work for containers you list under `containers = [...]` in `targets.toml`; any other container is refused before connecting. A target can now be only an alias plus `containers`, with no database.
- `sshepherd services inspect <alias> <container> --fields mounts,ports,health,env,networks,cmd` returns only the parts you name. `env` is key names only, and docker is asked for just those fields, so values never reach your machine.
- New `sshepherd files find|grep|head <alias> <path>` read files on the server inside the files allowlist, with output masked. `/`, `..` and symbolic links that leave the allowlist are refused; a pattern or `--name` is one literal argument (patterns up to 256 characters and names up to 128, no line breaks).
- `files head`, `files tail` and `files cat` accept `--lines A:B` (at most 5,000 lines) to read an exact range.
- A private key block is masked wherever it sits in a file, whatever the file is called, in every read (`head`, `tail`, `grep`, `cat`, with or without `--lines`), including a key that is joined to the next one, has no end line, or contains a NUL byte. If the server cannot report where the blocks are, every returned line of that file is masked instead. `files grep` skips binary files. Note that `files tail` now reads the whole file first, so on a very large log on a small container use the `logs` commands.
- A grep hit inside a dated release folder (`/opt/app/rel-2026-11/.env`) is now masked like any other `.env`.
- `files download` rejects a malformed size header instead of writing a partial file, and its mismatch message is clearer.
- `files grep --max-bytes` accepts 8,192 or more, the same floor as every other command.

## v0.4.0-rc.7 — Permission profiles, strict host keys and a leak gate

- `SSHEPHERD_PROFILE=read|deploy|admin` limits what a session may run. `read` allows every read-only command and any `--dry-run`, `deploy` adds service, config, file, deploy and tunnel changes, `admin` adds `security harden` and `hosts trust`. Anything above the profile returns `PROFILE_DENIED` (exit 2) before connecting. Unset means `admin`, as before. Any other value is refused.
- A db target in `targets.toml` can set `max_profile = "read"` so db commands on it never run above that profile.
- Every connection now checks host keys strictly. A host whose key isn't in known_hosts returns `HOST_KEY_UNKNOWN`, and one whose key changed returns `HOST_KEY_CHANGED` (this replaces `HOST_KEY_MISMATCH`; update anything that matched the old name).
- New `sshepherd hosts trust <alias> --dry-run` shows the fingerprint the host presents. After a human has confirmed it out of band, `hosts trust <alias> --fingerprint SHA256:... --yes` records it and replaces that host's old entry. A fingerprint that doesn't match is refused and nothing is written.
- Internal: a canary test now plants a random secret in 19 places on the local test servers and checks that no command ever returns it.
- `setup` now obeys `SSHEPHERD_PROFILE` too: every setup action that writes local config (and `setup ssh-alias install`) needs `admin`, and returns `PROFILE_DENIED` (exit 2) under `read` or `deploy`; `setup ssh-alias list` and `status` stay available under `read`.
- A `db query` whose cast or constraint fails no longer echoes the row value through the error (`invalid input syntax for type integer: "..."`, `Key (...)=(...) already exists`, `Failing row contains (...)` and the other psql texts that quote data).
- Secrets and IP addresses are now masked in everything sshepherd prints outside a command run as well: `doctor`, argument errors, unexpected-error envelopes and every `setup` result.
- Internal: the local test fixture can run as several copies at once (`SSHEPHERD_SMOKE_PROJECT`), and the canary test now also covers the connection's host, user and port and a peer address.
- `tunnel open` only reports success once the forward is really listening; a second `-R` on a port that is taken now returns `SSH_TRANSPORT_ERROR`. The tunnel's log is capped (about 120 bytes after 200 connections instead of 60 KB), and a tunnel to a host that stops answering disappears from `tunnel list` within about 45 seconds.
- A failed `db query` keeps readable error text (`column ... does not exist`) while still masking quoted row values, and the host-key mismatch message no longer claims the file holds no stale key when it does.

## v0.4.0-rc.6 — Output limits, field selection and a readable audit log

- No command prints more than 64 KiB by default (`--max-bytes <n>`, 8,192 to 2,097,152). A cut is marked `output_truncated: true`; errors are never cut. A container that logs megabytes now returns a readable slice instead of flooding the session, and the connection stays usable afterwards.
- `--fields a,b.c` keeps only the parts of `data` you name (`--fields data.rows` is accepted too) and `--limit <n>` keeps the first n items of a list. A field that matched nothing is listed in `fields_unmatched`. `--tail` must be 1 to 5000.
- Every response carries `schema_version: 1`. JSON Schemas for the envelope and for each command are in `docs/schema/`.
- New `sshepherd audit tail [--n 50] [--alias X] [--op "deploy run"]` shows the newest audit rows: what ran (recipe, target, container or unit name), how long it took, the remote exit status and a sha256 of the arguments. Argument values are never logged. Commands that show content (`db query`, `files cat`, logs) are audited too, and the log rotates at 50 MiB keeping 5 files.
- A deploy that prints more than 2 MiB is never interrupted; its last 64 KiB is returned.
- New error `OUTPUT_TOO_LARGE`: a command printed more than sshepherd reads and the result could not be parsed.
- Internal: unit tests no longer read your real allowlist files.

## v0.4.0-rc.5 — Secrets in command output are masked everywhere

- Every command's output now passes one secret filter: passwords, tokens, API keys, JWTs, private keys, the password inside connection URLs and Bearer tokens show as `***`, while ordinary values such as `PORT=3000` or a database host stay visible. Each response says how many values were masked (`scrubbed`).
- Secret-looking files (`.env`, `prod.env`, `*.vars`, `*.secrets`, `credentials`, `*.pem`, `id_*`) are masked in `files cat`, `files tail`, `config get` and in the file `files download` writes to disk. `files download` accepts `--reveal` with the same rules as `files cat`.
- When a remote command fails, the error now includes the last lines of what it printed to stderr (masked), and a failed database query reports the database's own error message in `error.data.sql_error`.
- You can add your own patterns to mask for one server in `reveal-allowlist.toml` under `[<alias>.scrub] extra_patterns`.
- More secrets are now caught: private keys shown by `files tail` or a container log, `.env` files that `files download` writes even when they hold a non-UTF-8 byte, the content of a `.env` read that timed out, numbers and lists under a password column in `db query`, `--password <value>`, `mysql -p<value>`, `MYSQL_PWD`, `redis://:password@`, GitHub/GitLab/Google/Stripe/webhook tokens, Slack webhook URLs, PGP private keys, cookies and `<password>` XML values. `--reveal DATABASE_URL` still shows the URL but keeps its password masked.
- Fewer false alarms: plain URLs such as `APP_URL=https://...`, fields named `url` or `key`, and prose such as "a Bearer token" are no longer masked.
- Very long single-line output (hundreds of KB) no longer stalls the masking step for minutes.
- JSON that is escaped inside a string (`{"msg":"{\"password\":\"...\"}"}`, also with `\uXXXX` quotes) is masked up to 4 levels, a URL that is percent-encoded inside another URL up to 3 levels, and a secret value whose closing quote was cut off at the output limit is masked.
- Password hashes (SCRAM, md5, bcrypt, argon2, crypt) are masked even at the end of a sentence or followed by dots. A key ending in `AUTH` masks its value unless it is a plain boolean or a method word such as `login`, `none` or `md5`.

## v0.4.0-rc.4 — sshepherd doctor and a safe install/rollback

- New `sshepherd doctor`: shows whether the installed binary differs from the built one, whether SKILL.md still lists exactly the commands that exist, and which db targets do not use a read-only role (names only).
- `sshepherd --version` now reports the real version plus the git commit, build time and a hash of the command list, so you can tell which build is running.
- `just release <version>` tests, builds and installs the binary in one atomic step, keeping the previous one; `just rollback` puts it back. A symlinked install is replaced by a real file and the old target is left untouched.
- Commands that hit their `--timeout` on Alpine/busybox hosts now report `COMMAND_TIMEOUT` instead of a generic failure.
- `just smoke` now runs live against a Debian and an Alpine test server (ports 8413 and 8414) and no longer touches `~/.ssh/config`; `just canary <alias>` checks a real host read-only.
- A mutating command whose audit line cannot be written (for example a state directory that is really a file) now still returns its result, flagged `AUDIT_WRITE_FAILED` with how the command ended, instead of a raw file-system error; unexpected internal errors no longer print file paths.
- A malformed `targets.toml` now reports `CONFIG_PARSE_ERROR` with the line number and how to fix it (exit 2), instead of "sshepherd failed unexpectedly".
- Aliases defined in a file your ssh config `Include`s, matched by a wildcard `Host` line, or set by a `Match` block are no longer refused as unknown; `hosts list` also shows the aliases from `Include`d files.
- File paths with spaces, brackets, `#`, accents or other characters now work in the `files` and `config` commands; only a leading `-`, a NUL or a line break is refused.
- `sshepherd doctor` says `targets_file: "missing"` (and no target list) when targets.toml does not exist, instead of an empty list that looks like all is well.
- A malformed files, config or reveal allowlist or deploy recipe now reports `CONFIG_PARSE_ERROR` with the file and line (exit 2) instead of an internal error.
- `just release` stops immediately, before tests, when the install directory is not writable, and says how to fix it; `just clean` is back.
- `setup` commands now refuse an unknown flag with `PARSE_ERROR` (exit 2) instead of silently ignoring it.

## v0.4.0-rc.3 — Errors now tell you the next command

- Every failure is now a JSON envelope with a `hint` (what to do), `retryable` (whether running it again can help) and, where one exists, `next` (an exact command to run) and `did_you_mean` (close names). This includes typos in the group, action, flag, pg-target or recipe name, which used to print bare text on stderr.
- `hosts test <unknown alias>` now answers `UNKNOWN_ALIAS` with `next: sshepherd hosts list` instead of a generic transport error.
- An unknown flag is refused with `PARSE_ERROR` instead of being silently ignored (`--tial 5` no longer runs a full-length tail). A container, unit, service or path that starts with `-` is refused with `INVALID_ARGS` before any ssh call, so it can never be read as an option.
- Exit code `2` now means the command line or its config was wrong; `1` means the run itself failed.
- `setup <sub-group> <action> --help` shows help even when required arguments are missing.
- The audit log can be redirected with `SSHEPHERD_STATE_DIR` or `SSHEPHERD_AUDIT_PATH`, and the test suite no longer writes to your real audit log. Every mutating op still writes its audit line even if it fails halfway.

## v0.4.0-rc.2 — Faster repeated calls and clearer timeouts

- Repeated calls to the same server now reuse one SSH connection for 5 idle minutes instead of reconnecting each time. `sshepherd hosts disconnect <alias>` (or `--all`) closes it on demand, for example after you change `~/.ssh/config`.
- Every op accepts `--timeout <seconds>` (1 to 3600). A value outside that range returns an `INVALID_ARGS` error without touching the server. Defaults changed per op: check 30 s, services 20 s, db 60 s, `hosts test` 10 s.
- A server that cannot be reached now reports `CONNECT_TIMEOUT` or `AUTH_FAILED` straight away. A command that runs out of time reports `COMMAND_TIMEOUT` with the budget it had, how long it ran, and whatever it had printed so far.
- `--yes`, `--dry-run` and `--pretty` no longer swallow the argument after them (`deploy run --yes demo` now works), and `--` ends flag parsing.

## v0.4.0-rc.1 — internal: registry split by group

- Internal change, no user-visible effect.

## v0.3.0 — New `tunnel` command: forward a port through a server without ever seeing its address

- Added: `sshepherd tunnel open <alias> --kind local --remote <host:port> --duration <seconds> --yes`
  opens an SSH port forward (local, remote, or dynamic/SOCKS) through a declared alias — useful for
  reaching a database or internal service that only listens on the server itself. The tunnel closes
  itself automatically after `--duration` seconds (default 1 hour, max 24 hours) so it never needs to be
  remembered and cleaned up by hand.
- Added: `sshepherd tunnel list` shows every tunnel currently open, with how much time is left on each.
- Added: `sshepherd tunnel close <id> --yes` closes a tunnel early. Closing one that's already gone is
  not an error.
- Note: `tunnel open` confirms the connection process started, not that it fully succeeded — if the
  target port turns out to be unreachable, that shows up on the next `tunnel list` (the tunnel will be
  gone) rather than in the `open` response itself.
- No action required for existing setups — this only adds a new command, nothing existing changed.

## v0.2.2 — `files` and `--reveal` now require an allowlist (breaking change)

- Fixed: the `files` group (`ls`/`cat`/`tail`/`download`/`disk-usage`/`upload`) had no
  restriction on which remote paths it could touch — any path was readable or writable.
  Every `files` op now refuses a path that isn't pre-declared for that alias in
  `~/.config/sshepherd/files-allowlist.toml`, the same rule `config get`/`put` already
  followed.
- Fixed: `files cat --reveal` could unmask any key name, including a genuinely secret one
  (`DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`). Each requested key is now checked against a
  hardcoded list of secret-looking patterns (refused unconditionally, no override) and must
  also be pre-declared in `~/.config/sshepherd/reveal-allowlist.toml`.
- Action required: run `sshepherd setup files-allowlist scaffold <alias> --paths
  <path1,path2> --yes` before using any `files` op on that alias, and — only if you use
  `--reveal` — `sshepherd setup reveal-allowlist scaffold <alias> --keys <key1,key2> --yes`
  for the specific env keys you need unmasked.

## v0.2.1 — `files download` now writes to disk instead of returning file contents

- Fixed: `files download` was silently returning the entire downloaded file's contents
  (base64-encoded) in its response instead of writing it to a local path — meaning secrets
  files (`.env`, credentials) downloaded this way could end up visible wherever that
  response was read. `files download` now requires a local destination path as a second
  argument and writes the file straight to disk; the response only confirms the write
  succeeded and never contains the file's contents.
- Action required: if you use `files download`, add a local destination path as the second
  argument, e.g. `sshepherd files download myserver /opt/lms/backup.sql ./backup.sql`.

## v0.2.0 — `setup`: onboard a new server without hand-editing config files

- New: `sshepherd setup`, a separate command group you run yourself in your own terminal —
  never something an agent should type on your behalf — for writing sshepherd's own local
  config files instead of hand-authoring them. `setup ssh-alias register/keygen/remove`
  adds, generates a dedicated keypair for, or removes an alias in `~/.ssh/config`; `setup
  db-target` scaffolds a new entry in `targets.toml`; `setup config-allowlist` scaffolds the
  paths an alias is allowed to read/write via `config get`/`config put`; and `setup
  deploy-recipe` scaffolds a starter recipe TOML you fill in with your real deploy steps.
  Every action still requires `--yes` and writes an audit line, same as the other 9 groups,
  and none of it opens an SSH connection or touches a remote server — it only ever writes
  local files on the machine `sshepherd` runs on.

## v0.1.0 — sshepherd v1: safe SSH server ops from Claude Code

- New: `sshepherd`, a single CLI you (or an agent driving Claude Code) can use to check on
  and manage a remote server over SSH — health checks, docker/systemd control, log tailing,
  config edits, read-only database introspection, and one-command deploys — without ever
  typing or exposing a password, private key, hostname, or port to the agent.
- Nine command groups, 52 operations total: `hosts`, `check`, `logs`, `services`, `deploy`,
  `config`, `db`, `files`, `security`. Every response comes back as one consistent JSON
  shape (or a readable table with `--pretty`).
- Read-only Postgres introspection (`db` group): table sizes, active queries, connection
  counts, slow queries, database sizes, and ad hoc `SELECT`-only queries — enforced
  read-only at the database role, the query wrapper, and the client, so it's safe to point
  at a production database.
- Declarative deploys (`deploy` group): describe a deploy as a TOML recipe (build, migrate,
  restart, health-check, in whatever order they actually depend on each other) and run it
  with one command, preview it first with `--dry-run`, or roll it back if you declared how.
- Anything that changes something on the server requires an explicit `--yes` and is
  recorded in a local audit log — nothing runs by accident.
- Install via `npx skills add Antheurus/sshepherd`, `/plugin marketplace add
  Antheurus/sshepherd`, a prebuilt release binary, or build from source with `just build`.
  See the README for all four options.

**Action required before first use:**
- Add the servers you want to manage as aliases in your `~/.ssh/config` (with `ssh-agent`
  or a key file already working for each one) — `sshepherd` only ever takes an alias name,
  never a host, user, or password.
- To use the `db` group, declare each database as a named target in
  `~/.config/sshepherd/targets.toml` (see `targets.example.toml` for the format).
