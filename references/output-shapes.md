# Output shapes — the Envelope contract

Deep reference for `src/output.ts`, `src/types.ts` and `src/errors.ts`. Read this before parsing
any command's output. The JSON Schema of the envelope and of each op's `data` is under
`docs/schema/`.

## The `Envelope`

Every invocation prints exactly one `Envelope` to stdout as JSON (`--pretty` renders the same data
as a table). Usage errors print an envelope too, never bare stderr text.

```ts
interface Envelope<T> {
  schema_version: 1;           // fields are only ever added within a version
  ok: boolean;                 // error === null
  alias: string;               // the name you passed, echoed back
  ran_at: string;              // ISO 8601
  command: string;             // "<group> <action>"
  duration_ms: number;
  data: T | null;
  error: ErrorInfo | null;
  scrubbed?: number;           // how many values the scrubber masked (a count, never the originals)
  output_truncated?: true;     // --max-bytes, --limit or the transport cap cut the output
  fields_unmatched?: string[]; // --fields paths that matched nothing
  warnings?: EnvelopeWarning[];
}
```

A failed op usually has `data: null`. Exceptions keep data beside the error: `deploy run`/`migrate`
(`{failed_step, run_id, steps, tail_stderr}`), `deploy wait` (the whole run report),
`recipe lint` (`data.findings`), `recipe migrate --verify` (`data.differences`), `deploy gc`
(what already moved), and `AUDIT_WRITE_FAILED` (the op's result).

**There is no host, user, port or IP field anywhere in this type**; see `transport.md`.

### Warnings

`warnings` never changes `ok`, `data` or `error`.

| `code` | Meaning |
|---|---|
| `AUDIT_UNWRITABLE` | a mutating op ran but its audit line was not written (`path_role`: `state_dir`, `audit_archive` or `audit_file`; `errno`). Do not re-run it just to record it |
| `EXEC_READONLY_UNVERIFIED` | a `mutating = false` exec definition ran although sshepherd cannot confirm it only reads (`def`, `reason`) |
| `PROBE_READONLY_UNVERIFIED` | the same for a probe step (`step`, `reason`) |

## Global flags

| Flag | Effect |
|---|---|
| `--yes` | confirm a mutating op; sshepherd never prompts |
| `--dry-run` | never executes. A mutating op and `exec run` return their plan (`remote_command` with payloads as `<payload: N bytes, sha256 ...>` and target names as `<arg>`, an `undo` hint; `exec run` adds `alias` and `definition {name, argv, container, read_only}`), need no `--yes` (it wins over `--yes`) and are audited with `outcome: "dry-run"`. `deploy run` prints the resolved recipe, `recipe migrate` its local report, `deploy gc` the local list (no ssh, even with `--alias`). Every other command, `doctor` included, is refused with `DRY_RUN_UNSUPPORTED` before any ssh |
| `--timeout <sec>` | seconds the remote command may run, 1-3600 (each op has its own default) |
| `--max-bytes <n>` | the printed JSON never exceeds n bytes, 8192-2097152 (default 65536); a cut sets `output_truncated` and keeps `error` whole |
| `--fields <a,b.c>` | keep only these dot paths of `data` (a leading `data.` is optional; lists are walked per item) |
| `--limit <n>` | keep the first n items of `data`, or of each list directly under it (1-100000) |
| `--pretty` | human table view |
| `--reveal <keys>` | `files cat`/`files download`: env keys to unmask (allowlist and denylist apply) |
| `--from <path>` | `config put`: local file to send |

## `ErrorInfo`

```ts
interface ErrorInfo {
  code: string;            // switch on this, never on message
  message: string;         // never raw ssh stderr
  hint: string;            // what to do
  retryable: boolean;      // can the very same command succeed on a re-run
  next?: string;           // an exact command to run
  did_you_mean?: string[]; // near names for a misspelt alias, op, flag, target or recipe
  remote_exit?: number;
  stderr_tail?: string;    // last 20 lines / 2 KB of the remote command's stderr, scrubbed
  phase?: 'connect' | 'command';
  timeout_sec?: number; budget_sec?: number; elapsed_ms?: number;
  op_outcome?: 'ok' | 'error' | 'refused' | 'dry-run'; // AUDIT_WRITE_FAILED
  op_error?: ErrorInfo;                                // AUDIT_WRITE_FAILED
  data?: Record<string, unknown>;                      // sql_error, holder_run_id, ...
}
```

`stderr_tail` is not given for `files cat`/`config get`. `db` ops add `error.data.sql_error`
`{message, detail?, hint?}` from psql's `ERROR:` lines, with the target's user and database masked.
A timeout keeps what was printed in `data.partial_stdout`.

## Error codes and exit codes

Exit `0` on `ok: true`. Exit `1` when the run failed. Exit `2` when the command line, config or
request itself was refused. Most of these are decided before any ssh; a few need the host first
(a path resolved there, `hosts trust`, `recipe migrate --verify`).

| Code | Exit | Meaning |
|---|---|---|
| `UNKNOWN_ALIAS` | 2 | the alias is not in `~/.ssh/config` (or an `Include`) and no wildcard `Host` or `Match` could apply to it |
| `INVALID_ARGS` | 2 | a flag or positional is malformed, missing or out of range |
| `PARSE_ERROR` | 2 | an unknown or malformed flag |
| `UNKNOWN_SUBGROUP` | 2 | an unknown group, action or setup sub-group |
| `VALIDATION_ERROR` | 2 | refused locally: unknown pg-target or recipe, a path off its allowlist, a non-SELECT query |
| `CONFIG_PARSE_ERROR` | 2 | a config file is malformed (file and line, never the line's content) |
| `CONFIRMATION_REQUIRED` | 2 | a mutating op without `--yes` |
| `PROFILE_DENIED` | 2 | the op needs a higher `SSHEPHERD_PROFILE` (or a target's `max_profile` caps it, or the value is unknown) |
| `DDL_REFUSED` | 2 | `db exec` SQL changes schema or privileges without `--allow-ddl` |
| `DRY_RUN_UNSUPPORTED` | 2 | `--dry-run` on a command with no plan; nothing ran |
| `PROBE_NOT_READ_ONLY` | 2 | a probe holds a known write; nothing ran |
| `LINT_FINDINGS` | 2 | `recipe lint` found errors; see `data.findings` |
| `MIGRATE_MISMATCH` | 2 | a migrated probe reads differently from its recipe |
| `RECIPE_NAME_CONFLICT` | 2 | two recipe files record their runs under one name; `deploy run`/`rollback`/`wait` refuse and `error.message` lists the files. Nothing ran. Give one its own `name`, or move it away |
| `RUN_STATE_CORRUPT` | 2 | `runs/<recipe>.json` in the state directory cannot be read; `deploy run`/`wait`/`rollback`/`list`/`gc` refuse and leave the file alone, so no history is lost and no rollback takes another route. Restore the file `error.hint` names, or move it aside |
| `HOST_KEY_FINGERPRINT_MISMATCH` | 2 | `hosts trust --fingerprint` named no key the host presents, while `known_hosts` trusts none yet or already trusts one it presents (a stale key beside it does not change that) |
| `KNOWN_HOSTS_UNWRITABLE` | 2 | the alias's `known_hosts` is not writable, is `/dev/null` or not a regular file, or the write did not read back; nothing was recorded |
| `HOST_KEY_UNKNOWN` | 1 | `known_hosts` has no key; never accepted on first use |
| `HOST_KEY_CHANGED` | 1 | the host presented a different key than `known_hosts` holds |
| `CONNECT_TIMEOUT` | 1 | no answer within the connect timeout |
| `AUTH_FAILED` | 1 | ssh authentication failed |
| `SSH_TRANSPORT_ERROR` | 1 | ssh failed before the command ran, unclassified |
| `COMMAND_FAILED` | 1 | the remote command exited non-zero (`remote_exit`) |
| `COMMAND_TIMEOUT` | 1 | the remote command outran its budget |
| `LOCK_HELD` | 1 | nothing ran. Either another run holds the alias's lock (`error.data.holder_run_id`, retryable), or the lock could not be created because `/tmp` on the host is not writable, read-only or full (`retryable: false`) |
| `OUTPUT_TOO_LARGE` | 1 | the output passed the read ceiling and could not be parsed |
| `AUDIT_WRITE_FAILED` | 1 | a content read finished but could not be audited; `data` keeps its result |
| `INTERNAL_ERROR` | 1 | a bug, or an unparseable reply from the host |

## Scrubber

Every output that can carry remote text passes one scrubber: secret-named values (`DB_PASSWORD=`,
`token:`, `"api_key":`), JWTs, `sk-`/`ghp_`/`xox?-` tokens, AWS key ids, PEM private keys, the
password in `scheme://user:pass@` and `Bearer` tokens become `***`; `PORT=3000` and `DB_HOST=…`
stay. In `deploy run` output, 3 or more `KEY=value` lines in a row (a step printing a `.env`) have
every value masked. A per-alias `[<alias>.scrub] extra_patterns = ["regex"]` table in
`reveal-allowlist.toml` masks anything else that is secret for that host. It is a safety net, not a
secret detector.

## Audit log

`audit tail` reads `~/.local/state/sshepherd/audit.jsonl` (`SSHEPHERD_STATE_DIR` moves the
directory, `SSHEPHERD_AUDIT_PATH` names the file). Every mutating op (refusals included) and every
op that exposes content writes a row: time, alias, command, `args_sha256` (never the values), the
recipe, target, container, unit or exec definition name, `run_id`, `duration_ms`, `remote_exit`,
`error_code`, `bytes`.

## Sizes are always bytes

Every size field is an integer byte count, never a string like `3.9Gi`.

## Log lines — `{ ts, stream, text }` + `next_since`

Every `logs *` op returns this shape; `deploy logs` returns `{ output: string }`.

```ts
interface LogsResult {
  source: string;             // "docker:myapp", "compose:/opt/myapp", "service:nginx"
  lines_returned: number;
  truncated: boolean;         // more lines exist in the window than this page returned
  kept: 'oldest' | 'newest';  // which end of the window the page holds
  lines: Array<{ ts: string | null; stream: 'stdout' | 'stderr'; text: string; service?: string }>;
  next_since: string | null;  // exclusive cursor: the last line's instant + 1 ns
}
```

`ts` is `null` where the source has no reliable timestamp (nginx). Docker and compose fold stderr
into stdout (`2>&1`), so their `stream` is always `stdout`; journald maps priority <= 3 to
`stderr`.

**Paging.** With `--since` the page holds the **oldest** lines of the window: pass `next_since` as
the next `--since` until `truncated` is `false`, and every line comes back exactly once. `--tail`
cannot be combined with `--since`. Without `--since` the page holds the **newest** lines.
`next_since` is `null` when the page returned nothing: keep the `--since` you had. `--grep` on
journald matches the message only; on docker, compose and nginx the raw line.

## Verdict fields — `degraded`, `risk_signals`, `dead_end_risk`

`check overview`/`mem`/`disk` carry `degraded` (sections whose command failed; their reading is
`null`, never zero), `risk_signals` (`disk` above 90 % used, `mem_pressure` when PSI memory
`some avg10` is above 10 %) and `dead_end_risk` (`true` when a reading is at risk, `null` when
`disk` or `mem` could not be read and nothing known is at risk, else `false`). Read these first.

## Ports

`check ports`/`security listeners` return `{proto, local_addr, port, process, pid}`; container port
mappings are `{host_ip, host_port, container_port, proto}`. Never a raw `ss` line.

## Confirming a change landed

Follow a mutating op with the matching read: `services restart` then `services healthcheck`,
`config put` then `config get`, `deploy run` then `deploy status`.
