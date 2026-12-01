import type { ConnectionIdentity } from './scrub.ts';
import type { TransportDeps } from './transport.ts';

/**
 * Shared contract for the transport, output, and (later) registry layers.
 *
 * Envelope is the zero-knowledge boundary: the only identity field it carries is
 * `alias`. There is deliberately no host/user/port/ip field anywhere in this type —
 * that omission is the structural half of the zero-knowledge guarantee (the other
 * half is the transport discarding ssh stderr before it ever reaches an ErrorInfo).
 */
export interface Envelope<T> {
  /** Shape version of this envelope; fields are only ever added within a version. */
  schema_version: 1;
  ok: boolean;
  alias: string;
  ran_at: string;
  command: string;
  duration_ms: number;
  /** How many values `scrub` masked while building this envelope — a count, never the originals. */
  scrubbed: number;
  data: T | null;
  error: ErrorInfo | null;
  /** Present (true) only when `--max-bytes`, `--limit` or the transport cap cut the output. */
  output_truncated?: true;
  /** `--fields` paths that matched nothing in `data`; present only when some did not. */
  fields_unmatched?: string[];
  /** Present only when something beside the op itself failed; `ok`, `data` and `error` are still
   *  the op's own result. */
  warnings?: EnvelopeWarning[];
}

/** The part of the audit log a write failed on: its directory, the rotation into an archive, or
 *  the append to the log file itself. */
export type AuditPathRole = 'state_dir' | 'audit_archive' | 'audit_file';

/** Something to say beside a result that stands. `AUDIT_UNWRITABLE`: the audit line could not be
 *  written. `PROBE_READONLY_UNVERIFIED`: a probe ran, but a step names something sshepherd cannot
 *  vouch only reads. `EXEC_READONLY_UNVERIFIED`: the same for a `mutating = false` exec
 *  definition. */
export interface EnvelopeWarning {
  code: 'AUDIT_UNWRITABLE' | 'PROBE_READONLY_UNVERIFIED' | 'EXEC_READONLY_UNVERIFIED';
  message: string;
  /** What to do about it. */
  hint: string;
  /** `AUDIT_UNWRITABLE`: which part of the audit log refused the write — a role, never the path. */
  path_role?: AuditPathRole;
  /** `AUDIT_UNWRITABLE`: the filesystem's error code (`EACCES`, `ENOSPC`, `EROFS`, `ENOTDIR`),
   *  when it gave one. */
  errno?: string;
  /** `PROBE_READONLY_UNVERIFIED`: the probe step. */
  step?: string;
  /** `EXEC_READONLY_UNVERIFIED`: the definition's name. */
  def?: string;
  /** What could not be confirmed to only read, program and verb names. */
  reason?: string;
}

export type SshErrorCode =
  | 'UNKNOWN_ALIAS'
  | 'CONNECT_TIMEOUT'
  | 'AUTH_FAILED'
  | 'HOST_KEY_CHANGED'
  | 'HOST_KEY_UNKNOWN'
  | 'HOST_KEY_FINGERPRINT_MISMATCH'
  | 'KNOWN_HOSTS_UNWRITABLE'
  | 'SSH_TRANSPORT_ERROR'
  | 'COMMAND_FAILED'
  | 'COMMAND_TIMEOUT'
  | 'CONFIRMATION_REQUIRED'
  | 'VALIDATION_ERROR'
  | 'INVALID_ARGS'
  | 'PARSE_ERROR'
  | 'UNKNOWN_SUBGROUP'
  | 'CONFIG_PARSE_ERROR'
  | 'AUDIT_WRITE_FAILED'
  | 'OUTPUT_TOO_LARGE'
  | 'PROFILE_DENIED'
  | 'DDL_REFUSED'
  | 'LOCK_HELD'
  | 'PROBE_NOT_READ_ONLY'
  | 'LINT_FINDINGS'
  | 'DRY_RUN_UNSUPPORTED'
  | 'RUN_STATE_CORRUPT'
  | 'RECIPE_NAME_CONFLICT'
  | 'MIGRATE_MISMATCH'
  | 'INTERNAL_ERROR';

/**
 * `message` is always a static human string looked up by `code`, never raw ssh
 * stderr — ssh chatter can contain hostnames/IPs, a per-code constant cannot.
 */
export interface ErrorInfo {
  code: SshErrorCode;
  message: string;
  /** One sentence on what to do about this code — static per code unless the raiser knows better. */
  hint: string;
  /** Whether running the very same command again can plausibly succeed. */
  retryable: boolean;
  /** An exact, runnable command that moves the caller forward; absent when none is knowable. */
  next?: string;
  /** Close matches for a misspelt alias, group, action, flag, pg-target or recipe name. */
  did_you_mean?: string[];
  remote_exit?: number;
  /** Timeout errors only: where the clock ran out — opening the connection or running the command. */
  phase?: 'connect' | 'command';
  /** Timeout errors only: the limit that expired, in seconds (ConnectTimeout, or the command budget). */
  timeout_sec?: number;
  /** `COMMAND_TIMEOUT` only: the `--timeout` budget the command was given. */
  budget_sec?: number;
  /** Timeout errors only: wall time spent in that phase before it was cut off. */
  elapsed_ms?: number;
  /** `AUDIT_WRITE_FAILED` only: how the op itself ended — `ok`/`error` mean it ran, `refused` that it
   *  did not, `dry-run` that it only reported its plan. */
  op_outcome?: 'ok' | 'error' | 'refused' | 'dry-run';
  /** `AUDIT_WRITE_FAILED` only: the op's own error, when it had one; `data` keeps its result. */
  op_error?: ErrorInfo;
  /** Non-255 exits only: the last lines of the remote command's stderr, scrubbed. */
  stderr_tail?: string;
  /** Structured detail an op recovered from the failure (`db` ops: `sql_error`), scrubbed. */
  data?: Record<string, unknown>;
}

/** Optional guidance a raiser attaches to an `OpError`; each field overrides the per-code default. */
export interface ErrorExtras {
  hint?: string;
  next?: string;
  did_you_mean?: string[];
  remote_exit?: number;
  stderr_tail?: string;
  /** Structured detail for `ErrorInfo.data` (`LOCK_HELD`: the holder's run_id). */
  data?: Record<string, unknown>;
  /** Overrides the per-code `retryable` default (an error that needs an operator fix first sets false). */
  retryable?: boolean;
}

/**
 * A failure the caller can act on, raised anywhere on the way to an `Envelope` and turned
 * into its `ErrorInfo` by `executeOp` or the CLI's top-level catch — `code`/`message` go in
 * as written (a local validation message carries no ssh-stderr leak risk), `extras` refine
 * the per-code guidance.
 */
export class OpError extends Error {
  constructor(
    public readonly code: SshErrorCode,
    message: string,
    public readonly extras: ErrorExtras = {},
  ) {
    super(message);
    this.name = 'OpError';
  }
}

/** What a `shape` returns when it masked values itself (the PEM line pass over `logs *` and
 *  `files tail`), so the count reaches the envelope's `scrubbed` with the scrubber's own. */
export class Premasked<T> {
  constructor(
    public readonly data: T,
    public readonly count: number,
  ) {}
}

/**
 * Thrown by an `OpSpec.runLocal` implementation that needs to fail with a structured,
 * agent-facing error instead of always succeeding — `executeOp` catches this specifically and
 * builds the `ErrorInfo` from `code`/`message` directly (bypassing the static `ERROR_MESSAGES`
 * lookup `errorInfo()` uses for transport-originated errors, since a `runLocal` validation
 * message carries no ssh-stderr leak risk and is more useful to the caller when specific).
 */
export class OpRunLocalError extends OpError {
  constructor(code: SshErrorCode, message: string, extras: ErrorExtras = {}) {
    super(code, message, extras);
    this.name = 'OpRunLocalError';
  }
}

/**
 * Internal only — the transport's raw return. `transportStderr` is consumed by the
 * error classifier and then discarded; it must never be copied into an ErrorInfo or
 * an Envelope.
 */
export interface RawResult {
  code: number;
  stdout: string;
  transportStderr: string;
  commandStderr: string;
  timedOut: boolean;
  /** stdout hit `MAX_STDOUT_BYTES`: `stdout` is the head (or, for a mutating op, the tail) of the output. */
  outputTruncated?: boolean;
}

/** What an op's shaped output can carry from the remote: `none` (constants, local state, echoed
 *  args), `metadata` (structured system facts — names, sizes, process command lines), `content`
 *  (file text, log lines, query rows). `executeOp` scrubs `metadata` and `content` output. */
export type Exposure = 'none' | 'metadata' | 'content';

/** Extra fields an op adds to its audit row (`db exec`: the SQL's sha256 and the tables it names —
 *  never the SQL itself; `deploy run`: each file step's sha256 by step name — never the file). */
export interface AuditExtra {
  sqlSha256?: string;
  tables?: string[];
  stepSha256?: Record<string, string>;
}

export type OutputMode = 'native-json' | 'ndjson' | 'raw' | { parse: (stdout: string) => unknown };

/** What an op's `--dry-run` reports instead of running. */
export interface OpPlan {
  /** The remote command the op would run, with any payload it carries (file content, a request
   *  body) replaced by `maskedPayload`; null for an op that changes only this machine. */
  remote_command: string | null;
  /** What a local-only op would change on this machine. */
  local_action?: string;
  /** How to reverse the change, or why it cannot be. */
  undo: string;
  /** Op-specific counts (`files sync`: files, directories, bytes). */
  counts?: Record<string, number>;
  /** `exec run`: the definition the call names, its argv with the params bound, and whether
   *  sshepherd found nothing in it that may write (`false` comes with a warning). */
  definition?: { name: string; argv: string[]; container: string | null; read_only: boolean };
  /** `exec run`: the ssh alias the command would run on. */
  alias?: string;
}

/** A payload's stand-in inside a planned command: its size and sha256, never its bytes. */
export function maskedPayload(payload: string | Uint8Array): string {
  const bytes = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : payload;
  const sha256 = new Bun.CryptoHasher('sha256').update(bytes).digest('hex');
  return `<payload: ${bytes.length} bytes, sha256 ${sha256}>`;
}

/** The per-alias remote lock a mutating op's remote commands run under (`src/lock.ts`). */
export interface RemoteLockHandle {
  /** This run's id, written into the holder record and the audit row. */
  runId: string;
  /** `remoteCmd` wrapped so it runs only while this run holds the alias's lock. */
  wrap: (remoteCmd: string, timeoutSec: number) => string;
  /** Takes this run's lock lines out of a wrapped command's stderr, records a reclaim, and returns
   *  the `LOCK_HELD` error when another run held the lock (the command did not run). */
  settle: (commandStderr: string) => { stderr: string; held: ErrorInfo | null };
}

export interface OpContext {
  alias: string;
  args: Record<string, string | boolean>;
  /** Set by `executeOp` for a mutating op: this run's id (its lock record and audit row). */
  runId?: string;
}

/** What a `runLocal` that ran something on the host hands back for the envelope: the alias's
 *  identity for the scrubber, the command's stderr for `error.stderr_tail`, and `data` for a
 *  failure. */
export interface RemoteReport {
  identity?: ConnectionIdentity;
  commandStderr?: string;
  /** The envelope's `data` beside a failed run's error (`deploy run`: the steps and which failed). */
  failureData?: Record<string, unknown>;
}

export interface ArgSpec {
  name: string;
  kind: 'positional' | 'flag';
  required: boolean;
  description: string;
}

/**
 * Declarative allowlist gate, enforced once in `executeOp` before `buildRemote` runs —
 * no op's `buildRemote` calls an assert function itself (see `coding-standard.md` rule 17,
 * "Centralized by Default"). `path` covers `config`/`files` ops whose named arg is a
 * remote path that must be pre-declared per-alias in that scope's `<scope>-allowlist.toml`
 * (exactly, or with `within` under a declared entry).
 * `reveal-keys` covers `files cat --reveal`: the named arg is a comma-separated key list,
 * each checked against a hardcoded secret-pattern denylist first (never overridable), then
 * against the per-alias `reveal-allowlist.toml`.
 */
export type AllowlistPolicy =
  | {
      kind: 'path';
      scope: 'config' | 'files';
      argName: string;
      /** The arg may be absent (`env keys --container X` carries no path); present, it is checked. */
      optional?: boolean;
      /** The path may also sit under an allowlisted entry (`files grep`/`find` roots), never via `..`. */
      within?: boolean;
    }
  | { kind: 'reveal-keys'; argName: string };

/**
 * One registry row per op (registry-dispatch pattern — coding-standard.md rule 5/17).
 * `buildRemote` returns `null` for the handful of host-local ops (e.g. `hosts list`)
 * that never open an ssh connection; those ops must supply `runLocal` instead.
 * `shape` maps the parsed stdout (per `output`) into the envelope's `data` payload.
 */
export interface OpSpec<T = unknown> {
  group: string;
  name: string;
  summary: string;
  args: ArgSpec[];
  mutating: boolean;
  exposes: Exposure;
  /** Default true: a non-255 failure carries `error.stderr_tail`. False where stderr can echo the
   *  very content the op masks (`files cat`, `config get`). */
  exposeStderr?: boolean;
  /** Output that can hold a printed env file (`deploy run` steps): a run of env-file lines has
   *  every value masked, whatever its key (`ScrubOptions.maskEnvBlocks`). */
  maskEnvBlocks?: true;
  timeoutSec: number;
  /** Optional: the default budget for this call when it depends on what the call names (an exec
   *  definition's own `timeout`); `--timeout` still overrides it. */
  timeoutSecFor?: (ctx: OpContext) => number;
  /** Which end of an over-long payload survives a byte cap: `tail` for output whose last lines
   *  decide the outcome (deploy steps); default `head`. */
  truncateKeeps?: 'head' | 'tail';
  /** Which items `--limit N` keeps: `tail` for output whose newest entries matter (logs); default `head`. */
  limitKeeps?: 'head' | 'tail';
  /** Stdout read ceiling for this op in place of `MAX_STDOUT_BYTES` (`files download` writes its
   *  payload to disk, so it reads up to its own file limit). */
  maxStdoutBytes?: number;
  /** Line-shaped output: holds every line to `MAX_LINE_BYTES`, after the scrubber has seen it whole. */
  capLines?: (data: unknown) => { data: unknown; cut: boolean };
  /** Re-derives the counters in `data` (`lines_returned`, `truncated`, `next_since`) once
   *  `--limit`/`--max-bytes` cut it; `sourceCut` says the transport already stopped reading early,
   *  and `unselected` is `data` before `--fields` (a field the caller dropped can still decide). */
  recount?: (before: unknown, after: unknown, sourceCut: boolean, unselected: unknown) => unknown;
  output: OutputMode;
  buildRemote: (ctx: OpContext) => string | null;
  shape: (parsed: unknown, ctx: OpContext) => T | Premasked<T>;
  /** Optional: called on the failure path (`result.error` set) to pull additional
   *  structured context out of the raw transport result's stdout — e.g. which recipe
   *  step failed. Reads `raw.stdout` only, never `transportStderr`/`commandStderr`.
   *  Returns `undefined` when nothing to add, in which case `data` stays `null`. */
  shapeError?: (raw: RawResult, ctx: OpContext) => Record<string, unknown> | undefined;
  /** Optional: recovers structured detail from a failed command's stderr into `error.data`
   *  (scrubbed with the rest of the envelope) — e.g. psql's `ERROR:`/`DETAIL:`/`HINT:` lines. */
  errorData?: (commandStderr: string) => Record<string, unknown> | undefined;
  /** Optional: a more precise error read off a failed command's stderr (psql's own statement or
   *  lock timeout becomes `COMMAND_TIMEOUT`); `undefined` keeps the transport's error. */
  refineError?: (commandStderr: string, error: ErrorInfo, ctx: OpContext) => ErrorInfo | undefined;
  /** Args resolved from local config that an envelope never carries (a db target's user,
   *  database, container, compose file, service): masked as whole words in every error. */
  hiddenArgs?: string[];
  /** Args holding text the caller wrote that an error may quote back (`db query`'s SQL): a psql
   *  error value repeating one of its whole tokens stays visible in errors. */
  echoArgs?: string[];
  /** `lock` is set for a mutating op that is about to change something: a host-local op that still
   *  runs a remote change (`files sync`'s apply step) wraps that command with it. */
  runLocal?: (
    ctx: OpContext,
    sshConfigPath: string,
    transport?: TransportDeps,
    lock?: RemoteLockHandle,
    report?: RemoteReport,
  ) => T | Promise<T>;
  /** What `--dry-run` reports instead of running. Required on every mutating op (the registry
   *  contract test holds it); an op without one refuses `--dry-run`. */
  plan?: (ctx: OpContext) => OpPlan;
  /** The op's own `--dry-run` path runs instead of `plan()`'s report (`deploy run` prints its
   *  resolved recipe); it must contact nothing. */
  ownDryRun?: true;
  /** Optional: what a run that goes ahead should still tell the caller, beside its result; the
   *  warnings are scrubbed with the envelope and their codes go on the audit row. */
  warnings?: (ctx: OpContext) => EnvelopeWarning[];
  /** Optional: an error a successful result itself amounts to (`recipe lint` findings); `data`
   *  keeps the result. */
  resultError?: (data: unknown) => ErrorInfo | undefined;
  /** Optional: one or more allowlist gates `executeOp` enforces before `buildRemote`. */
  allowlist?: AllowlistPolicy[];
  /** Optional: fields for this op's audit row, called once when the row is written; `stateDir` is
   *  the audit log's directory, where the op may keep a private side file the fields point at. */
  auditFields?: (ctx: OpContext, stateDir: string) => AuditExtra | undefined;
}
