import { describeError } from './errors.ts';
import {
  REMOTE_LOCK_FUTURE_MTIME_MARGIN_SEC,
  REMOTE_LOCK_RECORD_MAX_BYTES,
  REMOTE_LOCK_RECORD_MAX_DIGITS,
  REMOTE_LOCK_RECORD_WAIT_SEC,
  REMOTE_LOCK_STALE_MARGIN_SEC,
  REMOTE_LOCK_START_AHEAD_MAX_SEC,
  REMOTE_LOCK_TIMEOUT_SEC,
  REMOTE_LOCK_WAIT_SEC,
} from './limits.ts';
import { shq } from './quote.ts';
import type { ErrorInfo, RemoteLockHandle } from './types.ts';

/** Hex chars of the alias sha256 in the lock's name: the host sees a hash, never the alias. */
const LOCK_NAME_HEX_CHARS = 16;
/** The wrapper's exit when another run holds the lock (EX_TEMPFAIL); the command never started. */
const LOCK_HELD_EXIT = 75;
/** The wrapper's exit when the lock cannot be created at all (EX_CANTCREAT); the command never started. */
const LOCK_UNWRITABLE_EXIT = 73;
/** The host directory every lock lives in. */
const LOCK_PARENT_DIR = '/tmp';
const RUN_ID_SHAPE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const WHOLE_NUMBER = /^\d{1,10}$/;
/** `case` pattern of a record field longer than `REMOTE_LOCK_RECORD_MAX_DIGITS`. */
const TOO_MANY_DIGITS = `${'?'.repeat(REMOTE_LOCK_RECORD_MAX_DIGITS + 1)}*`;

/** One lock per alias on the host it names, so two machines or sessions changing that host through
 *  the same alias take turns. */
export function remoteLockPath(alias: string): string {
  const name = new Bun.CryptoHasher('sha256')
    .update(alias)
    .digest('hex')
    .slice(0, LOCK_NAME_HEX_CHARS);
  return `${LOCK_PARENT_DIR}/sshepherd-lock-${name}`;
}

/**
 * Takes the lock with an atomic `mkdir` (busybox and GNU alike), writes `<run_id> <start> <timeout>`
 * into it, runs the op's command as argv ("$@", so the command is never quoted a second time), and
 * removes the lock on exit only while the record is still its own. A lock older than its holder's
 * timeout plus the stale margin (or, with no readable record, `REMOTE_LOCK_TIMEOUT_SEC` by the
 * directory's mtime) is reclaimed; a lock too young to have its record yet is waited on for it under a second `mkdir` guard that re-reads the record, so two
 * waiters never both reclaim, and a guard left by a crash is itself broken after the margin.
 * The record is untrusted: a field that is not a plain number of at most
 * `REMOTE_LOCK_RECORD_MAX_DIGITS` digits counts as missing, its timeout is capped at
 * `REMOTE_LOCK_TIMEOUT_SEC`, and a start ahead of the host's clock is replaced by the directory's
 * mtime and judged by `REMOTE_LOCK_TIMEOUT_SEC`; a directory mtime ahead of the clock by more than
 * `REMOTE_LOCK_FUTURE_MTIME_MARGIN_SEC` is stamped with now, so the lock ages from then. The record
 * is read only from a regular file, capped at `REMOTE_LOCK_RECORD_MAX_BYTES`; a FIFO, symlink or
 * device there counts as no record. A stale lock this user cannot remove, and the wait for a missing
 * record, both end at the wait deadline as held; a lock that cannot be created and does not exist
 * (its parent unwritable, read-only or full) ends at once as unwritable.
 * No single quote appears in the script, so `shq` wraps it without growing it.
 */
function lockScript(path: string, runId: string, timeoutSec: number): string {
  return [
    `L=${path} R=${runId} T=${timeoutSec} M=${REMOTE_LOCK_STALE_MARGIN_SEC} U=${REMOTE_LOCK_TIMEOUT_SEC} W=${REMOTE_LOCK_WAIT_SEC} Y=${REMOTE_LOCK_RECORD_WAIT_SEC} F=${REMOTE_LOCK_START_AHEAD_MAX_SEC} G=${REMOTE_LOCK_FUTURE_MTIME_MARGIN_SEC} B=${REMOTE_LOCK_RECORD_MAX_BYTES}`,
    'e=$(($(date +%s)+W))',
    `q() { echo "SSHEPHERD_LOCK_$R held $h $((n-s)) $t" >&2; exit ${LOCK_HELD_EXIT}; }`,
    'r() { h= s= t=; [ -f "$L/holder" ] && ! [ -L "$L/holder" ] && read -r h s t 2>/dev/null <<E',
    '$(head -c $B "$L/holder" 2>/dev/null)',
    'E',
    '[ -n "$h" ] || h=unknown; }',
    'while ! mkdir "$L" 2>/dev/null; do',
    'if ! [ -e "$L" ] && ! [ -L "$L" ]; then',
    'mkdir "$L" 2>/dev/null && break',
    `[ -e "$L" ] || [ -L "$L" ] || { echo "SSHEPHERD_LOCK_$R unwritable" >&2; exit ${LOCK_UNWRITABLE_EXIT}; }`,
    'fi',
    'n=$(date +%s)',
    'r',
    'a=$(stat -c %Y "$L" 2>/dev/null) || a=$n',
    `case $s in ""|0?*|*[!0-9]*|${TOO_MANY_DIGITS}) s=$a;; esac`,
    `case $t in ""|0?*|*[!0-9]*|${TOO_MANY_DIGITS}) t=$U;; esac`,
    '[ "$t" -gt "$U" ] && t=$U',
    '[ "$s" -gt $((n+F)) ] && s=$a t=$U',
    '[ "$s" -gt $((n+G)) ] && { touch -h "$L" 2>/dev/null; s=$n t=$U; }',
    '[ "$s" -gt "$n" ] && s=$n',
    'if [ $((n-s)) -gt $((t+M)) ]; then',
    'if mkdir "$L.r" 2>/dev/null; then',
    'g=$(r; echo "$h")',
    '[ "$g" = "$h" ] && rm -rf "$L" 2>/dev/null && echo "SSHEPHERD_LOCK_$R reclaimed $h" >&2',
    'rmdir "$L.r"',
    'else',
    'g=$(stat -c %Y "$L.r" 2>/dev/null) && [ $((n-g)) -gt $M ] && rmdir "$L.r" 2>/dev/null',
    'fi',
    '[ -e "$L" ] || continue',
    '[ "$n" -ge "$e" ] && q',
    'sleep 1',
    'continue',
    'fi',
    'if [ "$h" = unknown ] && [ $((n-s)) -lt $Y ] && [ "$n" -lt $((e+Y)) ]; then sleep 1; continue; fi',
    '[ "$n" -ge "$e" ] && q',
    'sleep 1',
    'done',
    'printf "%s %s %s\\n" "$R" "$(date +%s)" "$T" >"$L/holder"',
    'x() { o=$(r; echo "$h"); [ "$o" != "$R" ] || rm -rf "$L"; }',
    'trap x EXIT',
    'trap "exit 129" HUP',
    'trap "exit 130" INT',
    'trap "exit 143" TERM',
    '"$@"',
    'c=$?',
    'x',
    'trap - EXIT',
    'exit $c',
  ].join('\n');
}

function lockHeldError(alias: string, fields: string[]): ErrorInfo {
  const [holder = '', held = '', timeout = ''] = fields;
  const holderRunId = RUN_ID_SHAPE.test(holder) ? holder : null;
  const heldSec = WHOLE_NUMBER.test(held) ? Number(held) : null;
  const holderTimeoutSec = WHOLE_NUMBER.test(timeout) ? Number(timeout) : null;
  return describeError(
    'LOCK_HELD',
    `another sshepherd run (run_id ${holderRunId ?? 'unknown'}) holds the remote lock of '${alias}'${heldSec === null ? '' : ` since ${heldSec} s`}${holderTimeoutSec === null ? '' : ` of its ${holderTimeoutSec} s timeout`}; nothing ran`,
    {
      data: {
        holder_run_id: holderRunId,
        held_sec: heldSec,
        holder_timeout_sec: holderTimeoutSec,
      },
    },
  );
}

function lockUnwritableError(alias: string): ErrorInfo {
  return describeError(
    'LOCK_HELD',
    `the remote lock of '${alias}' could not be created: ${LOCK_PARENT_DIR} on the host is not writable by this ssh user, is read-only, or is full; nothing ran`,
    {
      hint: `Nothing ran. Free space in ${LOCK_PARENT_DIR} on the host, or make it writable (and not read-only) for this ssh user, then run this again.`,
      data: { holder_run_id: null, held_sec: null, holder_timeout_sec: null },
      retryable: false,
    },
  );
}

/** One mutating run's hold on its alias's remote lock. */
export class RemoteLock implements RemoteLockHandle {
  /** The stale holder this run reclaimed (`unknown` when its record was unreadable), for the audit row. */
  reclaimed: string | null = null;

  constructor(
    private readonly alias: string,
    readonly runId: string = Bun.randomUUIDv7(),
  ) {}

  wrap(remoteCmd: string, timeoutSec: number): string {
    return `sh -c ${shq(lockScript(remoteLockPath(this.alias), this.runId, timeoutSec))} sshepherd-lock ${remoteCmd}`;
  }

  settle(commandStderr: string): { stderr: string; held: ErrorInfo | null } {
    const prefix = `SSHEPHERD_LOCK_${this.runId} `;
    let held: ErrorInfo | null = null;
    const kept: string[] = [];
    for (const line of commandStderr.split('\n')) {
      if (!line.startsWith(prefix)) {
        kept.push(line);
        continue;
      }
      const [kind = '', ...fields] = line.slice(prefix.length).trim().split(' ');
      if (kind === 'reclaimed') {
        const holder = fields[0] ?? '';
        this.reclaimed = RUN_ID_SHAPE.test(holder) ? holder : 'unknown';
      } else if (kind === 'held') {
        held = lockHeldError(this.alias, fields);
      } else if (kind === 'unwritable') {
        held = lockUnwritableError(this.alias);
      }
    }
    return { stderr: kept.join('\n'), held };
  }
}
