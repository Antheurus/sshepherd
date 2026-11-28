import { describeError } from './errors.ts';
import {
  REMOTE_LOCK_RECORD_WAIT_SEC,
  REMOTE_LOCK_STALE_MARGIN_SEC,
  REMOTE_LOCK_TIMEOUT_SEC,
  REMOTE_LOCK_WAIT_SEC,
} from './limits.ts';
import { shq } from './quote.ts';
import type { ErrorInfo, RemoteLockHandle } from './types.ts';

/** Hex chars of the alias sha256 in the lock's name: the host sees a hash, never the alias. */
const LOCK_NAME_HEX_CHARS = 16;
/** The wrapper's exit when another run holds the lock (EX_TEMPFAIL); the command never started. */
const LOCK_HELD_EXIT = 75;
const RUN_ID_SHAPE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const WHOLE_NUMBER = /^\d{1,10}$/;

/** One lock per alias on the host it names, so two machines or sessions changing that host through
 *  the same alias take turns. */
export function remoteLockPath(alias: string): string {
  const name = new Bun.CryptoHasher('sha256')
    .update(alias)
    .digest('hex')
    .slice(0, LOCK_NAME_HEX_CHARS);
  return `/tmp/sshepherd-lock-${name}`;
}

/**
 * Takes the lock with an atomic `mkdir` (busybox and GNU alike), writes `<run_id> <start> <timeout>`
 * into it, runs the op's command as argv ("$@", so the command is never quoted a second time), and
 * removes the lock on exit only while the record is still its own. A lock older than its holder's
 * timeout plus the stale margin (or, with no readable record, `REMOTE_LOCK_TIMEOUT_SEC` by the
 * directory's mtime) is reclaimed; a lock too young to have its record yet is waited on for it under a second `mkdir` guard that re-reads the record, so two
 * waiters never both reclaim, and a guard left by a crash is itself broken after the margin.
 * No single quote appears in the script, so `shq` wraps it without growing it.
 */
function lockScript(path: string, runId: string, timeoutSec: number): string {
  return [
    `L=${path} R=${runId} T=${timeoutSec} M=${REMOTE_LOCK_STALE_MARGIN_SEC} U=${REMOTE_LOCK_TIMEOUT_SEC} W=${REMOTE_LOCK_WAIT_SEC} Y=${REMOTE_LOCK_RECORD_WAIT_SEC}`,
    'e=$(($(date +%s)+W))',
    'while ! mkdir "$L" 2>/dev/null; do',
    'h=unknown s= t=',
    'read -r h s t 2>/dev/null <"$L/holder"',
    '[ -n "$h" ] || h=unknown',
    'case $s in ""|*[!0-9]*) s=$(stat -c %Y "$L" 2>/dev/null) || continue;; esac',
    'case $t in ""|*[!0-9]*) t=$U;; esac',
    'n=$(date +%s)',
    'if [ $((n-s)) -gt $((t+M)) ]; then',
    'if mkdir "$L.r" 2>/dev/null; then',
    'g=unknown; read -r g _ 2>/dev/null <"$L/holder"; [ -n "$g" ] || g=unknown',
    '[ "$g" = "$h" ] && rm -rf "$L" && echo "SSHEPHERD_LOCK_$R reclaimed $h" >&2',
    'rmdir "$L.r"',
    'else',
    'g=$(stat -c %Y "$L.r" 2>/dev/null) && [ $((n-g)) -gt $M ] && rmdir "$L.r" 2>/dev/null',
    'fi',
    '[ -d "$L" ] && sleep 1',
    'continue',
    'fi',
    'if [ "$h" = unknown ] && [ $((n-s)) -lt $Y ]; then sleep 1; continue; fi',
    `[ "$n" -ge "$e" ] && { echo "SSHEPHERD_LOCK_$R held $h $((n-s)) $t" >&2; exit ${LOCK_HELD_EXIT}; }`,
    'sleep 1',
    'done',
    'printf "%s %s %s\\n" "$R" "$(date +%s)" "$T" >"$L/holder"',
    'x() { o=; read -r o _ 2>/dev/null <"$L/holder"; [ "$o" != "$R" ] || rm -rf "$L"; }',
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
      }
    }
    return { stderr: kept.join('\n'), held };
  }
}
