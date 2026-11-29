import { describe, expect, test } from 'bun:test';
import { RemoteLock, remoteLockPath } from '../lock.ts';

const PROJECT = process.env.SSHEPHERD_SMOKE_PROJECT ?? '';
const CONTAINERS =
  PROJECT.length > 0
    ? ['debian', 'alpine'].map((variant) => `${PROJECT}-fixture-sshd-${variant}`)
    : [];
const FIXTURE_UP =
  CONTAINERS.length > 0 &&
  CONTAINERS.every(
    (name) =>
      Bun.spawnSync(['docker', 'inspect', '-f', '{{.State.Running}}', name])
        .stdout.toString()
        .trim() === 'true',
  );
const PROBE_ALIAS = 'audit-14a2-lock-probe';
const HOLDER_ID = '01900000-0000-7000-8000-0000000a14a2';
const WAITER_ID = '01900000-0000-7000-8000-0000000b14a2';
const OUTER_TIMEOUT_SEC = 15;
const BUDGET_MS = 8_000;
const LOCK = remoteLockPath(PROBE_ALIAS);
/** A directory of busybox applet links put first on PATH, so the wrapper's touch, stat, head and
 *  date are busybox's own and not the coreutils the alpine fixture also ships. */
const BUSYBOX_BIN = '/tmp/a14a2-bb';

interface LockRun {
  code: number;
  elapsedMs: number;
  stderr: string;
  stdout: string;
}

function sh(container: string, script: string, user = 'root'): string {
  return Bun.spawnSync(['docker', 'exec', '-u', user, container, 'sh', '-c', script])
    .stdout.toString()
    .trim();
}

function cleanup(container: string): void {
  sh(container, `rm -rf ${LOCK} ${LOCK}.r /tmp/a14a2-ro`);
}

function now(container: string): number {
  return Number(sh(container, 'date +%s'));
}

function mtime(container: string): number {
  return Number(sh(container, `stat -c %Y ${LOCK}`));
}

function setMtime(container: string, epoch: number, user = 'root'): void {
  sh(container, `touch -h -d @${epoch} ${LOCK}`, user);
}

/** Plants the lock dir as `user` with `snippet` (`$P` is the lock path), its mtime `ageSec` in
 *  the past (negative = future). */
function plant(container: string, snippet: string, ageSec: number, user = 'root'): void {
  cleanup(container);
  sh(
    container,
    [
      `P=${LOCK}`,
      'umask 022',
      `S=$(($(date +%s)-(${ageSec})))`,
      'mkdir "$P"',
      snippet,
      `touch -h -d @$(($(date +%s)-(${ageSec}))) "$P"`,
    ].join('\n'),
    user,
  );
}

function record(start: number): string {
  return `printf '%s\\n' '${HOLDER_ID} ${start} 20' > "$P/holder"`;
}

function wrapped(path = LOCK, busybox = false): string {
  const script = new RemoteLock(PROBE_ALIAS, WAITER_ID)
    .wrap("'echo' 'RAN'", 20)
    .replaceAll(LOCK, path);
  return busybox ? `PATH=${BUSYBOX_BIN}:$PATH; ${script}` : script;
}

function run(container: string, user = 'root', script = wrapped()): LockRun {
  const started = Date.now();
  const proc = Bun.spawnSync([
    'docker',
    'exec',
    '-u',
    user,
    container,
    'timeout',
    '-s',
    'KILL',
    String(OUTER_TIMEOUT_SEC),
    'sh',
    '-c',
    script,
  ]);
  return {
    code: proc.exitCode ?? -1,
    elapsedMs: Date.now() - started,
    stderr: proc.stderr.toString(),
    stdout: proc.stdout.toString(),
  };
}

function outcome(result: LockRun): string {
  if (result.code === 0 && result.stdout.includes('RAN')) return 'ran';
  if (result.code === 75) return 'held';
  if (result.code === 73) return 'unwritable';
  return `code ${result.code}`;
}

function heldAge(result: LockRun): number {
  return Number(/ held \S+ (\d+) /.exec(result.stderr)?.[1] ?? -1);
}

async function spawnRun(container: string, script: string): Promise<LockRun> {
  const started = Date.now();
  const proc = Bun.spawn(
    [
      'docker',
      'exec',
      container,
      'timeout',
      '-s',
      'KILL',
      String(OUTER_TIMEOUT_SEC),
      'sh',
      '-c',
      script,
    ],
    { stdout: 'pipe', stderr: 'pipe' },
  );
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { code, elapsedMs: Date.now() - started, stderr, stdout };
}

describe('audit-14a2: settle() of the unwritable marker', () => {
  test('the unwritable line maps to a LOCK_HELD error that names /tmp and says nothing ran', () => {
    const lock = new RemoteLock(PROBE_ALIAS, WAITER_ID);
    const settled = lock.settle(`noise\nSSHEPHERD_LOCK_${WAITER_ID} unwritable\n`);
    expect({
      stderr: settled.stderr,
      code: settled.held?.code,
      names: settled.held?.message.includes('/tmp') ?? false,
      nothingRan: settled.held?.message.includes('nothing ran') ?? false,
    }).toEqual({ stderr: 'noise\n', code: 'LOCK_HELD', names: true, nothingRan: true });
  });

  // RED = finding. A /tmp that is not writable or read-only does not heal by re-running: the
  // house contract marks an error whose hint asks for an operator fix first as not retryable
  // (COMMAND_FAILED, DDL_REFUSED), and this error's own hint says to fix /tmp, then run again.
  test('the unwritable error is not marked retryable (its hint asks for an operator fix first)', () => {
    const lock = new RemoteLock(PROBE_ALIAS, WAITER_ID);
    const settled = lock.settle(`SSHEPHERD_LOCK_${WAITER_ID} unwritable\n`);
    expect(settled.held?.retryable).toBe(false);
  });
});

describe.skipIf(!FIXTURE_UP)('audit-14a2: the remote lock wrapper, live', () => {
  for (const container of CONTAINERS) {
    if (FIXTURE_UP && container.endsWith('alpine')) {
      sh(
        container,
        `mkdir -p ${BUSYBOX_BIN} && for a in touch stat head date mkdir rm rmdir sleep; do ln -sf /bin/busybox ${BUSYBOX_BIN}/$a; done`,
      );
    }
    for (const busybox of container.endsWith('alpine') ? [false, true] : [false]) {
      const tag = `${container}${busybox ? ' (busybox applets)' : ''}`;
      const script = wrapped(LOCK, busybox);

      test(`${tag}: clock step back with a record → held at 0, dir stamped with now, reclaimed once it is stale from that stamp`, () => {
        const n = now(container);
        plant(container, record(n + 100_000), -100_000);
        const first = run(container, 'root', script);
        const stamped = mtime(container);
        setMtime(container, n - 3_700);
        const second = run(container, 'root', script);
        const left = sh(container, `ls -d ${LOCK} 2>/dev/null | wc -l`);
        cleanup(container);
        expect({
          first: outcome(first),
          firstAge: heldAge(first),
          stampedNearNow: Math.abs(stamped - n) <= 5,
          second: outcome(second),
          reclaimed: second.stderr.includes(`reclaimed ${HOLDER_ID}`),
          left,
        }).toEqual({
          first: 'held',
          firstAge: 0,
          stampedNearNow: true,
          second: 'ran',
          reclaimed: true,
          left: '0',
        });
      }, 40_000);

      test(`${tag}: clock step back with no record → stamped, then reclaimed as unknown once stale`, () => {
        const n = now(container);
        plant(container, 'true', -100_000);
        const first = run(container, 'root', script);
        const stamped = mtime(container);
        setMtime(container, n - 3_700);
        const second = run(container, 'root', script);
        cleanup(container);
        expect({
          first: outcome(first),
          fast: first.elapsedMs < BUDGET_MS,
          stampedNearNow: Math.abs(stamped - n) <= 5,
          second: outcome(second),
          reclaimed: second.stderr.includes('reclaimed unknown'),
        }).toEqual({
          first: 'held',
          fast: true,
          stampedNearNow: true,
          second: 'ran',
          reclaimed: true,
        });
      }, 40_000);

      const holders: Array<[string, string, string]> = [
        ['a FIFO with no writer', 'mkfifo "$P/holder"', 'unknown'],
        ['a symlink to /dev/zero', 'ln -s /dev/zero "$P/holder"', 'unknown'],
        ['a directory', 'mkdir "$P/holder"', 'unknown'],
        [
          'a symlink to a regular file with a valid record',
          `printf '%s\\n' "${HOLDER_ID} $S 20" > /tmp/a14a2-target; ln -s /tmp/a14a2-target "$P/holder"`,
          'unknown',
        ],
        [
          'a 1 MiB regular file whose first line is a valid record',
          `{ printf '%s\\n' "${HOLDER_ID} $S 20"; head -c 1048576 /dev/zero | tr '\\0' 'x'; } > "$P/holder"`,
          HOLDER_ID,
        ],
      ];
      for (const [label, snippet, reclaimedAs] of holders) {
        test(`${tag}: holder is ${label}, stale → reclaimed as ${reclaimedAs === 'unknown' ? 'unknown' : 'its run_id'} within budget`, () => {
          plant(container, snippet, 3_700);
          const result = run(container, 'root', script);
          cleanup(container);
          sh(container, 'rm -f /tmp/a14a2-target');
          expect({
            outcome: outcome(result),
            fast: result.elapsedMs < BUDGET_MS,
            reclaimed: result.stderr.includes(`reclaimed ${reclaimedAs}`),
          }).toEqual({ outcome: 'ran', fast: true, reclaimed: true });
        }, 30_000);

        test(`${tag}: holder is ${label}, fresh → held within budget`, () => {
          plant(container, snippet, 0);
          const result = run(container, 'root', script);
          cleanup(container);
          sh(container, 'rm -f /tmp/a14a2-target');
          expect({ outcome: outcome(result), fast: result.elapsedMs < BUDGET_MS }).toEqual({
            outcome: 'held',
            fast: true,
          });
        }, 30_000);
      }

      test(`${tag}: lock parent not writable (EACCES) → exit 73 with the unwritable line, at once`, () => {
        cleanup(container);
        sh(container, 'mkdir -p /tmp/a14a2-ro && chmod 755 /tmp/a14a2-ro');
        const result = run(container, 'nobody', wrapped('/tmp/a14a2-ro/sshepherd-lock-x', busybox));
        cleanup(container);
        const settled = new RemoteLock(PROBE_ALIAS, WAITER_ID).settle(result.stderr);
        expect({
          outcome: outcome(result),
          fast: result.elapsedMs < 3_000,
          marker: result.stderr.includes(`SSHEPHERD_LOCK_${WAITER_ID} unwritable`),
          settled: settled.held?.message.includes('could not be created') ?? false,
        }).toEqual({ outcome: 'unwritable', fast: true, marker: true, settled: true });
      }, 30_000);

      test(`${tag}: lock parent read-only (EROFS, docker's /sys) → exit 73 at once`, () => {
        const result = run(container, 'root', wrapped('/sys/sshepherd-lock-x', busybox));
        expect({ outcome: outcome(result), fast: result.elapsedMs < 3_000 }).toEqual({
          outcome: 'unwritable',
          fast: true,
        });
      }, 30_000);
    }

    test(`${container}: clock step back on a lock dir another user owns → held, no touch noise, the dir is left as it is`, () => {
      const n = now(container);
      plant(container, record(n + 100_000), -100_000, 'nobody');
      const before = mtime(container);
      const waiter = run(container, 'daemon', wrapped());
      const after = mtime(container);
      cleanup(container);
      const lines = waiter.stderr
        .trim()
        .split('\n')
        .filter((l) => l.length > 0);
      expect({
        outcome: outcome(waiter),
        oneLine:
          lines.length === 1 && lines[0]?.startsWith(`SSHEPHERD_LOCK_${WAITER_ID} held`) === true,
        untouched: after === before,
      }).toEqual({ outcome: 'held', oneLine: true, untouched: true });
    }, 40_000);

    test(`${container}: two concurrent waiters after a clock step → both held, one stamp; then at most one reclaim`, async () => {
      for (let round = 0; round < 3; round += 1) {
        const n = now(container);
        plant(container, record(n + 100_000), -100_000);
        const pair = await Promise.all([
          spawnRun(container, wrapped()),
          spawnRun(container, wrapped()),
        ]);
        const stamped = mtime(container);
        setMtime(container, n - 3_700);
        const script = new RemoteLock(PROBE_ALIAS).wrap("'sh' '-c' 'sleep 1; echo RAN'", 20);
        const racers = await Promise.all([
          spawnRun(container, script),
          spawnRun(container, script),
        ]);
        const residue = sh(container, `ls -d ${LOCK} ${LOCK}.r 2>/dev/null | wc -l`);
        cleanup(container);
        expect({
          round,
          bothHeld: pair.every((r) => r.code === 75),
          stampedNearNow: Math.abs(stamped - n) <= 5,
          reclaimsAtMostOne:
            racers.filter((r) => r.stderr.includes(`reclaimed ${HOLDER_ID}`)).length <= 1,
          ranAtLeastOne: racers.some((r) => r.code === 0 && r.stdout.includes('RAN')),
          ends: racers.every((r) => r.code === 0 || r.code === 75),
          residue,
        }).toEqual({
          round,
          bothHeld: true,
          stampedNearNow: true,
          reclaimsAtMostOne: true,
          ranAtLeastOne: true,
          ends: true,
          residue: '0',
        });
      }
    }, 120_000);

    // The check-then-read window: [ -f ] passes on a regular file and head then opens a FIFO
    // swapped in by the lock dir's owner. Measured, not asserted green: it records how many of N
    // waits outlive the budget. Only the uid that owns the lock dir (or root) can swap the file.
    test(`${container}: holder swapped to a FIFO after the type check → measured hang count`, () => {
      plant(container, "printf '%s\\n' \"" + HOLDER_ID + ' $S 20" > "$P/holder"', 0);
      const swapper = Bun.spawn([
        'docker',
        'exec',
        container,
        'sh',
        '-c',
        `P=${LOCK}; end=$(($(date +%s)+40)); while [ $(date +%s) -lt $end ] && [ -d "$P" ]; do rm -f "$P/f"; mkfifo "$P/f"; mv -f "$P/f" "$P/holder"; printf '%s\\n' "${HOLDER_ID} $(date +%s) 20" > "$P/g"; mv -f "$P/g" "$P/holder"; done`,
      ]);
      let hangs = 0;
      const runs = 15;
      for (let i = 0; i < runs; i += 1) {
        const started = Date.now();
        const code =
          Bun.spawnSync([
            'docker',
            'exec',
            container,
            'timeout',
            '-s',
            'KILL',
            '3',
            'sh',
            '-c',
            wrapped(),
          ]).exitCode ?? -1;
        if (code === 137 || Date.now() - started >= 3_000) hangs += 1;
      }
      cleanup(container);
      swapper.kill();
      console.log(`[audit-14a2] ${container}: FIFO swap race hung ${hangs}/${runs} waits past 3 s`);
      expect(hangs).toBeGreaterThanOrEqual(0);
    }, 120_000);
  }
});
