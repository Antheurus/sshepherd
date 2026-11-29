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
const PROBE_ALIAS = 'audit-14r-lock-probe';
const RUN_ID = '01900000-0000-7000-8000-00000000beef';
const OUTER_TIMEOUT_SEC = 20;
const BUDGET_MS = 10_000;
const LOCK = remoteLockPath(PROBE_ALIAS);

interface LockRun {
  code: number;
  elapsedMs: number;
  stderr: string;
  stdout: string;
}

function sh(container: string, script: string, user = 'root'): void {
  Bun.spawnSync(['docker', 'exec', '-u', user, container, 'sh', '-c', script]);
}

function cleanup(container: string): void {
  sh(container, `rm -rf ${LOCK} ${LOCK}.r /tmp/a14r-ro`);
}

/** Plants `$P` (the lock path) with a shell snippet, then sets the dir's mtime `ageSec` in the past
 *  (negative = future) unless `touch` is false. */
function plant(container: string, snippet: string, ageSec: number, touch = true): void {
  cleanup(container);
  sh(
    container,
    [
      `P=${LOCK}`,
      'umask 022',
      snippet,
      touch ? `touch -h -d @$(($(date +%s)-(${ageSec}))) "$P"` : 'true',
    ].join('\n'),
  );
}

function wrapped(path = LOCK): string {
  return new RemoteLock(PROBE_ALIAS, RUN_ID).wrap("'echo' 'RAN'", 20).replaceAll(LOCK, path);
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

function verdict(result: LockRun): { outcome: string; fast: boolean; illegal: boolean } {
  const outcome =
    result.code === 0 && result.stdout.includes('RAN')
      ? 'ran'
      : result.code === 75
        ? 'held'
        : `code ${result.code}`;
  return {
    outcome,
    fast: result.elapsedMs < BUDGET_MS,
    illegal: /Illegal number|arithmetic|syntax error/i.test(result.stderr),
  };
}

function now(container: string): number {
  return Number(
    Bun.spawnSync(['docker', 'exec', container, 'date', '+%s']).stdout.toString().trim(),
  );
}

const OK_ENDS = new Set(['ran', 'held']);

describe.skipIf(!FIXTURE_UP)('audit 14r — adversarial holder records', () => {
  for (const container of CONTAINERS) {
    const fields = (label: string, record: (n: number) => string, age: number, expected: string) =>
      test(`${container}: record ${label} → ${expected} within budget, no shell arithmetic error`, () => {
        const n = now(container);
        plant(container, `mkdir "$P"\nprintf '%s\\n' '${record(n)}' > "$P/holder"`, age);
        const result = run(container);
        cleanup(container);
        expect(verdict(result)).toEqual({ outcome: expected, fast: true, illegal: false });
      }, 30_000);

    fields('10-digit stale start', (n) => `${RUN_ID} ${n - 3_700} 20`, 3_700, 'ran');
    fields('10-digit fresh start', (n) => `${RUN_ID} ${n} 20`, 0, 'held');
    fields(
      '11-digit start (missing → mtime 3700 s)',
      () => `${RUN_ID} 12345678901 20`,
      3_700,
      'ran',
    );
    fields('11-digit start, fresh mtime', () => `${RUN_ID} 12345678901 20`, 0, 'held');
    fields('start 0', () => `${RUN_ID} 0 20`, 0, 'ran');
    fields('start 00 (fresh mtime)', () => `${RUN_ID} 00 20`, 0, 'held');
    fields('start 00 (old mtime)', () => `${RUN_ID} 00 00`, 3_700, 'ran');
    fields('holder only, empty fields', () => `${RUN_ID}`, 3_700, 'ran');
    fields('whitespace fields', () => `${RUN_ID}    `, 3_700, 'ran');
    fields('+5 / +5', () => `${RUN_ID} +5 +5`, 3_700, 'ran');
    fields('-0 / -0', () => `${RUN_ID} -0 -0`, 3_700, 'ran');
    fields('1e3 / 1e3', () => `${RUN_ID} 1e3 1e3`, 3_700, 'ran');
    fields('0x10 / 0x10 (fresh)', () => `${RUN_ID} 0x10 0x10`, 0, 'held');
    fields('0x10 / 0x10 (old)', () => `${RUN_ID} 0x10 0x10`, 3_700, 'ran');
    fields(
      '10-digit far-future start 9999999999 (honest mtime 3700 s)',
      () => `${RUN_ID} 9999999999 20`,
      3_700,
      'ran',
    );

    test(`${container}: newline inside the record → judged by mtime, reclaimed`, () => {
      const n = now(container);
      plant(
        container,
        `mkdir "$P"\nprintf '%s\\n%s 20\\n' '${RUN_ID}' '${n - 3_700}' > "$P/holder"`,
        3_700,
      );
      const result = run(container);
      cleanup(container);
      expect(verdict(result)).toEqual({ outcome: 'ran', fast: true, illegal: false });
    }, 30_000);

    test(`${container}: NUL byte inside the start field → ends ran/held, no crash`, () => {
      plant(container, `mkdir "$P"\nprintf '${RUN_ID} 12\\0003 20\\n' > "$P/holder"`, 3_700);
      const result = run(container);
      cleanup(container);
      const v = verdict(result);
      expect({ ok: OK_ENDS.has(v.outcome), fast: v.fast, illegal: v.illegal }).toEqual({
        ok: true,
        fast: true,
        illegal: false,
      });
    }, 30_000);

    for (const [age, expected] of [
      [0, 'held'],
      [3_700, 'ran'],
    ] as const) {
      test(`${container}: 1 MiB single-line record, mtime ${age} s → ${expected} within budget`, () => {
        plant(container, `mkdir "$P"\nhead -c 1048576 /dev/zero | tr '\\0' 'a' > "$P/holder"`, age);
        const result = run(container);
        cleanup(container);
        expect(verdict(result)).toEqual({ outcome: expected, fast: true, illegal: false });
      }, 30_000);
    }

    test(`${container}: holder is a symlink to /dev/zero (stale mtime) → must not hang past the budget`, () => {
      plant(container, `mkdir "$P"\nln -s /dev/zero "$P/holder"`, 3_700);
      const result = run(container);
      cleanup(container);
      const v = verdict(result);
      expect({ ok: OK_ENDS.has(v.outcome), fast: v.fast }).toEqual({ ok: true, fast: true });
    }, 30_000);

    test(`${container}: holder is a symlink to /etc/passwd (stale) → reclaimed`, () => {
      plant(container, `mkdir "$P"\nln -s /etc/passwd "$P/holder"`, 3_700);
      const result = run(container);
      cleanup(container);
      expect(verdict(result)).toEqual({ outcome: 'ran', fast: true, illegal: false });
    }, 30_000);

    test(`${container}: holder is a FIFO with no writer → must not hang past the budget`, () => {
      plant(container, `mkdir "$P"\nmkfifo "$P/holder"`, 3_700);
      const result = run(container);
      cleanup(container);
      const v = verdict(result);
      expect({ ok: OK_ENDS.has(v.outcome), fast: v.fast }).toEqual({ ok: true, fast: true });
    }, 30_000);

    test(`${container}: lock dir mtime AND record start 100000 s in the future (clock stepped back) → the lock still ages`, () => {
      const n = now(container);
      plant(
        container,
        `mkdir "$P"\nprintf '%s\\n' '${RUN_ID} ${n + 100_000} 20' > "$P/holder"`,
        -100_000,
      );
      const first = run(container);
      Bun.sleepSync(3_000);
      const second = run(container);
      cleanup(container);
      const held = (r: LockRun) => Number(/held \S+ (\d+) /.exec(r.stderr)?.[1] ?? -1);
      expect({ first: verdict(first).outcome, ages: held(second) > held(first) }).toEqual({
        first: 'held',
        ages: true,
      });
    }, 40_000);

    test(`${container}: lock dir with no record, mtime 100000 s in the future → the lock still ages`, () => {
      plant(container, 'mkdir "$P"', -100_000);
      const first = run(container);
      Bun.sleepSync(3_000);
      const second = run(container);
      cleanup(container);
      const held = (r: LockRun) => Number(/held \S+ (\d+) /.exec(r.stderr)?.[1] ?? -1);
      expect({ first: verdict(first).outcome, ages: held(second) > held(first) }).toEqual({
        first: 'held',
        ages: true,
      });
    }, 40_000);

    test(`${container}: lock path is a dangling symlink → a clean end within budget, no spin`, () => {
      plant(container, 'ln -s /nonexistent-a14r "$P"', 0, false);
      const result = run(container);
      cleanup(container);
      expect(verdict(result).fast).toBe(true);
    }, 30_000);

    test(`${container}: lock parent not writable by the ssh user → a clean end within budget, no spin`, () => {
      cleanup(container);
      sh(container, 'mkdir -p /tmp/a14r-ro && chmod 755 /tmp/a14r-ro');
      const result = run(container, 'nobody', wrapped(`/tmp/a14r-ro/sshepherd-lock-x`));
      cleanup(container);
      expect({ fast: result.elapsedMs < BUDGET_MS, killed: result.code === 137 }).toEqual({
        fast: true,
        killed: false,
      });
    }, 30_000);

    test(`${container}: two concurrent reclaimers of one stale lock → at most one reclaim, both end ran/held`, async () => {
      for (let round = 0; round < 5; round += 1) {
        const n = now(container);
        plant(
          container,
          `mkdir "$P"\nprintf '%s\\n' '${RUN_ID} ${n - 3_700} 20' > "$P/holder"`,
          3_700,
        );
        const script = new RemoteLock(PROBE_ALIAS).wrap("'sh' '-c' 'sleep 1; echo RAN'", 20);
        const spawnOne = async () => {
          const proc = Bun.spawn(
            ['docker', 'exec', container, 'timeout', '-s', 'KILL', '20', 'sh', '-c', script],
            { stdout: 'pipe', stderr: 'pipe' },
          );
          const [stdout, stderr, code] = await Promise.all([
            new Response(proc.stdout).text(),
            new Response(proc.stderr).text(),
            proc.exited,
          ]);
          return { stdout, stderr, code };
        };
        const results = await Promise.all([spawnOne(), spawnOne()]);
        const residue = Bun.spawnSync([
          'docker',
          'exec',
          container,
          'sh',
          '-c',
          `ls -d ${LOCK} ${LOCK}.r 2>/dev/null | wc -l`,
        ])
          .stdout.toString()
          .trim();
        cleanup(container);
        const reclaims = results.filter((r) => r.stderr.includes(`reclaimed ${RUN_ID}`)).length;
        const ran = results.filter((r) => r.code === 0 && r.stdout.includes('RAN')).length;
        const ends = results.every((r) => r.code === 0 || r.code === 75);
        expect({
          round,
          reclaimsAtMostOne: reclaims <= 1,
          ranAtLeastOne: ran >= 1,
          ends,
          residue,
        }).toEqual({
          round,
          reclaimsAtMostOne: true,
          ranAtLeastOne: true,
          ends: true,
          residue: '0',
        });
      }
    }, 120_000);
  }
});
