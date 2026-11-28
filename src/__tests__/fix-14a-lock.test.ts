import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { RemoteLock, remoteLockPath } from '../lock.ts';
import { executeOp, getOp } from '../registry.ts';
import type { SpawnOutcome, SshRunner } from '../transport.ts';
import type { OpSpec } from '../types.ts';

const SSH_G = 'hostname srv-01.example.net\nuser opsuser\nport 2222\n';
const ok = (stdout: string): SpawnOutcome => ({ code: 0, stdout, stderr: '', timedOut: false });

describe('fix 14a A6 — a dry run with an unwritable audit log never says the op ran', () => {
  let scratch = '';
  const stateBefore = process.env.SSHEPHERD_STATE_DIR;
  beforeAll(() => {
    scratch = mkdtempSync(join(tmpdir(), 'sshepherd-fix-14a-'));
    mkdirSync(join(scratch, 'locked'));
    chmodSync(join(scratch, 'locked'), 0o500);
    process.env.SSHEPHERD_STATE_DIR = join(scratch, 'locked');
  });
  afterAll(() => {
    process.env.SSHEPHERD_STATE_DIR = stateBefore;
    chmodSync(join(scratch, 'locked'), 0o700);
    rmSync(scratch, { recursive: true, force: true });
  });

  test('services restart --dry-run: no command sent, AUDIT_UNWRITABLE warning without "ran"', async () => {
    let commands = 0;
    const runner: SshRunner = async (args) => {
      if (args[0] === '-G') {
        return ok(SSH_G);
      }
      if (args.includes('-O')) {
        return ok('');
      }
      commands += 1;
      return ok('web\n');
    };
    const env = await executeOp(
      getOp('services', 'restart') as OpSpec,
      { alias: 'edge-box', args: { container: 'web', 'dry-run': true } },
      { transport: { runner } },
    );
    const warning = env.warnings?.[0];
    expect({
      commands,
      ok: env.ok,
      code: warning?.code,
      saysRan: /\bran\b/i.test(warning?.message ?? ''),
    }).toEqual({ commands: 0, ok: true, code: 'AUDIT_UNWRITABLE', saysRan: false });
  });
});

const PROJECT = process.env.SSHEPHERD_SMOKE_PROJECT ?? '';
const variants = PROJECT.length > 0 ? ['debian', 'alpine'] : [];
const container = (variant: string): string => `${PROJECT}-fixture-sshd-${variant}`;
const FIXTURE_UP =
  variants.length > 0 &&
  variants.every(
    (variant) =>
      Bun.spawnSync(['docker', 'inspect', '-f', '{{.State.Running}}', container(variant)])
        .stdout.toString()
        .trim() === 'true',
  );
const PROBE_ALIAS = 'fix-14a-lock-probe';
const RUN_ID = '01900000-0000-7000-8000-00000000abce';
const ORPHAN_SLEEP_SEC = '37';

function dockerSh(name: string, script: string, ...args: string[]) {
  return Bun.spawnSync(['docker', 'exec', name, 'sh', '-c', script, 'sh', ...args]);
}

function clearLock(name: string): void {
  const path = remoteLockPath(PROBE_ALIAS);
  dockerSh(name, `pkill -f '[s]leep ${ORPHAN_SLEEP_SEC}'; rm -rf ${path} ${path}.r`);
}

describe.skipIf(!FIXTURE_UP)('fix 14a — the remote lock on the fixture sshd', () => {
  for (const variant of variants) {
    const name = container(variant);

    test(`${variant}: a record with leading zeros (dash and busybox read them as octal) never crashes the wrapper`, () => {
      const path = remoteLockPath(PROBE_ALIAS);
      clearLock(name);
      dockerSh(name, `mkdir ${path} && printf '%s\\n' "$1" > ${path}/holder`, `${RUN_ID} 0099 09`);
      const wrapped = new RemoteLock(PROBE_ALIAS).wrap("'echo' 'RAN'", 20);
      const proc = Bun.spawnSync([
        'docker',
        'exec',
        name,
        'timeout',
        '-s',
        'KILL',
        '20',
        'sh',
        '-c',
        wrapped,
      ]);
      clearLock(name);
      const stderr = proc.stderr.toString();
      expect({
        code: proc.exitCode,
        arithmeticError: /arithmetic|Illegal number/.test(stderr),
      }).toEqual({
        code: proc.exitCode === 75 ? 75 : 0,
        arithmeticError: false,
      });
    }, 30_000);

    // A5 pinned as documented on REMOTE_LOCK_STALE_MARGIN_SEC: GNU `timeout` (debian) signals the
    // whole group and the lock is released at once; busybox `timeout` (alpine) signals only the
    // lock's shell, so the timed-out run still holds the lock and the next run gets LOCK_HELD.
    test(`${variant}: a mutating op right after a COMMAND_TIMEOUT finds the lock ${variant === 'alpine' ? 'still held by the timed-out run' : 'released'}`, () => {
      clearLock(name);
      const timedOut = new RemoteLock(PROBE_ALIAS);
      Bun.spawnSync([
        'docker',
        'exec',
        name,
        'timeout',
        '-k',
        '1',
        '2',
        'sh',
        '-c',
        timedOut.wrap(`'sleep' '${ORPHAN_SLEEP_SEC}'`, 2),
      ]);
      const next = Bun.spawnSync([
        'docker',
        'exec',
        name,
        'sh',
        '-c',
        new RemoteLock(PROBE_ALIAS).wrap("'echo' 'RAN'", 20),
      ]);
      clearLock(name);
      const stderr = next.stderr.toString();
      expect({
        code: next.exitCode,
        namesTimedOutRun: stderr.includes(`held ${timedOut.runId}`),
        ran: next.stdout.toString().trim() === 'RAN',
      }).toEqual(
        variant === 'alpine'
          ? { code: 75, namesTimedOutRun: true, ran: false }
          : { code: 0, namesTimedOutRun: false, ran: true },
      );
    }, 30_000);
  }
});
