import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { Envelope, OpSpec } from '../types.ts';

/**
 * Fix Q: a `mutating = false` definition runs only a pure reader (NEVER_WRITES) or a program held
 * to an allowlist of its verbs and options, each program named by its bare name. Every allowlisted
 * program has refused rows (an option or verb off its list) and allowed controls.
 */

const ALIAS = 'web-f12q';
let scratch = '';
let execDir = '';
const saved: Record<string, string | undefined> = {};

interface Outcome {
  code: string;
  message: string;
  runs: number;
}

async function drive(argv: string[], mutating = false): Promise<Outcome> {
  const path = join(execDir, `${ALIAS}.toml`);
  rmSync(path, { force: true });
  writeFileSync(path, `[w]\nargv = ${JSON.stringify(argv)}\nmutating = ${mutating}\n`);
  chmodSync(path, 0o600);
  let runs = 0;
  const runner: SshRunner = async (args) => {
    const remote = args.includes('timeout');
    runs += remote ? 1 : 0;
    return {
      code: 0,
      stdout: remote ? 'ran\n' : 'hostname 10.0.0.9\n',
      stderr: '',
      timedOut: false,
    };
  };
  const envelope: Envelope<unknown> = await executeOp(
    getOp('exec', mutating ? 'change' : 'run') as OpSpec,
    { alias: ALIAS, args: { name: 'w', param: '[]' } },
    {
      transport: { runner },
      sshConfigPath: join(scratch, 'ssh_config'),
      auditLogPath: join(scratch, 'audit.jsonl'),
      yes: mutating,
    },
  );
  return { code: envelope.error?.code ?? 'OK', message: envelope.error?.message ?? '', runs };
}

const REFUSED: string[][] = [
  // bare names only
  ['/usr/bin/cat', '/etc/hostname'],
  ['/usr/bin/sudo', '-n', 'cat', '/etc/hostname'],
  ['sudo', '-n', '/bin/cat', '/etc/hostname'],
  ['timeout', '5', '/bin/cat', '/etc/hostname'],
  ['/usr/bin/git', 'log', '-1'],
  // sed
  ['sed', '-i', 's/a/b/', '/srv/x'],
  ['sed', '--in-place=.bak', 's/a/b/', '/srv/x'],
  ['sed', '-n', '-f', '/tmp/s.sed', '/etc/hostname'],
  ['sed', '-n', '--file=/tmp/s.sed', '/etc/hostname'],
  ['sed', '--posix', '-n', '1p', '/etc/hostname'],
  ['sed', '-n', '1r /etc/shadow', '/etc/hostname'],
  ['sed', '-n', 'p', '/etc/hostname', '-e', 'w /tmp/x'],
  // sort
  ['sort', '-o', '/tmp/x', '/etc/hostname'],
  ['sort', '--output=/tmp/x', '/etc/hostname'],
  ['sort', '-T', '/tmp', '/etc/hostname'],
  ['sort', '--compress-program=gzip', '/etc/hostname'],
  ['sort', '--random-source=/tmp/r', '-R', '/etc/hostname'],
  // uniq
  ['uniq', '/srv/in', '/tmp/out'],
  ['uniq', '/srv/in', '-c'],
  ['uniq', '--count', '/srv/in'],
  // find
  ['find', '/srv', '-fprint', '/tmp/x'],
  ['find', '/srv', '-fls', '/tmp/x'],
  ['find', '/srv', '-name', 'x', '-delete'],
  ['find', '/srv', '-execdir', 'id', ';'],
  // journalctl
  ['journalctl', '-f'],
  ['journalctl', '--vacuum-size=1M'],
  ['journalctl', '--rotate'],
  ['journalctl', '--file=/tmp/j.journal'],
  ['journalctl', '-D', '/tmp/j'],
  ['journalctl', '--cursor-file', '/tmp/c', '-n', '1'],
  ['journalctl', '-o', 'export'],
  // systemctl
  ['systemctl', '--message', 'status', 'enable', 'x.service'],
  ['systemctl', 'enable', 'x.service'],
  ['systemctl', '-H', 'box', 'status', 'cron'],
  ['systemctl', 'status', 'cron', '--root=/tmp/r'],
  ['systemctl', 'list-dependencies', 'cron'],
  // docker
  ['docker', '--context', 'x', 'ps'],
  ['docker', 'compose', 'config'],
  ['docker', 'compose', '--file=/tmp/c.yml', 'ps'],
  ['docker', 'cp', 'app:/etc/hostname', '/tmp/x'],
  ['docker', 'logs', '-f', 'app'],
  ['docker', 'container', 'ls'],
  ['docker', 'exec', 'app', 'cat', '/etc/hostname'],
  // ss
  ['ss', '-K', 'dst', '10.0.0.1'],
  ['ss', '-D', '/tmp/x'],
  ['ss', '--kill'],
  // date
  ['date', '-s', '2020-01-01'],
  ['date', '--set=2020-01-01'],
  ['date', '-f', '/tmp/dates'],
  ['date', '010100002030'],
  // hostname
  ['hostname', 'newname'],
  ['hostname', '-F', '/tmp/h'],
  ['hostname', '--fqdn'],
  // ip
  ['ip', '--batch', '/tmp/b'],
  ['ip', '-b', '/tmp/b'],
  ['ip', '-force', 'addr', 'show'],
  ['ip', 'addr', 'add', '10.9.9.9/32', 'dev', 'lo'],
  ['ip', 'netns', 'exec', 'x', 'cat', '/etc/hostname'],
  ['ip', '-n', 'x', 'addr', 'show'],
  ['ip', 'a'],
  // sysctl
  ['sysctl', '-p'],
  ['sysctl', '-f', '/tmp/s.conf'],
  ['sysctl', '-w', 'vm.swappiness=10'],
  ['sysctl', 'vm.swappiness=10'],
  ['sysctl', '--system'],
  // crontab
  ['crontab', '-r'],
  ['crontab', '-u', 'root'],
  ['crontab', '/tmp/tab'],
  // left the read-only table
  ['tar', '-tf', '/srv/a.tar'],
  ['gzip', '-c', '/srv/in'],
  ['gunzip', '-c', '/srv/in.gz'],
  ['xz', '-dc', '/srv/in.xz'],
  ['bzip2', '-dc', '/srv/in.bz2'],
  ['zstd', '-dc', '/srv/in.zst'],
  ['unzstd', '-c', '/srv/in.zst'],
];

const ALLOWED: string[][] = [
  ['sed', '-n', '1p', '/etc/hostname'],
  ['sed', '-nEe', 'p', '/etc/hostname'],
  ['sort', '-rn', '-k2', '-t,', '/etc/hostname'],
  ['sort', '-k', '2,2', '-t', ':', '/etc/passwd'],
  ['uniq', '-c', '/etc/hostname'],
  ['find', '/srv', '-name', 'x', '-type', 'f', '-print'],
  ['journalctl', '-u', 'cron', '-n', '5', '--no-pager'],
  ['journalctl', '-b', '-1', '-p', 'err', '--since=today', '-o', 'short-iso'],
  ['systemctl', 'status', 'ssh'],
  ['systemctl', 'status', 'cron', '--no-pager', '-l'],
  ['systemctl', 'show', '-p', 'ActiveState', 'cron'],
  ['systemctl', 'list-units', '--type=service', '--state=running', '--no-legend'],
  ['docker', 'ps', '-a', '--format', '{{.Names}}'],
  ['docker', 'logs', '--tail', '20', 'app'],
  ['docker', 'inspect', '-f', '{{.State.Status}}', 'app'],
  ['docker', 'compose', '-p', 'app', 'logs', '--tail', '5'],
  ['docker', 'stats', '--no-stream'],
  ['ss', '-tlnp'],
  ['date', '-u', '-Iseconds'],
  ['date', '-d', 'yesterday', '+%F'],
  ['hostname', '-f'],
  ['ip', '-br', 'addr', 'show'],
  ['ip', '-4', 'route', 'show', 'table', 'main'],
  ['ip', 'netns', 'list'],
  ['sysctl', '-n', 'kernel.hostname'],
  ['crontab', '-u', 'root', '-l'],
];

describe('fix Q: read-only programs are pure readers or allowlists, named bare', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = realpathSync(mkdtempSync(join(tmpdir(), 'sshepherd-f12q-')));
    execDir = join(scratch, 'exec');
    mkdirSync(execDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
    writeFileSync(join(scratch, 'targets.toml'), `[box]\nalias = "${ALIAS}"\n`);
    process.env.SSHEPHERD_EXEC_DIR = execDir;
    process.env.SSHEPHERD_TARGETS_PATH = join(scratch, 'targets.toml');
    delete process.env.SSHEPHERD_PROFILE;
  });
  afterAll(() => {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
    rmSync(scratch, { recursive: true, force: true });
  });

  for (const argv of REFUSED) {
    test(`refused with mutating = false: ${argv.join(' ')}`, async () => {
      const outcome = await drive(argv);
      expect({ code: outcome.code, runs: outcome.runs }).toEqual({
        code: 'VALIDATION_ERROR',
        runs: 0,
      });
    });
  }

  for (const argv of ALLOWED) {
    test(`runs with mutating = false: ${argv.join(' ')}`, async () => {
      const outcome = await drive(argv);
      expect({ code: outcome.code, message: outcome.message, runs: outcome.runs }).toEqual({
        code: 'OK',
        message: '',
        runs: 1,
      });
    });
  }

  test('a path-qualified program is refused by name, with the bare-name fix', async () => {
    const outcome = await drive(['/tmp/f12q-bin/cat', '/etc/hostname']);
    expect(outcome.message).toContain('runs /tmp/f12q-bin/cat by its path');
    expect(outcome.message).toContain('give the bare program name, or set mutating = true');
  });

  test('an option off the allowlist is named with its program', async () => {
    const outcome = await drive(['sed', '-n', '-f', '/tmp/s.sed', '/etc/hostname']);
    expect(outcome.message).toContain(
      'passes sed -f, which is not one of the options a read-only sed takes',
    );
    const verb = await drive(['systemctl', '--message', 'status', 'enable', 'x.service']);
    expect(verb.message).toContain('passes systemctl --message');
  });

  test('a systemctl unit spelled like an interpreter is not read as one, mutating too', async () => {
    expect((await drive(['systemctl', 'restart', 'ssh'], true)).code).toBe('OK');
    expect((await drive(['systemctl', 'ssh'])).message).toContain('runs ssh');
  });
});
