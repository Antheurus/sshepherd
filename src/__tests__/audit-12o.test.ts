import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { Envelope, OpSpec } from '../types.ts';
import { expectWarned } from './readonly-warn.ts';

/**
 * Auditor 12O, final audit of fixes O + O2 (the exec read-only guarantee). Each `refuses` row is a
 * documented option of a program READ_ONLY_PROGRAMS or a wrapper READ_ONLY_WRAPPERS accepts, and
 * was driven live on a disposable fixture where it wrote a marker file under mutating = false.
 * The `runs` rows are everyday read-only definitions that must keep running.
 */

const ALIAS = 'web-a12o';
let scratch = '';
let execDir = '';
const saved: Record<string, string | undefined> = {};

interface Outcome {
  warnings?: Envelope<unknown>['warnings'];
  code: string;
  message: string;
  runs: number;
}

async function drive(
  argv: string[],
  params: Record<string, string> = {},
  values: string[] = [],
): Promise<Outcome> {
  const path = join(execDir, `${ALIAS}.toml`);
  rmSync(path, { force: true });
  const declared = Object.entries(params)
    .map(([name, spec]) => `[w.params.${name}]\n${spec}\n`)
    .join('');
  writeFileSync(path, `[w]\nargv = ${JSON.stringify(argv)}\nmutating = false\n${declared}`);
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
    getOp('exec', 'run') as OpSpec,
    { alias: ALIAS, args: { name: 'w', param: JSON.stringify(values) } },
    {
      transport: { runner },
      sshConfigPath: join(scratch, 'ssh_config'),
      auditLogPath: join(scratch, 'audit.jsonl'),
    },
  );
  return {
    warnings: envelope.warnings,
    code: envelope.error?.code ?? 'OK',
    message: envelope.error?.message ?? '',
    runs,
  };
}

const refused = (outcome: Outcome): void => {
  expect(outcome.code).not.toBe('OK');
  expect(outcome.runs).toBe(0);
};

describe('audit 12O: the read-only program and wrapper tables', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = realpathSync(mkdtempSync(join(tmpdir(), 'sshepherd-a12o-')));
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

  test('12O-1 warns on sed -f, whose script file (w FILE) the check never reads', async () => {
    expectWarned(await drive(['sed', '-n', '-f', '/tmp/a12o.sed', '/etc/hostname']));
  });
  test('12O-1 warns on sed --file=, the long spelling', async () => {
    expectWarned(await drive(['sed', '-n', '--file=/tmp/a12o.sed', '/etc/hostname']));
  });
  test('12O-2 warns on tar --index-file, which writes the listing to a file', async () => {
    expectWarned(await drive(['tar', '-tvf', '/tmp/a12o.tar', '--index-file=/tmp/a12o-m-tar']));
  });
  test('12O-3 warns on zstd -c -o FILE, where -o wins and writes FILE', async () => {
    expectWarned(await drive(['zstd', '-d', '-c', '-o', '/tmp/a12o-m-zstd', '/tmp/a12o.zst']));
  });
  test('12O-4 refuses sysctl -f, procps-ng alias of -p (load and write settings)', async () => {
    refused(await drive(['sysctl', '-f', '/tmp/a12o-sysctl.conf']));
  });
  test('control: sysctl {key} with a regex param admitting NAME=value stays refused where a regex param admits NAME=value', async () => {
    refused(
      await drive(['sysctl', '{key}'], { key: 'type = "regex"\npattern = "^[a-z.=0-9]+$"' }, [
        'key=kernel.domainname=a12o',
      ]),
    );
  });
  test('12O-6 refuses ip --batch FILE, the double-dash spelling ip accepts', async () => {
    refused(await drive(['ip', '--batch', '/tmp/a12o-ip.batch']));
  });
  test('12O-7 refuses systemctl --message status enable (value option read as a flag)', async () => {
    refused(
      await drive([
        'systemctl',
        '--root=/tmp/a12o-root',
        '--message',
        'status',
        'enable',
        'a12o.service',
      ]),
    );
  });
  test('12O-8 refuses docker compose config -o FILE, which saves the model to a file', async () => {
    refused(
      await drive([
        'docker',
        'compose',
        '--file=/tmp/a12o-compose.yml',
        'config',
        '-o',
        '/tmp/a12o-m-compose',
      ]),
    );
  });
  test('12O-9 warns on a path-qualified program whose basename merely spells cat', async () => {
    expectWarned(await drive(['/tmp/a12o-bin/cat', '/etc/hostname']));
  });
  test('O2 control: sudo -e cat (sudoedit) stays refused; sudo -D and chroot warn', async () => {
    refused(await drive(['sudo', '-e', 'cat', '/tmp/a12o-x']));
    expectWarned(await drive(['sudo', '-D', '/tmp', 'cat', '/etc/hostname']));
    expectWarned(await drive(['chroot', '/', 'cat', '/etc/hostname']));
  });
  test('12N control: env -u, ionice, flock and env SSLKEYLOGFILE run with a warning', async () => {
    expectWarned(await drive(['flock', '/tmp/l', 'curl', '-s', 'http://127.0.0.1/']));
    expectWarned(await drive(['env', 'SSLKEYLOGFILE=/tmp/k', 'curl', '-s', 'https://127.0.0.1/']));
    expectWarned(await drive(['env', '-u', 'X', 'cat', '/etc/hostname']));
    expectWarned(await drive(['ionice', '-c3', 'cat', '/etc/hostname']));
  });

  const everyday: string[][] = [
    ['cat', '/etc/hostname'],
    ['tail', '-n', '5', '/etc/passwd'],
    ['grep', '-c', 'root', '/etc/passwd'],
    ['ps', 'aux'],
    ['df', '-h'],
    ['journalctl', '-n', '5', '--no-pager'],
    ['systemctl', 'status', 'cron'],
    ['docker', 'ps'],
    ['git', '-C', '/tmp', 'log', '-1'],
    ['curl', '-s', 'http://127.0.0.1/'],
    ['sudo', '-n', 'cat', '/etc/hostname'],
    ['timeout', '5', 'cat', '/etc/hostname'],
  ];
  for (const argv of everyday) {
    test(`runs the read-only def ${argv.join(' ')}`, async () => {
      const outcome = await drive(argv);
      expect(`${outcome.code} ${outcome.message}`).toBe('OK ');
      expect(outcome.runs).toBe(1);
    });
  }
});
