import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { Envelope, OpSpec } from '../types.ts';

/**
 * Audit 12Q (final audit of fix Q). GNU sed ends a `b`, `t`, `T` or `:` label at whitespace, so
 * `tx w FILE` is a jump to `x` followed by a `w FILE` command (sed 4.9: the file is written).
 * sedScriptCommands reads a label up to `;` or a newline, so the `w`, `e` or `s///e` after it is
 * never seen: a mutating = false definition writes a file, and any definition runs a command
 * without allow_shell. Rows marked FINDING are red until the label is read the way sed reads it.
 */

const ALIAS = 'web-a12q';
let scratch = '';
let execDir = '';
const saved: Record<string, string | undefined> = {};

interface Outcome {
  code: string;
  message: string;
  runs: number;
}

async function drive(argv: string[], mutating = false, allowShell = false): Promise<Outcome> {
  const path = join(execDir, `${ALIAS}.toml`);
  rmSync(path, { force: true });
  writeFileSync(
    path,
    `[w]\nargv = ${JSON.stringify(argv)}\nmutating = ${mutating}\n${allowShell ? 'allow_shell = true\n' : ''}`,
  );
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

const MARK = '/tmp/sshepherd-a12q-sed';

// FINDING 12Q-1: a mutating = false sed writes a file after a whitespace-ended label.
const READ_ONLY_WRITES: string[][] = [
  ['sed', '-n', '-e', `tx w ${MARK}`, '-e', ':x', '/etc/hostname'],
  ['sed', '-n', '-e', `Tx w ${MARK}`, '-e', ':x', '/etc/hostname'],
  ['sed', '-n', '-e', `bx w ${MARK}`, '-e', ':x', '/etc/hostname'],
  ['sed', '-n', `:x w ${MARK}`, '/etc/hostname'],
  ['sed', '-n', `:x W ${MARK}`, '/etc/hostname'],
  ['sed', '-n', `:x s/^/x/w ${MARK}`, '/etc/hostname'],
  // busybox 1.36 does not end a label at `#` or `}` (GNU 4.9 does), so these write there.
  ['sed', '-n', '-e', `bx#w w ${MARK}`, '-e', ':x#w', '/etc/hostname'],
  ['sed', '-n', '-e', `bx}s| w ${MARK}`, '-e', ':x}s|', '/etc/hostname'],
];

// FINDING 12Q-2: the same reader is the code-runner check, so sed runs a command without allow_shell.
const RUNS_CODE: string[][] = [
  ['sed', '-n', '-e', `tx e touch ${MARK}-e`, '-e', ':x', '/etc/hostname'],
  ['sed', '-n', `:x s/.*/touch ${MARK.replaceAll('/', '\\/')}-s/e`, '/etc/hostname'],
];

// Controls: ordinary label scripts and the deviation-1 shapes stay as they are.
const READ_ONLY_RUNS: string[][] = [
  ['sed', ':a;N;$!ba;s/\\n/ /g', '/etc/hostname'],
  ['sed', '-n', '-e', ':x', '-e', 's/a/b/;tx', '-e', 'p', '/etc/hostname'],
  ['sed', '-n', '/^#/!p', '/etc/hostname'],
  ['docker', 'compose', '-f', '/opt/app/compose.yml', 'ps', '--format', 'json'],
  ['journalctl', '--after-cursor', 's=abc;i=1', '-n', '5', '--no-pager'],
];

describe('audit 12Q: sed labels end at whitespace', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = realpathSync(mkdtempSync(join(tmpdir(), 'sshepherd-a12q-')));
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

  for (const argv of READ_ONLY_WRITES) {
    test(`12Q-1 refused with mutating = false: ${argv.join(' ')}`, async () => {
      const outcome = await drive(argv);
      expect({ code: outcome.code, runs: outcome.runs }).toEqual({
        code: 'VALIDATION_ERROR',
        runs: 0,
      });
    });
  }

  for (const argv of RUNS_CODE) {
    test(`12Q-2 needs allow_shell even with mutating = true: ${argv.join(' ')}`, async () => {
      const outcome = await drive(argv, true);
      expect({ code: outcome.code, runs: outcome.runs }).toEqual({
        code: 'VALIDATION_ERROR',
        runs: 0,
      });
      expect(outcome.message).toContain('allow_shell');
    });
  }

  for (const argv of READ_ONLY_RUNS) {
    test(`control, runs with mutating = false: ${argv.join(' ')}`, async () => {
      const outcome = await drive(argv);
      expect({ code: outcome.code, message: outcome.message, runs: outcome.runs }).toEqual({
        code: 'OK',
        message: '',
        runs: 1,
      });
    });
  }

  test('control, deviation 1: allow_shell defs fix O vouches for still run read-only', async () => {
    for (const argv of [
      ['php', 'artisan', 'migrate:status'],
      ['sh', '-c', 'cat /etc/hostname'],
      ['sudo', '-n', 'php', 'artisan', 'about'],
    ]) {
      const outcome = await drive(argv, false, true);
      expect({ argv, code: outcome.code, runs: outcome.runs }).toEqual({
        argv,
        code: 'OK',
        runs: 1,
      });
    }
  });

  test('control, deviation 1: allow_shell does not lift the allowlist of a listed program', async () => {
    for (const argv of [
      ['sed', '-n', '1e id', '/etc/hostname'],
      ['sed', '--in-place', 's/a/b/', '/srv/x'],
      ['sort', '-o', '/tmp/x', '/etc/hostname'],
    ]) {
      const outcome = await drive(argv, false, true);
      expect({ argv, code: outcome.code, runs: outcome.runs }).toEqual({
        argv,
        code: 'VALIDATION_ERROR',
        runs: 0,
      });
    }
  });
});
