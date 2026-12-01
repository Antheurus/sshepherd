import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { Envelope, OpSpec } from '../types.ts';
import { expectWarned } from './readonly-warn.ts';

/**
 * Fix W: a `mutating = false` definition sshepherd cannot confirm only reads runs with an
 * `EXEC_READONLY_UNVERIFIED` warning; `strict_readonly = true` refuses it instead; a program or
 * form sshepherd knows writes is refused either way.
 */

const ALIAS = 'web-fixw';
let scratch = '';
let execDir = '';
const saved: Record<string, string | undefined> = {};

interface Outcome {
  code: string;
  message: string;
  runs: number;
  warnings?: Envelope<unknown>['warnings'];
  row: Record<string, unknown>;
}

interface Call {
  extra?: string;
  op?: 'run' | 'change';
  remoteExit?: number;
  dryRun?: boolean;
}

async function drive(argv: string[], call: Call = {}): Promise<Outcome> {
  const path = join(execDir, `${ALIAS}.toml`);
  rmSync(path, { force: true });
  writeFileSync(
    path,
    `[w]\nargv = ${JSON.stringify(argv)}\nmutating = false\n${call.extra ?? ''}\n`,
  );
  chmodSync(path, 0o600);
  const auditLogPath = join(scratch, 'audit.jsonl');
  rmSync(auditLogPath, { force: true });
  let runs = 0;
  const runner: SshRunner = async (args) => {
    const remote = args.includes('timeout');
    runs += remote ? 1 : 0;
    return {
      code: remote ? (call.remoteExit ?? 0) : 0,
      stdout: remote ? 'ran\n' : 'hostname 10.0.0.9\n',
      stderr: '',
      timedOut: false,
    };
  };
  const envelope: Envelope<unknown> = await executeOp(
    getOp('exec', call.op ?? 'run') as OpSpec,
    {
      alias: ALIAS,
      args: { name: 'w', param: '[]', ...(call.dryRun === true ? { 'dry-run': true } : {}) },
    },
    {
      transport: { runner },
      sshConfigPath: join(scratch, 'ssh_config'),
      auditLogPath,
      yes: call.op === 'change',
    },
  );
  const row = JSON.parse(readFileSync(auditLogPath, 'utf8').trim()) as Record<string, unknown>;
  return {
    code: envelope.error?.code ?? 'OK',
    message: envelope.error?.message ?? '',
    warnings: envelope.warnings,
    runs,
    row,
  };
}

const LAYERS: [layer: string, argv: string[], reason: string][] = [
  ['unlisted program', ['php', '-v'], 'runs php, which is not a program sshepherd reads'],
  [
    'unlisted option on a listed program',
    ['journalctl', '-f'],
    'passes journalctl -f, which is not one of the options',
  ],
  [
    'unlisted env assignment',
    ['env', 'APP_MODE=check', 'cat', '/etc/hostname'],
    'sets APP_MODE for the program it runs',
  ],
  [
    'unlisted wrapper option',
    ['nice', '--adj=5', 'cat', '/etc/hostname'],
    'passes --adj=5 to nice',
  ],
];

describe('fix W: read-only exec warns, strict_readonly refuses', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = mkdtempSync(join(tmpdir(), 'sshepherd-fixw-'));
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

  for (const [layer, argv, reason] of LAYERS) {
    test(`${layer}: runs with the warning, and the audit row records its code`, async () => {
      const outcome = await drive(argv);
      expectWarned(outcome, reason);
      expect(outcome.warnings?.length).toBe(1);
      expect(outcome.warnings?.[0]?.def).toBe('w');
      expect(outcome.warnings?.[0]?.reason).toContain(reason);
      expect(outcome.warnings?.[0]?.hint).toContain('strict_readonly = true');
      expect(outcome.row.warning_codes).toEqual(['EXEC_READONLY_UNVERIFIED']);
      expect(outcome.row.outcome).toBe('ok');
    });

    test(`${layer}: strict_readonly = true refuses before any ssh call`, async () => {
      const outcome = await drive(argv, { extra: 'strict_readonly = true' });
      expect({ code: outcome.code, runs: outcome.runs }).toEqual({
        code: 'VALIDATION_ERROR',
        runs: 0,
      });
      expect(outcome.message).toContain(reason);
      expect(outcome.warnings).toBeUndefined();
      expect(outcome.row.warning_codes).toBeUndefined();
    });
  }

  for (const argv of [
    ['rm', '/srv/x'],
    ['tee', '/srv/x'],
    ['ionice', '-c3', 'rm', '/srv/x'],
    ['sed', '-i', 's/a/b/', '/srv/x'],
    ['docker', 'restart', 'app'],
    ['git', '-C', '/opt/app', 'push'],
    ['systemctl', 'restart', 'cron'],
    ['curl', '-so', '/srv/x', 'https://example.org/'],
    ['find', '/srv', '-delete'],
    ['sudo', '-e', 'cat', '/srv/x'],
  ]) {
    test(`a known write stays refused: ${argv.join(' ')}`, async () => {
      const outcome = await drive(argv);
      expect({ code: outcome.code, runs: outcome.runs }).toEqual({
        code: 'VALIDATION_ERROR',
        runs: 0,
      });
      expect(outcome.warnings).toBeUndefined();
    });
  }

  test('a confirmed read carries no warnings field', async () => {
    const outcome = await drive(['cat', '/etc/hostname']);
    expect(outcome.code).toBe('OK');
    expect(outcome.warnings).toBeUndefined();
    expect(outcome.row.warning_codes).toBeUndefined();
  });

  test('a failed command still carries the warning', async () => {
    const outcome = await drive(['php', '-v'], { remoteExit: 3 });
    expect(outcome.code).toBe('COMMAND_FAILED');
    expect(outcome.warnings?.[0]?.code).toBe('EXEC_READONLY_UNVERIFIED');
    expect(outcome.row.warning_codes).toEqual(['EXEC_READONLY_UNVERIFIED']);
  });

  test('exec change --dry-run on the same def reports the warning and runs nothing', async () => {
    const outcome = await drive(['php', '-v'], { op: 'change', dryRun: true });
    expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'OK', runs: 0 });
    expect(outcome.warnings?.[0]?.code).toBe('EXEC_READONLY_UNVERIFIED');
  });

  test('a confirmed exec change carries the warning in the envelope and the audit row', async () => {
    const outcome = await drive(['php', '-v'], { op: 'change' });
    expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'OK', runs: 1 });
    expect(outcome.warnings?.[0]?.code).toBe('EXEC_READONLY_UNVERIFIED');
    expect(outcome.row.warning_codes).toEqual(['EXEC_READONLY_UNVERIFIED']);
  });

  test('the warning is scrubbed like the rest of the envelope', async () => {
    const value = ['hunter2', 'topsecret', '9Kq2'].join('');
    const outcome = await drive(['nice', `--password=${value}`, 'cat', '/etc/hostname']);
    expectWarned(outcome, 'to nice');
    expect(JSON.stringify(outcome.warnings)).not.toContain(value);
  });

  test('strict_readonly that is not a boolean is a definition error, no ssh call', async () => {
    const outcome = await drive(['cat', '/etc/hostname'], { extra: 'strict_readonly = "yes"' });
    expect({ code: outcome.code, runs: outcome.runs }).toEqual({
      code: 'CONFIG_PARSE_ERROR',
      runs: 0,
    });
    expect(outcome.message).toContain('[w].strict_readonly must be true or false');
  });
});
