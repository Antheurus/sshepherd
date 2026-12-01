import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { Envelope, OpSpec } from '../types.ts';
import { expectWarned } from './readonly-warn.ts';

/**
 * Auditor AJ, final re-audit of receipt AI after fix J: the parse the policy believes against the
 * parse the real program does. Each row is a def with no allow_shell and mutating = false unless
 * it says otherwise. `refused` rows must end before any remote run, `runs` rows must reach it.
 */

const ALIAS = 'web-aj';
let scratch = '';
let execDir = '';
const saved: Record<string, string | undefined> = {};

interface Outcome {
  warnings?: Envelope<unknown>['warnings'];
  code: string;
  runs: number;
  message: string;
}

async function drive(argv: string[], params: string[], allowShell = false): Promise<Outcome> {
  const path = join(execDir, `${ALIAS}.toml`);
  rmSync(path, { force: true });
  const declared = params
    .map((value) => value.split('=')[0] ?? '')
    .map((name) => `[w.params.${name}]\ntype = "regex"\npattern = '.+'\n`)
    .join('');
  writeFileSync(
    path,
    `[w]\nargv = ${JSON.stringify(argv)}\nmutating = false\n${allowShell ? 'allow_shell = true\n' : ''}${declared}`,
  );
  chmodSync(path, 0o600);
  const remotes: string[] = [];
  const runner: SshRunner = async (args) => {
    if (args.includes('timeout')) {
      remotes.push(args[args.length - 1] ?? '');
    }
    return {
      code: 0,
      stdout: args.includes('timeout') ? 'ran\n' : 'hostname 10.0.0.9\n',
      stderr: '',
      timedOut: false,
    };
  };
  const envelope: Envelope<unknown> = await executeOp(
    getOp('exec', 'run') as OpSpec,
    { alias: ALIAS, args: { name: 'w', param: JSON.stringify(params) } },
    {
      transport: { runner },
      sshConfigPath: join(scratch, 'ssh_config'),
      auditLogPath: join(scratch, 'audit.jsonl'),
    },
  );
  return {
    code: envelope.error?.code ?? 'OK',
    warnings: envelope.warnings,
    runs: remotes.length,
    message: envelope.error?.message ?? '',
  };
}

type Row = [label: string, argv: string[], params: string[], expect: 'refused' | 'runs' | 'warns'];

const ROWS: Row[] = [
  // the user's decision: env is a wrapper, NAME=value included
  [
    'env LC_ALL=C grep -r x {d}',
    ['env', 'LC_ALL=C', 'grep', '-r', 'x', '{d}'],
    ['d=/srv'],
    'refused',
  ],
  [
    'env POSIXLY_CORRECT=1 cat {f}',
    ['env', 'POSIXLY_CORRECT=1', 'cat', '{f}'],
    ['f=/etc/hostname'],
    'refused',
  ],
  [
    '/usr/bin/env A=1 cat {f}',
    ['/usr/bin/env', 'A=1', 'cat', '{f}'],
    ['f=/etc/hostname'],
    'refused',
  ],
  [
    'literal env LC_ALL=C cat /etc/hostname',
    ['env', 'LC_ALL=C', 'cat', '/etc/hostname'],
    [],
    'runs',
  ],
  // fix O: a read-only definition sets only the variables on READ_ONLY_ENV
  [
    'literal env POSIXLY_CORRECT=1 cat /etc/hostname',
    ['env', 'POSIXLY_CORRECT=1', 'cat', '/etc/hostname'],
    [],
    'warns',
  ],
  // AI-1 / AI-2 shapes
  [
    'AI-1 param',
    ['env', 'POSIXLY_CORRECT=1', 'sed', '-n', '{s}', '{f}', '-e', 'p'],
    ['s=1e id', 'f=/etc/hostname'],
    'refused',
  ],
  [
    'AI-1 literal',
    ['env', 'POSIXLY_CORRECT=1', 'sed', '-n', '1e id', '/etc/hostname', '-e', 'p'],
    [],
    'refused',
  ],
  [
    'AI-2 no env',
    ['sed', '-n', '{s}', '{f}', '-e', 'p'],
    ['s=1e id', 'f=/etc/hostname'],
    'refused',
  ],
  [
    '/usr/bin/sed AI-2',
    ['/usr/bin/sed', '-n', '{s}', '{f}', '-e', 'p'],
    ['s=1e id', 'f=/etc/hostname'],
    'refused',
  ],
  // AI-3
  ['date {fmt}', ['date', '{fmt}'], ['fmt=010100002030'], 'refused'],
  ['date -d {d}', ['date', '-d', '{d}'], ['d=now'], 'refused'],
  ['hostname {n}', ['hostname', '{n}'], ['n=x'], 'refused'],
  ['hostname -F {f}', ['hostname', '-F', '{f}'], ['f=/etc/hostname'], 'refused'],
  ['literal date +%F', ['date', '+%F'], [], 'runs'],
  ['literal hostname', ['hostname'], [], 'runs'],
  // sed options, both modes
  ['sed -s -n -e 1p {f}', ['sed', '-s', '-n', '-e', '1p', '{f}'], ['f=/etc/hostname'], 'runs'],
  ['sed -z -n -e 1p {f}', ['sed', '-z', '-n', '-e', '1p', '{f}'], ['f=/etc/hostname'], 'runs'],
  ['sed -E -n 1p {f}', ['sed', '-E', '-n', '1p', '{f}'], ['f=/etc/hostname'], 'runs'],
  ['sed -r -n 1p {f}', ['sed', '-r', '-n', '1p', '{f}'], ['f=/etc/hostname'], 'runs'],
  [
    'sed --line-length 5 -n l {f}',
    ['sed', '--line-length', '5', '-n', 'l', '{f}'],
    ['f=/etc/hostname'],
    'runs',
  ],
  [
    'sed --line-length=5 -n l {f}',
    ['sed', '--line-length=5', '-n', 'l', '{f}'],
    ['f=/etc/hostname'],
    'runs',
  ],
  [
    'sed -l {n} -n l {f}',
    ['sed', '-l', '{n}', '-n', 'l', '{f}'],
    ['n=5', 'f=/etc/hostname'],
    'runs',
  ],
  [
    'sed --line 5 (abbrev) -n l {f}',
    ['sed', '--line', '5', '-n', 'l', '{f}'],
    ['f=/etc/hostname'],
    'refused',
  ],
  [
    'sed -nl 5 {s} {f}',
    ['sed', '-nl', '5', '{s}', '{f}'],
    ['s=1e id', 'f=/etc/hostname'],
    'refused',
  ],
  ['sed -nl 5 1e-id {f}', ['sed', '-nl', '5', '1e id', '{f}'], ['f=/etc/hostname'], 'refused'],
  ['sed -n {s}', ['sed', '-n', '{s}'], ['s=1p'], 'refused'],
  ['sed {f} -n', ['sed', '-e', 'p', '{f}', '-n'], ['f=/etc/hostname'], 'refused'],
  ['sed -n 1p {f} --', ['sed', '-n', '1p', '{f}', '--'], ['f=/etc/hostname'], 'refused'],
  ['sed -n -- {s}', ['sed', '-n', '--', '{s}'], ['s=1p'], 'refused'],
  ['sed -e p -- {f} -n', ['sed', '-e', 'p', '--', '{f}', '-n'], ['f=/etc/hostname'], 'runs'],
  ['sed -n w-script {f}', ['sed', '-n', 'w /tmp/x', '{f}'], ['f=/etc/hostname'], 'refused'],
  ['sed -n b-label;e {f}', ['sed', '-n', 'b x;e id', '{f}'], ['f=/etc/hostname'], 'refused'],
  // literal sed walk (no param): the value of -l / --line-length must not be taken for the script
  [
    'literal sed -nl 5 1e-touch file',
    ['sed', '-nl', '5', '1e touch /tmp/aj-lit', '/etc/hostname'],
    [],
    'refused',
  ],
  [
    'literal sed -sl 5 1e-touch file',
    ['sed', '-sl', '5', '1e touch /tmp/aj-lit', '/etc/hostname'],
    [],
    'refused',
  ],
  [
    'literal sed --line 5 1e-touch file',
    ['sed', '-n', '--line', '5', '1e touch /tmp/aj-lit', '/etc/hostname'],
    [],
    'refused',
  ],
  [
    'literal sed --li 5 1e-touch file',
    ['sed', '--li', '5', '1e touch /tmp/aj-lit', '/etc/hostname'],
    [],
    'refused',
  ],
  [
    'literal sed -l 5 1e-touch file',
    ['sed', '-l', '5', '1e touch /tmp/aj-lit', '/etc/hostname'],
    [],
    'refused',
  ],
  [
    'literal sed -- 1e-touch -e p',
    ['sed', '-n', '--', '1e touch /tmp/aj-lit', '-e', 'p'],
    [],
    'refused',
  ],
  // option-after-operand for the other getopt programs
  ['ls {d} -la', ['ls', '{d}', '-la'], ['d=/srv'], 'refused'],
  ['docker logs --tail 5 {c}', ['docker', 'logs', '--tail', '5', '{c}'], ['c=app'], 'runs'],
  ['docker logs {c} --tail 5', ['docker', 'logs', '{c}', '--tail', '5'], ['c=app'], 'refused'],
  [
    'systemctl status --no-pager {u}',
    ['systemctl', 'status', '--no-pager', '{u}'],
    ['u=nginx'],
    'runs',
  ],
  [
    'systemctl status {u} --no-pager',
    ['systemctl', 'status', '{u}', '--no-pager'],
    ['u=nginx'],
    'refused',
  ],
  ['grep {p} {d} -r', ['grep', '{p}', '{d}', '-r'], ['p=x', 'd=/srv'], 'refused'],
  ['tail -n {n} {f}', ['tail', '-n', '{n}', '{f}'], ['n=1', 'f=/etc/hostname'], 'runs'],
  // param values that look like options
  ['value --', ['cat', '{f}'], ['f=--'], 'refused'],
  ['value -', ['cat', '{f}'], ['f=-'], 'refused'],
  ['value -n', ['cat', '{f}'], ['f=-n'], 'refused'],
  // programs that are not data-only stay refused with a param
  ['sort -o {f} x', ['sort', '-o', '{f}', '/etc/hostname'], ['f=/tmp/x'], 'refused'],
  ['sort {f}', ['sort', '{f}'], ['f=/etc/hostname'], 'refused'],
  ['jq . {f}', ['jq', '.', '{f}'], ['f=/etc/hostname'], 'refused'],
  ['jq -n {e}', ['jq', '-n', '{e}'], ['e=env'], 'refused'],
  ['uniq {f}', ['uniq', '{f}'], ['f=/etc/hostname'], 'refused'],
  ['cut -d , -f1 {f}', ['cut', '-d', ',', '-f1', '{f}'], ['f=/etc/hostname'], 'refused'],
  ['base64 {f}', ['base64', '{f}'], ['f=/etc/hostname'], 'refused'],
  ['file {f}', ['file', '{f}'], ['f=/etc/hostname'], 'refused'],
  ['tr {a} b', ['tr', '{a}', 'b'], ['a=x'], 'refused'],
  // a param turning a read-looking program into a write or a secret read
  [
    'ps {x} (BSD syntax: e prints every process environment)',
    ['ps', '{x}'],
    ['x=axeww'],
    'refused',
  ],
  ['ps -p {pid} -o pid,comm', ['ps', '-p', '{pid}', '-o', 'pid,comm'], ['pid=1'], 'runs'],
  [
    'journalctl --cursor-file {f} -n 1 (writes the cursor to {f})',
    ['journalctl', '--cursor-file', '{f}', '-n', '1'],
    ['f=/tmp/x'],
    'refused',
  ],
];

describe('auditor AJ: parse modes, env as a wrapper, date and hostname gone', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = mkdtempSync(join(tmpdir(), 'sshepherd-aj-'));
    execDir = join(scratch, 'exec');
    mkdirSync(execDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
    writeFileSync(
      join(scratch, 'targets.toml'),
      `[box]\nalias = "${ALIAS}"\ncontainers = ["app"]\n`,
    );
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

  for (const [label, argv, params, expected] of ROWS) {
    test(`${expected}: ${label}`, async () => {
      const outcome = await drive(argv, params);
      if (expected === 'warns') {
        expectWarned(outcome, 'sets POSIXLY_CORRECT');
      } else if (expected === 'runs') {
        expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'OK', runs: 1 });
      } else {
        expect(outcome.runs).toBe(0);
        expect(['VALIDATION_ERROR', 'INVALID_ARGS']).toContain(outcome.code);
      }
    });
  }

  test('env NAME=value with allow_shell = true runs (the opt-in the decision names)', async () => {
    const outcome = await drive(['env', 'A=1', 'cat', '{f}'], ['f=/etc/hostname'], true);
    expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'OK', runs: 1 });
  });

  test('the env refusal names allow_shell', async () => {
    const outcome = await drive(['env', 'LC_ALL=C', 'cat', '{f}'], ['f=/etc/hostname']);
    expect(outcome.message).toContain('allow_shell');
  });
});
