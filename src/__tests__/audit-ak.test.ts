import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { Envelope, OpSpec } from '../types.ts';
import { expectVerdict } from './readonly-warn.ts';

/**
 * Auditor AK, final re-audit of receipt AJ after fix K (decisions D1 git/sudo params, D2 a
 * mutating = false def must not write). Every row here was driven live on a disposable fixture
 * first: each `refused` row ran there and either ran a repository-named command or wrote a file.
 */

const ALIAS = 'web-ak';
let scratch = '';
let execDir = '';
const saved: Record<string, string | undefined> = {};

interface Outcome {
  warnings?: Envelope<unknown>['warnings'];
  code: string;
  runs: number;
  remote: string;
}

async function drive(
  argv: string[],
  params: Record<string, string> = {},
  values: string[] = [],
  allowShell = false,
): Promise<Outcome> {
  const path = join(execDir, `${ALIAS}.toml`);
  rmSync(path, { force: true });
  const declared = Object.entries(params)
    .map(([name, spec]) => `[w.params.${name}]\n${spec}\n`)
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
    { alias: ALIAS, args: { name: 'w', param: JSON.stringify(values) } },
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
    remote: remotes.join('\n'),
  };
}

const REGEX = 'type = "regex"\npattern = \'.+\'';

describe('auditor AK: fix K git, sudo and D2', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = mkdtempSync(join(tmpdir(), 'sshepherd-ak-'));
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

  // AK-1: a partial clone's lazy fetch runs remote.<name>.uploadpack (protocol.file.allow=always)
  // or an ext:: url (protocol.ext.allow=always) from the repository's own config; the repo's
  // per-protocol allow beats -c protocol.allow=never. GIT_ALLOW_PROTOCOL overrides every one.
  for (const [label, argv, params, values] of [
    ['cat-file -p {o}', ['git', '-C', '/opt/r', 'cat-file', '-p', '{o}'], { o: REGEX }, ['o=abc']],
    ['show HEAD:p.txt (literal)', ['git', '-C', '/opt/r', 'show', 'HEAD:p.txt'], {}, []],
    ['log -p (literal)', ['git', '-C', '/opt/r', 'log', '-p', '-n', '1'], {}, []],
  ] as [string, string[], Record<string, string>, string[]][]) {
    test(`AK-1 promisor lazy fetch: git ${label} runs with every transport refused`, async () => {
      const outcome = await drive(argv, params, values);
      expect(outcome.runs).toBe(1);
      expect(outcome.remote).toContain('GIT_ALLOW_PROTOCOL=');
    });
  }

  // AK-2: a literal git behind a wrapper skips the whole prelude (fsmonitor, filters, diff
  // drivers, include.path drivers and the post-index-change hook all ran live).
  for (const argv of [
    ['nice', '-n', '5', 'git', '-C', '/opt/r', 'diff'],
    ['timeout', '30', 'git', '-C', '/opt/r', 'status'],
    ['nohup', 'git', '-C', '/opt/r', 'blame', 'a.txt'],
    ['stdbuf', '-oL', 'git', '-C', '/opt/r', 'status'],
    ['sudo', '-n', 'git', '-C', '/opt/r', 'diff'],
    ['env', 'GIT_DIR=/opt/r/.git', 'git', 'log', '-p'],
  ]) {
    test(`AK-2 wrapped git is neutralised or refused: ${argv.join(' ')}`, async () => {
      const outcome = await drive(argv);
      const neutralised =
        outcome.runs === 1 && outcome.remote.includes('config --list --name-only');
      const refused = outcome.runs === 0 && outcome.code === 'VALIDATION_ERROR';
      expect(neutralised || refused).toBe(true);
    });
  }

  // AK-3: git describe --dirty / --broken refreshes and rewrites .git/index (live: index sha
  // changed) in a mutating = false def with no param; the table refuses it only for param defs.
  for (const option of ['--dirty', '--broken']) {
    test(`AK-3 D2: literal git describe ${option} is refused as a writer`, async () => {
      const outcome = await drive(['git', '-C', '/opt/r', 'describe', option, '--always']);
      expect({ code: outcome.code, runs: outcome.runs }).toEqual({
        code: 'VALIDATION_ERROR',
        runs: 0,
      });
    });
  }

  // AK-4: D2 writers that passed validation and wrote (or changed the host) live.
  for (const argv of [
    ['uniq', '/srv/in.txt', '/tmp/out.txt'],
    ['curl', '-s', '-o', '/tmp/x', 'file:///etc/hostname'],
    ['curl', '-s', '--output', '/tmp/x', 'file:///etc/hostname'],
    ['curl', '-s', '-O', 'file:///srv/in.txt'],
    ['gzip', '-k', '/srv/in.txt'],
    ['gzip', '-c', '/srv/in.txt'],
    ['tar', '-tf', '/srv/t.tar'],
    ['kill', '1234'],
    ['pkill', '-f', 'sleep 900'],
    ['sysctl', '-w', 'vm.swappiness=10'],
    ['date', '-s', '2020-01-01'],
    ['ip', 'addr', 'add', '10.9.9.9/32', 'dev', 'lo'],
    ['logrotate', '-f', '/etc/logrotate.conf'],
  ]) {
    const warns = argv[0] === 'tar' || (argv[0] === 'gzip' && argv[1] === '-c');
    test(`AK-4 D2: ${argv.join(' ')} with mutating = false ${warns ? 'runs with a warning' : 'is refused'}`, async () => {
      expectVerdict(await drive(argv), warns);
    });
  }

  // AK-5: sort --compress-program runs the named program (live: marker created) in a literal def.
  test('AK-5 literal sort --compress-program needs allow_shell', async () => {
    const outcome = await drive(['sort', '-S', '64k', '--compress-program=/srv/c', '/srv/big']);
    expect({ code: outcome.code, runs: outcome.runs }).toEqual({
      code: 'VALIDATION_ERROR',
      runs: 0,
    });
  });

  // Controls: the shapes fix K meant to allow still run.
  for (const [argv, params, values] of [
    [['git', '-C', '/opt/r', 'log', '-n', '{n}'], { n: 'type = "int"\nmin = 1\nmax = 5' }, ['n=1']],
    [['ip', 'addr', 'show'], {}, []],
  ] as [string[], Record<string, string>, string[]][]) {
    test(`control runs: ${argv.join(' ')}`, async () => {
      const outcome = await drive(argv, params, values);
      expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'OK', runs: 1 });
    });
  }
});
