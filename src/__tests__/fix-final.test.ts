import { afterAll, beforeAll, describe, expect, spyOn, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../cli.ts';
import { guardShell } from '../probe-guard.ts';
import type { SshRunner } from '../transport.ts';

const ALIAS = 'web-01';
const ENV_KEYS = ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_RECIPE_PATH', 'SSHEPHERD_PROFILE'] as const;

let scratch = '';
const savedEnv: Record<string, string | undefined> = {};

beforeAll(() => {
  scratch = mkdtempSync(join(tmpdir(), 'sshepherd-fix-final-'));
  for (const key of ENV_KEYS) {
    savedEnv[key] = process.env[key];
  }
  writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
  mkdirSync(join(scratch, 'exec'), { mode: 0o700 });
  writeFileSync(
    join(scratch, 'recipes.toml'),
    `name = "myapp"\nalias = "${ALIAS}"\nworkdir = "/opt/myapp"\n\n[[step]]\nname = "up"\nkind = "compose"\nrun = "up -d"\n`,
    { mode: 0o600 },
  );
  process.env.SSHEPHERD_EXEC_DIR = join(scratch, 'exec');
  process.env.SSHEPHERD_RECIPE_PATH = join(scratch, 'recipes.toml');
  delete process.env.SSHEPHERD_PROFILE;
});

afterAll(() => {
  for (const key of ENV_KEYS) {
    if (savedEnv[key] === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = savedEnv[key];
    }
  }
  rmSync(scratch, { recursive: true, force: true });
});

interface Envelope {
  error: { code: string; message: string; hint?: string } | null;
}

async function runCli(argv: string[]) {
  let runnerCalls = 0;
  const runner: SshRunner = async () => {
    runnerCalls += 1;
    return { code: 0, stdout: '', stderr: '', timedOut: false };
  };
  let out = '';
  const write = spyOn(process.stdout, 'write').mockImplementation((chunk: unknown) => {
    out += String(chunk);
    return true;
  });
  const savedExit = process.exitCode;
  let exit: number | string | null | undefined;
  try {
    await run(argv, {
      transport: { runner },
      sshConfigPath: join(scratch, 'ssh_config'),
      auditLogPath: join(scratch, 'audit.jsonl'),
    });
    exit = process.exitCode;
  } finally {
    write.mockRestore();
    process.exitCode = savedExit ?? 0;
  }
  const { error } = JSON.parse(out) as Envelope;
  return { runnerCalls, exit, error };
}

describe('a word no arg takes is refused before any ssh', () => {
  test.each(['--dry-run', '--yes'])('%s after -- is named, with where to put it', async (flag) => {
    const { runnerCalls, exit, error } = await runCli(['check', 'disk', ALIAS, '--', flag]);
    expect({ runnerCalls, exit, code: error?.code }).toEqual({
      runnerCalls: 0,
      exit: 2,
      code: 'INVALID_ARGS',
    });
    expect(error?.message).toBe(`unexpected argument '${flag}' for 'check disk'`);
    expect(error?.hint).toBe(`Flags after -- are arguments; put ${flag} before --.`);
  });

  test.each([
    [['hosts', 'list', 'extra'], 'hosts list'],
    [['deploy', 'list', 'extra'], 'deploy list'],
    [['files', 'ls', ALIAS, '/tmp', 'extra'], 'files ls'],
  ])('%j is refused by every first-positional convention', async (argv, command) => {
    const { runnerCalls, exit, error } = await runCli(argv);
    expect({ runnerCalls, exit, message: error?.message }).toEqual({
      runnerCalls: 0,
      exit: 2,
      message: `unexpected argument 'extra' for '${command}'`,
    });
  });
});

describe('deploy migrate on a recipe with no migrate steps', () => {
  test.each(['--yes', '--dry-run'])('with %s is a named user error', async (flag) => {
    const { runnerCalls, exit, error } = await runCli(['deploy', 'migrate', 'myapp', flag]);
    expect({ runnerCalls, exit, code: error?.code, message: error?.message }).toEqual({
      runnerCalls: 0,
      exit: 2,
      code: 'VALIDATION_ERROR',
      message: 'recipe has no migrate steps',
    });
  });
});

describe('perl: only an in-place edit is a known write', () => {
  test('without -i perl stays unvouched', () => {
    const report = guardShell("perl -ne 'print' /etc/hostname");
    expect({ writes: report.writes, unverified: report.unverified }).toEqual({
      writes: [],
      unverified: ['perl'],
    });
  });
});
