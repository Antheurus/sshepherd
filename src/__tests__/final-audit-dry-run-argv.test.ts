import { afterAll, beforeAll, describe, expect, spyOn, test } from 'bun:test';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../cli.ts';
import type { SshRunner } from '../transport.ts';

const ALIAS = 'web-01';
const ENV_KEYS = ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_RECIPE_PATH', 'SSHEPHERD_PROFILE'] as const;

let scratch = '';
const savedEnv: Record<string, string | undefined> = {};

beforeAll(() => {
  scratch = mkdtempSync(join(tmpdir(), 'sshepherd-final-audit-'));
  for (const key of ENV_KEYS) {
    savedEnv[key] = process.env[key];
  }
  writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
  mkdirSync(join(scratch, 'exec'), { mode: 0o700 });
  writeFileSync(
    join(scratch, 'exec', `${ALIAS}.toml`),
    '[reader]\nargv = ["uptime"]\nmutating = false\n\n[writer]\nargv = ["uptime"]\nmutating = true\n',
    { mode: 0o600 },
  );
  process.env.SSHEPHERD_EXEC_DIR = join(scratch, 'exec');
  process.env.SSHEPHERD_RECIPE_PATH = join(import.meta.dir, 'fixtures', 'deploy.demo.toml');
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
});

interface CliRun {
  runnerCalls: number;
  code: string | null;
  dryRun: boolean;
}

async function runCli(argv: string[]): Promise<CliRun> {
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
  try {
    await run(argv, {
      transport: { runner },
      sshConfigPath: join(scratch, 'ssh_config'),
      auditLogPath: join(scratch, 'audit.jsonl'),
    }).catch(() => undefined);
  } finally {
    write.mockRestore();
    process.exitCode = savedExit;
  }
  let envelope: { data?: { dry_run?: boolean } | null; error?: { code?: string } | null } = {};
  try {
    envelope = JSON.parse(out);
  } catch {
    envelope = {};
  }
  return {
    runnerCalls,
    code: envelope.error?.code ?? null,
    dryRun: envelope.data?.dry_run === true,
  };
}

describe('final audit: a literal --dry-run on the command line never runs the op', () => {
  test('the incident shape (exec <alias> <def> --yes --dry-run) plans and calls no ssh', async () => {
    const result = await runCli(['exec', ALIAS, 'reader', '--yes', '--dry-run']);
    expect(result).toEqual({ runnerCalls: 0, code: null, dryRun: true });
  });

  const afterDashDash: string[][] = [
    ['exec', 'run', ALIAS, 'reader', '--yes', '--', '--dry-run'],
    ['exec', 'change', ALIAS, 'writer', '--yes', '--', '--dry-run'],
    ['deploy', 'run', 'demo', '--yes', '--', '--dry-run'],
  ];
  for (const argv of afterDashDash) {
    test(`${argv.join(' ')}: refused or planned, never executed`, async () => {
      const result = await runCli(argv);
      expect({
        runnerCalls: result.runnerCalls,
        stopped: result.dryRun || result.code !== null,
      }).toEqual({ runnerCalls: 0, stopped: true });
    });
  }

  test('a surplus positional is refused, not silently dropped', async () => {
    const result = await runCli(['exec', 'change', ALIAS, 'writer', 'surplus', '--yes']);
    expect({ runnerCalls: result.runnerCalls, code: result.code }).toEqual({
      runnerCalls: 0,
      code: 'INVALID_ARGS',
    });
  });
});
