import { afterAll, beforeAll, describe, expect, spyOn, test } from 'bun:test';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../cli.ts';
import { RemoteLock, remoteLockPath } from '../lock.ts';
import { listOps } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { ArgSpec, OpSpec } from '../types.ts';

const ALIAS = 'audit-host';
const REMOTE_PATH = '/opt/app/config.yml';
const ENV_KEYS = [
  'SSHEPHERD_FILES_ALLOWLIST_PATH',
  'SSHEPHERD_CONFIG_ALLOWLIST_PATH',
  'SSHEPHERD_TARGETS_PATH',
  'SSHEPHERD_TUNNEL_STATE_DIR',
  'SSHEPHERD_RECIPE_PATH',
  'SSHEPHERD_EXEC_DIR',
  'SSHEPHERD_PROFILE',
] as const;

let scratch = '';
const savedEnv: Record<string, string | undefined> = {};

beforeAll(() => {
  scratch = mkdtempSync(join(tmpdir(), 'sshepherd-audit-14a-'));
  for (const key of ENV_KEYS) {
    savedEnv[key] = process.env[key];
  }
  const allowlist = `[${ALIAS}]\npaths = ["${REMOTE_PATH}"]\n`;
  writeFileSync(join(scratch, 'files-allowlist.toml'), allowlist);
  writeFileSync(join(scratch, 'config-allowlist.toml'), allowlist);
  writeFileSync(
    join(scratch, 'targets.toml'),
    `[audit-db]\nalias = "${ALIAS}"\ncontainer = "app-db"\nuser = "ro"\ndatabase = "app"\nwrite_role = "app_rw"\ncontainers = ["app"]\n`,
  );
  writeFileSync(join(scratch, 'source.txt'), 'content\n');
  mkdirSync(join(scratch, 'site'), { recursive: true });
  writeFileSync(join(scratch, 'site', 'index.html'), '<h1>site</h1>\n');
  writeFileSync(join(scratch, 'change.sql'), "UPDATE app SET note = 'x';\n");
  writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
  mkdirSync(join(scratch, 'exec'), { mode: 0o700 });
  writeFileSync(
    join(scratch, 'exec', `${ALIAS}.toml`),
    '[app]\nargv = ["uptime"]\nmutating = true\n',
    {
      mode: 0o600,
    },
  );
  process.env.SSHEPHERD_FILES_ALLOWLIST_PATH = join(scratch, 'files-allowlist.toml');
  process.env.SSHEPHERD_CONFIG_ALLOWLIST_PATH = join(scratch, 'config-allowlist.toml');
  process.env.SSHEPHERD_TARGETS_PATH = join(scratch, 'targets.toml');
  process.env.SSHEPHERD_TUNNEL_STATE_DIR = join(scratch, 'tunnels');
  process.env.SSHEPHERD_RECIPE_PATH = join(import.meta.dir, 'fixtures', 'deploy.demo.toml');
  process.env.SSHEPHERD_EXEC_DIR = join(scratch, 'exec');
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

const nameOf = (op: OpSpec): string => `${op.group} ${op.name}`;

const SAMPLE: Record<string, () => string> = {
  path: () => REMOTE_PATH,
  remote_path: () => REMOTE_PATH,
  local_path: () => join(scratch, 'source.txt'),
  'content-base64': () => Buffer.from('content\n').toString('base64'),
  recipe: () => 'demo',
  id: () => 'no-such-tunnel',
  kind: () => 'local',
  target: () => 'audit-db',
  file: () => join(scratch, 'change.sql'),
  url: () => 'http://127.0.0.1/',
  method: () => 'POST',
  remote: () => '127.0.0.1:5432',
  fingerprint: () => 'SHA256:AAAA',
};

/** The argv a person types: every required positional and flag of the op, then --dry-run --yes. */
function argvFor(op: OpSpec): string[] {
  const argv = [op.group, op.name];
  const positionals = op.args.filter((spec) => spec.kind === 'positional');
  const first = positionals[0];
  if (first === undefined || first.name !== 'target') {
    argv.push(ALIAS);
  }
  for (const spec of positionals) {
    if (spec.required) {
      argv.push(
        nameOf(op) === 'files sync' && spec.name === 'local_path'
          ? join(scratch, 'site')
          : (SAMPLE[spec.name]?.() ?? 'app'),
      );
    }
  }
  for (const spec of op.args.filter((entry) => entry.kind !== 'positional' && entry.required)) {
    argv.push(`--${spec.name}`, SAMPLE[spec.name]?.() ?? 'app');
  }
  return [...argv, '--dry-run', '--yes'];
}

interface CliRun {
  runnerCalls: number;
  envelope: { data?: { dry_run?: boolean } | null; error?: { code?: string } | null } | null;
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
    });
  } finally {
    write.mockRestore();
    process.exitCode = savedExit;
  }
  let envelope: CliRun['envelope'] = null;
  try {
    envelope = JSON.parse(out) as CliRun['envelope'];
  } catch {
    envelope = null;
  }
  return { runnerCalls, envelope };
}

describe('audit 14a — --dry-run reaches every mutating op through the CLI', () => {
  test('`<op> --dry-run --yes` from argv plans and never calls ssh, for every mutating op with plan() dry runs', async () => {
    const ops = listOps().filter((op) => op.mutating && op.ownDryRun !== true);
    expect(ops.length).toBeGreaterThan(0);
    for (const op of ops) {
      const { runnerCalls, envelope } = await runCli(argvFor(op));
      expect({
        op: nameOf(op),
        runnerCalls,
        dryRun: envelope?.data?.dry_run ?? null,
        error: envelope?.error?.code ?? null,
      }).toEqual({ op: nameOf(op), runnerCalls: 0, dryRun: true, error: null });
    }
  });

  test('falsification: a mutating op that loses its declared dry-run arg runs for real under --dry-run --yes', async () => {
    const op = listOps().find((entry) => nameOf(entry) === 'services restart') as OpSpec;
    const saved: ArgSpec[] = op.args;
    op.args = saved.filter((spec) => spec.name !== 'dry-run');
    try {
      const { runnerCalls, envelope } = await runCli(argvFor(op));
      expect(runnerCalls).toBeGreaterThan(0);
      expect(envelope?.data?.dry_run ?? null).toBeNull();
    } finally {
      op.args = saved;
    }
  });
});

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
const PROBE_ALIAS = 'audit-14a-lock-probe';
const RUN_ID = '01900000-0000-7000-8000-00000000abcd';

interface LockRun {
  code: number;
  elapsedMs: number;
  stderr: string;
}

/** Plants a lock dir for PROBE_ALIAS in a fixture sshd (owner `root`, record optional, mtime `ageSec`
 *  in the past), then runs one wrapped `echo RAN` as `user` under an outer 20 s timeout. */
function lockRun(container: string, record: string | null, ageSec: number, user = 'root'): LockRun {
  const path = remoteLockPath(PROBE_ALIAS);
  const plant = [
    `rm -rf ${path} ${path}.r`,
    'umask 022',
    `mkdir ${path}`,
    record === null ? 'true' : `printf '%s\\n' "$1" > ${path}/holder`,
    `touch -d @$(($(date +%s)-${ageSec})) ${path}`,
  ].join('\n');
  Bun.spawnSync(['docker', 'exec', container, 'sh', '-c', plant, 'sh', record ?? '']);
  const wrapped = new RemoteLock(PROBE_ALIAS).wrap("'echo' 'RAN'", 20);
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
    '20',
    'sh',
    '-c',
    wrapped,
  ]);
  Bun.spawnSync(['docker', 'exec', container, 'rm', '-rf', path, `${path}.r`]);
  return {
    code: proc.exitCode ?? -1,
    elapsedMs: Date.now() - started,
    stderr: proc.stderr.toString(),
  };
}

function remoteNow(container: string): number {
  return Number(
    Bun.spawnSync(['docker', 'exec', container, 'date', '+%s']).stdout.toString().trim(),
  );
}

describe.skipIf(!FIXTURE_UP)(
  'audit 14a — the remote lock against a forged or unremovable record',
  () => {
    for (const container of CONTAINERS) {
      test(`${container}: a 20-digit start/timeout record never crashes the wrapper (no exit 2), it ends held (75) or reclaimed (0)`, () => {
        const result = lockRun(container, `${RUN_ID} 99999999999999999999 99999999999999999999`, 0);
        expect({ code: result.code, illegal: result.stderr.includes('Illegal number') }).toEqual({
          code: result.code === 75 ? 75 : 0,
          illegal: false,
        });
      }, 30_000);

      test(`${container}: a record claiming a 9999999999 s timeout is reclaimed once older than the longest real hold (3610 s + 60 s)`, () => {
        const now = remoteNow(container);
        const result = lockRun(container, `${RUN_ID} ${now - 3_700} 9999999999`, 3_700);
        expect(result.code).toBe(0);
        expect(result.stderr).toContain(`reclaimed ${RUN_ID}`);
      }, 30_000);

      test(`${container}: a record whose start lies in the future (+100000 s) does not hold the lock for that long`, () => {
        const now = remoteNow(container);
        const result = lockRun(container, `${RUN_ID} ${now + 100_000} 20`, 3_700);
        expect(result.code).toBe(0);
      }, 30_000);

      test(`${container}: a stale lock this ssh user cannot remove answers LOCK_HELD (75) at once, never spins to the op timeout`, () => {
        const now = remoteNow(container);
        const result = lockRun(container, `${RUN_ID} ${now - 200} 20`, 200, 'nobody');
        expect({ code: result.code, fast: result.elapsedMs < 10_000 }).toEqual({
          code: 75,
          fast: true,
        });
      }, 30_000);
    }
  },
);
