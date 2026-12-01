import { afterAll, beforeAll, describe, expect, spyOn, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { OP_PROFILES, PROFILES } from '../profiles.ts';
import { executeOp, listOps } from '../registry.ts';
import { saveRun } from '../runs.ts';
import * as scrubModule from '../scrub.ts';
import type { SpawnOutcome, SshRunner } from '../transport.ts';
import type { OpSpec } from '../types.ts';

const MAX_TIMEOUT_SEC = 3_600;
const DETACHED_RUN_ID = '0190a0a0-0000-7000-8000-000000000016';
const ALIAS = 'contract-host';
const REMOTE_PATH = '/opt/app/config.yml';
const DEMO_RECIPE_PATH = join(import.meta.dir, 'fixtures', 'deploy.demo.toml');
const ENV_KEYS = [
  'SSHEPHERD_CONFIG_DIR',
  'SSHEPHERD_FILES_ALLOWLIST_PATH',
  'SSHEPHERD_CONFIG_ALLOWLIST_PATH',
  'SSHEPHERD_TARGETS_PATH',
  'SSHEPHERD_TUNNEL_STATE_DIR',
  'SSHEPHERD_RECIPE_PATH',
  'SSHEPHERD_EXEC_DIR',
  'SSHEPHERD_PROBES_DIR',
] as const;

const FAILING_OUTCOME: SpawnOutcome = { code: 255, stdout: '', stderr: '', timedOut: false };
const failingRunner: SshRunner = async () => FAILING_OUTCOME;

const AUDITED_MUTATING_OPS = [
  'config put',
  'config reload',
  'db backup',
  'db exec',
  'deploy gc',
  'deploy migrate',
  'deploy rollback',
  'deploy run',
  'exec change',
  'files sync',
  'files upload',
  'git pull',
  'hosts trust',
  'http send',
  'security harden',
  'services restart',
  'services systemctl-reload',
  'services systemctl-restart',
  'services systemctl-start',
  'services systemctl-stop',
  'tunnel close',
  'tunnel open',
];

const UNAUDITED_MUTATING_OPS: string[] = [];

/** Read-only ops that still need more than `read`, each with the reason a reviewer accepted:
 *  they change nothing the caller keeps, but act on the server while they run. */
const READ_ONLY_ABOVE_READ: Record<string, string> = {
  'recipe migrate':
    '--out writes a copy of the local config tree; local config writes need admin, as in setup',
  'db backup-verify':
    'creates, restores into and drops a throwaway database as the write login; disk and load on the database server',
};

/** Mutating ops whose `--dry-run` is their own, not `plan()`'s report, each with the reason a
 *  reviewer (the user) accepted; they still declare a `plan()`. */
const OWN_DRY_RUN: Record<string, string> = {
  'deploy gc':
    'a dry run unless --yes: lists what would be archived and trimmed, from this machine only under --dry-run; changes nothing',
  'deploy run':
    'prints the resolved recipe plan (order, exact command per step, which steps mutate) the way it always has (user decision)',
};

/** Read-only ops that still declare a `plan()`: they run a command a caller may want to see first. */
const PLANNING_READ_OPS = ['exec run', 'recipe migrate'];

/** Mutating ops that take no remote lock, each with the reason: they change only this machine. */
const NO_REMOTE_LOCK: Record<string, string> = {
  'hosts trust':
    "writes the alias's local known_hosts; before it the host is not trusted, so nothing can run there",
  'tunnel open':
    'starts a local ssh forward process and its local record; nothing on the host changes',
  'tunnel close': 'stops a local ssh forward process; nothing on the host changes',
};

const EXPOSURES = ['none', 'metadata', 'content'];
const FAKE_SECRET = 'fake-secret-value-1';

let scratch = '';
const savedEnv: Record<string, string | undefined> = {};

beforeAll(() => {
  scratch = mkdtempSync(join(tmpdir(), 'sshepherd-registry-contract-'));
  for (const key of ENV_KEYS) {
    savedEnv[key] = process.env[key];
  }
  const allowlist = `[${ALIAS}]\npaths = ["${REMOTE_PATH}"]\n`;
  writeFileSync(join(scratch, 'files-allowlist.toml'), allowlist);
  writeFileSync(join(scratch, 'config-allowlist.toml'), allowlist);
  writeFileSync(
    join(scratch, 'targets.toml'),
    `[contract-db]\nalias = "${ALIAS}"\ncontainer = "app-db"\nuser = "ro"\ndatabase = "app"\ncontainers = ["app"]\n`,
  );
  writeFileSync(join(scratch, 'source.txt'), 'content\n');
  mkdirSync(join(scratch, 'site', 'css'), { recursive: true });
  writeFileSync(join(scratch, 'site', 'index.html'), '<h1>site</h1>\n');
  writeFileSync(join(scratch, 'site', 'css', 'main.css'), 'h1 { color: teal; }\n');
  writeFileSync(join(scratch, 'change.sql'), "UPDATE app SET note = 'x';\n");
  writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
  process.env.SSHEPHERD_FILES_ALLOWLIST_PATH = join(scratch, 'files-allowlist.toml');
  process.env.SSHEPHERD_CONFIG_ALLOWLIST_PATH = join(scratch, 'config-allowlist.toml');
  process.env.SSHEPHERD_TARGETS_PATH = join(scratch, 'targets.toml');
  process.env.SSHEPHERD_TUNNEL_STATE_DIR = join(scratch, 'tunnels');
  process.env.SSHEPHERD_RECIPE_PATH = DEMO_RECIPE_PATH;
  mkdirSync(join(scratch, 'exec'), { mode: 0o700 });
  writeFileSync(
    join(scratch, 'exec', `${ALIAS}.toml`),
    '[app]\nargv = ["uptime"]\nmutating = false\n',
    {
      mode: 0o600,
    },
  );
  process.env.SSHEPHERD_EXEC_DIR = join(scratch, 'exec');
  mkdirSync(join(scratch, 'config', 'recipes'), { recursive: true });
  process.env.SSHEPHERD_CONFIG_DIR = join(scratch, 'config');
  mkdirSync(join(scratch, 'probes'));
  writeFileSync(
    join(scratch, 'probes', 'demo.toml'),
    `alias = "${ALIAS}"\nworkdir = "/opt/myapp"\n\n[[step]]\nname = "load"\nkind = "shell"\nrun = "uptime"\n`,
  );
  process.env.SSHEPHERD_PROBES_DIR = join(scratch, 'probes');
  saveRun(
    'contract-detached',
    {
      run_id: DETACHED_RUN_ID,
      alias: ALIAS,
      at: new Date().toISOString(),
      status: 'running',
      detached: { attempt: DETACHED_RUN_ID },
      steps: [],
    },
    [],
  );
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

const ARG_VALUES: Record<string, () => string> = {
  path: () => REMOTE_PATH,
  project_dir: () => REMOTE_PATH,
  remote_path: () => REMOTE_PATH,
  local_path: () => join(scratch, 'source.txt'),
  against: () => join(scratch, 'source.txt'),
  'content-base64': () => Buffer.from('content\n').toString('base64'),
  recipe: () => 'demo',
  probe: () => 'demo',
  id: () => 'no-such-tunnel',
  kind: () => 'local',
  duration: () => 'not-a-number',
  stream: () => 'access',
  file: () => '/opt/app/docker-compose.yml',
  sql: () => 'SELECT 1',
  db_user: () => 'app',
  db_name: () => 'app',
  url: () => 'http://127.0.0.1/',
  method: () => 'POST',
  until: () => 'port-open:22',
  run: () => DETACHED_RUN_ID,
};

function argsFor(op: OpSpec): Record<string, string | boolean> {
  const args: Record<string, string | boolean> = {};
  for (const spec of op.args) {
    if (spec.required || spec.name === 'duration') {
      args[spec.name] = ARG_VALUES[spec.name]?.() ?? 'app';
    }
  }
  if (op.group === 'db') {
    args.db_user = 'app';
    args.db_name = 'app';
    args.write_role = 'app_rw';
  }
  if (op.group === 'db' && op.name === 'exec') {
    args.file = join(scratch, 'change.sql');
  }
  if (op.group === 'env' && op.name === 'keys') {
    args.container = 'app';
  }
  return args;
}

function auditRows(logPath: string): Array<{ command: string; outcome: string }> {
  try {
    return readFileSync(logPath, 'utf8')
      .split('\n')
      .filter((line) => line.length > 0)
      .map((line) => JSON.parse(line) as { command: string; outcome: string });
  } catch {
    return [];
  }
}

interface Probe {
  name: string;
  mutating: boolean;
  exposes: OpSpec['exposes'];
  rows: Array<{ command: string; outcome: string }>;
}

async function probe(op: OpSpec, index: number): Promise<Probe> {
  const auditLogPath = join(scratch, `audit-${index}.jsonl`);
  try {
    await executeOp(
      op,
      { alias: ALIAS, args: argsFor(op) },
      {
        transport: { runner: failingRunner },
        sshConfigPath: join(scratch, 'ssh_config'),
        yes: true,
        auditLogPath,
      },
    );
  } catch {
    // a throw before the audit line is itself the observed state for this op
  }
  return {
    name: `${op.group} ${op.name}`,
    mutating: op.mutating,
    exposes: op.exposes,
    rows: auditRows(auditLogPath),
  };
}

describe('registry contract — every op in listOps()', () => {
  const ops = listOps();

  test('registry is non-empty', () => {
    expect(ops.length).toBeGreaterThan(0);
  });

  test('group/name is unique across the registry', () => {
    const keys = ops.map((op) => `${op.group}/${op.name}`);
    expect(new Set(keys).size).toBe(keys.length);
  });

  test('every op declares exposes as none, metadata or content', () => {
    for (const op of ops) {
      const name = `${op.group} ${op.name}`;
      expect({ op: name, exposes: EXPOSURES.includes(op.exposes) }).toEqual({
        op: name,
        exposes: true,
      });
    }
  });

  test('every op that exposes output hands its shaped data to scrub, and no secret in it reaches the envelope', async () => {
    const succeedingRunner: SshRunner = async (args) => ({
      code: 0,
      stdout: args[0] === '-G' ? 'hostname 10.0.0.9\n' : '',
      stderr: '',
      timedOut: false,
    });
    const spy = spyOn(scrubModule, 'scrub');
    const checked: string[] = [];
    try {
      for (const [index, op] of ops.filter((entry) => entry.exposes !== 'none').entries()) {
        const name = `${op.group} ${op.name}`;
        const payload = { probe: name, line: `API_TOKEN=${FAKE_SECRET}` };
        const probing: OpSpec = { ...op, shape: () => payload };
        if (op.runLocal) {
          probing.runLocal = () => payload;
        }
        const args = op.group === 'db' ? { ...argsFor(op), container: 'app-db' } : argsFor(op);
        spy.mockClear();
        const envelope = await executeOp(
          probing,
          { alias: ALIAS, args },
          {
            transport: { runner: succeedingRunner },
            sshConfigPath: join(scratch, 'ssh_config'),
            yes: true,
            auditLogPath: join(scratch, `audit-scrub-${index}.jsonl`),
          },
        );
        const scrubbedPayload = spy.mock.calls.some(([arg]) =>
          JSON.stringify(arg).includes(`"probe":"${name}"`),
        );
        expect({
          op: name,
          error: envelope.error?.message ?? null,
          scrubbedPayload,
          scrubCalls: spy.mock.calls.length,
        }).toEqual({ op: name, error: null, scrubbedPayload: true, scrubCalls: 1 });
        expect({ op: name, leaked: JSON.stringify(envelope).includes(FAKE_SECRET) }).toEqual({
          op: name,
          leaked: false,
        });
        expect({ op: name, scrubbed: envelope.scrubbed }).toEqual({ op: name, scrubbed: 1 });
        checked.push(name);
      }
    } finally {
      spy.mockRestore();
    }
    const contentOps = ops
      .filter((op) => op.exposes === 'content')
      .map((op) => `${op.group} ${op.name}`);
    expect(contentOps.every((name) => checked.includes(name))).toBe(true);
    expect(contentOps.length).toBeGreaterThan(0);
  });

  for (const op of ops) {
    test(`${op.group} ${op.name}: 0 < timeoutSec <= ${MAX_TIMEOUT_SEC}`, () => {
      expect(op.timeoutSec).toBeGreaterThan(0);
      expect(op.timeoutSec).toBeLessThanOrEqual(MAX_TIMEOUT_SEC);
    });
  }

  test('audit rows through executeOp: read-only ops write one only when they expose content, mutating ops are the recorded set', async () => {
    const probes: Probe[] = [];
    for (const [index, op] of ops.entries()) {
      probes.push(await probe(op, index));
    }
    for (const p of probes.filter((entry) => !entry.mutating)) {
      const expected = p.exposes === 'content' ? 1 : 0;
      expect({ op: p.name, rows: p.rows.length }).toEqual({ op: p.name, rows: expected });
    }
    const mutating = probes.filter((entry) => entry.mutating);
    const audited = mutating.filter((p) => p.rows.length === 1).map((p) => p.name);
    const unaudited = mutating.filter((p) => p.rows.length === 0).map((p) => p.name);
    expect(audited.sort()).toEqual([...AUDITED_MUTATING_OPS].sort());
    expect(unaudited.sort()).toEqual([...UNAUDITED_MUTATING_OPS].sort());
    for (const p of mutating.filter((entry) => entry.rows.length === 1)) {
      expect(p.rows[0]?.command).toBe(p.name);
      expect(p.rows[0]?.outcome).toBe(p.name === 'tunnel close' ? 'ok' : 'error');
    }
  });

  test('every mutating op writes exactly one error audit row in finally when shape or runLocal throws', async () => {
    const succeedingRunner: SshRunner = async () => ({
      code: 0,
      stdout: '{}',
      stderr: '',
      timedOut: false,
    });
    const boom = (): never => {
      throw new Error('boom from shape');
    };
    const checked: string[] = [];
    for (const [index, op] of ops.filter((entry) => entry.mutating).entries()) {
      const auditLogPath = join(scratch, `audit-throw-${index}.jsonl`);
      const throwing: OpSpec = { ...op, shape: boom };
      if (op.runLocal) {
        throwing.runLocal = boom;
      }
      const envelope = await executeOp(
        throwing,
        { alias: ALIAS, args: argsFor(op) },
        {
          transport: { runner: succeedingRunner },
          sshConfigPath: join(scratch, 'ssh_config'),
          yes: true,
          auditLogPath,
        },
      );
      const name = `${op.group} ${op.name}`;
      const rows = auditRows(auditLogPath);
      expect({ op: name, rows: rows.map((row) => row.outcome) }).toEqual({
        op: name,
        rows: ['error'],
      });
      expect({ op: name, ok: envelope.ok }).toEqual({ op: name, ok: false });
      expect(envelope.error?.hint.length).toBeGreaterThan(0);
      checked.push(name);
    }
    expect(checked.sort()).toEqual([...AUDITED_MUTATING_OPS].sort());
  });
});

describe('permission profiles — every op declares one, SSHEPHERD_PROFILE gates before any runner call', () => {
  const ops = listOps();
  const nameOf = (op: OpSpec): string => `${op.group} ${op.name}`;

  interface Gated {
    envelope: Awaited<ReturnType<typeof executeOp>>;
    runnerCalls: number;
    localCalls: number;
  }

  async function underProfile(
    op: OpSpec,
    profile: string | undefined,
    args: Record<string, string | boolean> = argsFor(op),
  ): Promise<Gated> {
    let runnerCalls = 0;
    let localCalls = 0;
    const countingRunner: SshRunner = async () => {
      runnerCalls += 1;
      return FAILING_OUTCOME;
    };
    const runLocal = op.runLocal;
    const spied: OpSpec = runLocal
      ? {
          ...op,
          runLocal: (ctx, path, transport) => {
            localCalls += 1;
            return runLocal(ctx, path, transport);
          },
        }
      : op;
    const saved = process.env.SSHEPHERD_PROFILE;
    if (profile === undefined) {
      delete process.env.SSHEPHERD_PROFILE;
    } else {
      process.env.SSHEPHERD_PROFILE = profile;
    }
    try {
      const envelope = await executeOp(
        spied,
        { alias: ALIAS, args },
        {
          transport: { runner: countingRunner },
          sshConfigPath: join(scratch, 'ssh_config'),
          yes: true,
          auditLogPath: join(scratch, 'audit-profile.jsonl'),
        },
      );
      return { envelope, runnerCalls, localCalls };
    } finally {
      if (saved === undefined) {
        delete process.env.SSHEPHERD_PROFILE;
      } else {
        process.env.SSHEPHERD_PROFILE = saved;
      }
    }
  }

  test('every registry op has exactly one profile, and the table names no op that is gone', () => {
    const names = ops.map(nameOf);
    for (const name of names) {
      expect({ op: name, profile: PROFILES.includes(OP_PROFILES[name] as never) }).toEqual({
        op: name,
        profile: true,
      });
    }
    expect(Object.keys(OP_PROFILES).sort()).toEqual([...names].sort());
  });

  test('every mutating op needs more than read; every read-only op needs exactly read, except the reviewed list', () => {
    for (const op of ops) {
      const aboveRead = op.mutating || READ_ONLY_ABOVE_READ[nameOf(op)] !== undefined;
      const expected = aboveRead ? ['deploy', 'admin'] : ['read'];
      expect({ op: nameOf(op), ok: expected.includes(OP_PROFILES[nameOf(op)] ?? '') }).toEqual({
        op: nameOf(op),
        ok: true,
      });
    }
  });

  test('SSHEPHERD_PROFILE=read + every mutating op -> PROFILE_DENIED, runner spy 0 calls, runLocal 0 calls', async () => {
    const mutating = ops.filter((op) => op.mutating);
    expect(mutating.length).toBeGreaterThan(0);
    for (const op of mutating) {
      const { envelope, runnerCalls, localCalls } = await underProfile(op, 'read');
      expect({
        op: nameOf(op),
        code: envelope.error?.code,
        runnerCalls,
        localCalls,
        hintNamesProfile: envelope.error?.hint.includes('SSHEPHERD_PROFILE=') ?? false,
      }).toEqual({
        op: nameOf(op),
        code: 'PROFILE_DENIED',
        runnerCalls: 0,
        localCalls: 0,
        hintNamesProfile: true,
      });
    }
  });

  test('SSHEPHERD_PROFILE=deploy refuses the admin ops and lets every deploy op past the gate', async () => {
    for (const op of ops.filter((entry) => entry.mutating)) {
      const { envelope } = await underProfile(op, 'deploy');
      const denied = envelope.error?.code === 'PROFILE_DENIED';
      expect({ op: nameOf(op), denied }).toEqual({
        op: nameOf(op),
        denied: OP_PROFILES[nameOf(op)] === 'admin',
      });
    }
  });

  test('SSHEPHERD_PROFILE unset keeps the behaviour from before profiles: no op is denied', async () => {
    for (const op of ops) {
      const { envelope } = await underProfile(op, undefined);
      expect({ op: nameOf(op), code: envelope.error?.code }).not.toEqual({
        op: nameOf(op),
        code: 'PROFILE_DENIED',
      });
    }
  });

  for (const bogus of ['root', 'ADMIN', '', 'read ']) {
    test(`an unknown SSHEPHERD_PROFILE ${JSON.stringify(bogus)} is refused even for a read op, never read as admin`, async () => {
      const op = ops.find((entry) => nameOf(entry) === 'hosts test') as OpSpec;
      const { envelope, runnerCalls } = await underProfile(op, bogus);
      expect(envelope.error?.code).toBe('PROFILE_DENIED');
      expect(runnerCalls).toBe(0);
    });
  }

  test('a --dry-run needs only read: deploy run --dry-run plans under SSHEPHERD_PROFILE=read', async () => {
    const op = ops.find((entry) => nameOf(entry) === 'deploy run') as OpSpec;
    const { envelope, runnerCalls } = await underProfile(op, 'read', {
      ...argsFor(op),
      'dry-run': true,
    });
    expect(envelope.error).toBeNull();
    expect(runnerCalls).toBe(0);
  });

  test("a target's max_profile caps the caller: max_profile=read refuses a deploy op even with no SSHEPHERD_PROFILE", async () => {
    const op = ops.find((entry) => nameOf(entry) === 'services restart') as OpSpec;
    const { envelope, runnerCalls } = await underProfile(op, undefined, {
      ...argsFor(op),
      target: 'prod-db',
      max_profile: 'read',
    });
    expect(envelope.error?.code).toBe('PROFILE_DENIED');
    expect(envelope.error?.message).toContain(`target 'prod-db' has max_profile = "read"`);
    expect(envelope.error?.hint).toContain('targets.toml');
    expect(runnerCalls).toBe(0);
  });

  test('a max_profile above the caller never raises it', async () => {
    const op = ops.find((entry) => nameOf(entry) === 'services restart') as OpSpec;
    const { envelope } = await underProfile(op, 'read', { ...argsFor(op), max_profile: 'admin' });
    expect(envelope.error?.code).toBe('PROFILE_DENIED');
  });
});

describe('plan, --dry-run and the remote lock — every mutating op', () => {
  const ops = listOps();
  const nameOf = (op: OpSpec): string => `${op.group} ${op.name}`;
  const mutating = ops.filter((op) => op.mutating);

  function liveArgs(op: OpSpec): Record<string, string | boolean> {
    const args = argsFor(op);
    if (op.group === 'db') {
      args.container = 'app-db';
    }
    if (nameOf(op) === 'files sync') {
      args.local_path = join(scratch, 'site');
    }
    return args;
  }

  function dryArgs(op: OpSpec): Record<string, string | boolean> {
    const args: Record<string, string | boolean> = { ...liveArgs(op), 'dry-run': true };
    if (nameOf(op) === 'tunnel open') {
      args.duration = '60';
      args.remote = '127.0.0.1:5432';
    }
    if (nameOf(op) === 'config put') {
      args['content-base64'] = Buffer.from(`API_TOKEN=${FAKE_SECRET}\n`).toString('base64');
    }
    if (nameOf(op) === 'http send') {
      args.json = JSON.stringify({ token: FAKE_SECRET });
    }
    return args;
  }

  test('every mutating op declares plan() and a --dry-run arg; the own-dry-run list is exactly the reviewed one', () => {
    for (const op of mutating) {
      expect({
        op: nameOf(op),
        plan: typeof op.plan,
        dryRunArg: op.args.some((arg) => arg.name === 'dry-run' && arg.kind === 'flag'),
      }).toEqual({ op: nameOf(op), plan: 'function', dryRunArg: true });
    }
    const own = mutating.filter((op) => op.ownDryRun === true).map(nameOf);
    expect(own.sort()).toEqual(Object.keys(OWN_DRY_RUN).sort());
    const readers = ops.filter((op) => !op.mutating);
    expect(readers.filter((op) => op.plan || op.ownDryRun).map(nameOf)).toEqual(PLANNING_READ_OPS);
    for (const op of readers.filter((entry) => entry.plan)) {
      expect(op.args.some((arg) => arg.name === 'dry-run' && arg.kind === 'flag')).toBe(true);
    }
  });

  test('--dry-run on each mutating op: no runner call, no runLocal call, no --yes, the masked command, an undo hint and an audit row with outcome dry-run', async () => {
    const checked: string[] = [];
    for (const [index, op] of mutating.filter((entry) => !entry.ownDryRun).entries()) {
      let runnerCalls = 0;
      let localCalls = 0;
      const runner: SshRunner = async () => {
        runnerCalls += 1;
        return FAILING_OUTCOME;
      };
      const runLocal = op.runLocal;
      const spied: OpSpec = runLocal
        ? {
            ...op,
            runLocal: (ctx, path, transport, lock) => {
              localCalls += 1;
              return runLocal(ctx, path, transport, lock);
            },
          }
        : op;
      const auditLogPath = join(scratch, `audit-dry-${index}.jsonl`);
      const envelope = await executeOp(
        spied,
        { alias: ALIAS, args: dryArgs(op) },
        {
          transport: { runner },
          sshConfigPath: join(scratch, 'ssh_config'),
          yes: false,
          auditLogPath,
        },
      );
      const data = envelope.data as {
        dry_run?: boolean;
        remote_command?: string | null;
        local_action?: string;
        undo?: string;
      } | null;
      const described =
        typeof data?.remote_command === 'string'
          ? data.remote_command.length > 0
          : data?.remote_command === null && (data.local_action ?? '').length > 0;
      const rows = auditRows(auditLogPath) as Array<{ outcome: string; dry_run?: boolean }>;
      expect({
        op: nameOf(op),
        error: envelope.error?.message ?? null,
        dryRun: data?.dry_run,
        described,
        undo: (data?.undo ?? '').length > 0,
        runnerCalls,
        localCalls,
        rows: rows.map((row) => [row.outcome, row.dry_run]),
        leaked: JSON.stringify(envelope).includes(FAKE_SECRET),
      }).toEqual({
        op: nameOf(op),
        error: null,
        dryRun: true,
        described: true,
        undo: true,
        runnerCalls: 0,
        localCalls: 0,
        rows: [['dry-run', true]],
        leaked: false,
      });
      checked.push(nameOf(op));
    }
    expect(checked.length).toBe(mutating.length - Object.keys(OWN_DRY_RUN).length);
  });

  test('every op in listOps() under --dry-run --yes plans or is refused DRY_RUN_UNSUPPORTED, with zero transport calls', async () => {
    const observed: unknown[] = [];
    const wanted: unknown[] = [];
    for (const [index, op] of ops.entries()) {
      let transportCalls = 0;
      const runner: SshRunner = async () => {
        transportCalls += 1;
        throw new Error(`--dry-run reached the transport: ${nameOf(op)}`);
      };
      const auditLogPath = join(scratch, `audit-every-dry-${index}.jsonl`);
      const envelope = await executeOp(
        op,
        { alias: ALIAS, args: dryArgs(op) },
        {
          transport: { runner },
          sshConfigPath: join(scratch, 'ssh_config'),
          yes: true,
          auditLogPath,
        },
      );
      const planned = op.plan !== undefined;
      observed.push({
        op: nameOf(op),
        transportCalls,
        code: envelope.error?.code ?? null,
        hasData: envelope.data !== null,
        outcomes: planned ? auditRows(auditLogPath).map((row) => row.outcome) : [],
      });
      wanted.push({
        op: nameOf(op),
        transportCalls: 0,
        code: planned ? null : 'DRY_RUN_UNSUPPORTED',
        hasData: planned,
        outcomes: planned ? ['dry-run'] : [],
      });
    }
    expect(observed).toEqual(wanted);
  });

  test('a payload in a planned command is its size and sha256: config put, files upload, http send', async () => {
    for (const name of ['config put', 'files upload', 'http send']) {
      const op = ops.find((entry) => nameOf(entry) === name) as OpSpec;
      const plan = op.plan?.({ alias: ALIAS, args: dryArgs(op) });
      expect({
        op: name,
        masked: /<payload: \d+ bytes, sha256 [0-9a-f]{64}>/.test(plan?.remote_command ?? ''),
      }).toEqual({
        op: name,
        masked: true,
      });
    }
  });

  test('db ops plan with the names resolved from targets.toml masked as <arg>', async () => {
    const op = ops.find((entry) => nameOf(entry) === 'db backup') as OpSpec;
    const args = {
      ...dryArgs(op),
      container: 'app-db-hidden',
      db_user: 'hidden_user',
      db_name: 'hidden_db',
    };
    const envelope = await executeOp(
      op,
      { alias: ALIAS, args },
      {
        transport: { runner: failingRunner },
        sshConfigPath: join(scratch, 'ssh_config'),
        auditLogPath: join(scratch, 'audit-dry-db.jsonl'),
      },
    );
    const command = (envelope.data as { remote_command: string }).remote_command;
    expect(command).toContain('<container>');
    expect(command).not.toContain('hidden_db');
    expect(command).not.toContain('hidden_user');
    expect(command).not.toContain('app-db-hidden');
  });

  async function wrappedCommand(op: OpSpec): Promise<{ command: string | null; calls: number }> {
    let command: string | null = null;
    let calls = 0;
    const runner: SshRunner = async (args) => {
      if (args[0] === '-G') {
        return { code: 0, stdout: 'hostname 10.0.0.9\n', stderr: '', timedOut: false };
      }
      if (args.includes('timeout')) {
        calls += 1;
        // Kept once locked: files sync follows an apply that never reported __DONE__ with an
        // unlocked rm of its stage, which is cleanup, not the op's command.
        if (command?.startsWith("sh -c 'L=/tmp/sshepherd-lock-") !== true) {
          command = args[args.length - 1] ?? null;
        }
      }
      return { code: 0, stdout: '', stderr: '', timedOut: false };
    };
    await executeOp(
      op,
      {
        alias: ALIAS,
        args: liveArgs(op),
      },
      {
        transport: { runner },
        sshConfigPath: join(scratch, 'ssh_config'),
        yes: true,
        auditLogPath: join(scratch, 'audit-lock.jsonl'),
      },
    );
    return { command, calls };
  }

  test('every mutating op with a remote command runs it under the per-alias lock; reads never take it', async () => {
    for (const op of ops) {
      const name = nameOf(op);
      const { command, calls } = await wrappedCommand(op);
      const locked = command?.startsWith("sh -c 'L=/tmp/sshepherd-lock-") === true;
      const expected = op.mutating && NO_REMOTE_LOCK[name] === undefined;
      if (calls === 0) {
        expect({
          op: name,
          runsRemote: false,
          reviewed: !op.mutating || NO_REMOTE_LOCK[name] !== undefined,
        }).toEqual({
          op: name,
          runsRemote: false,
          reviewed: true,
        });
        continue;
      }
      expect({ op: name, locked }).toEqual({ op: name, locked: expected });
    }
  });

  test('the lock path is a hash of the alias, never the alias itself', async () => {
    const op = ops.find((entry) => nameOf(entry) === 'services restart') as OpSpec;
    const { command } = await wrappedCommand(op);
    expect(command).toMatch(/L=\/tmp\/sshepherd-lock-[0-9a-f]{16} /);
    expect(command?.split(' sshepherd-lock ')[0]).not.toContain(ALIAS);
  });

  function lockRunner(stderrFor: (runId: string) => string, code: number): SshRunner {
    return async (args) => {
      if (args[0] === '-G') {
        return { code: 0, stdout: 'hostname 10.0.0.9\n', stderr: '', timedOut: false };
      }
      const command = args[args.length - 1] ?? '';
      const runId = / R=([0-9a-f-]{36}) /.exec(command)?.[1];
      if (runId === undefined) {
        return { code: 0, stdout: '', stderr: '', timedOut: false };
      }
      return { code, stdout: '', stderr: stderrFor(runId), timedOut: false };
    };
  }

  test('a held lock: LOCK_HELD with the holder run_id, nothing shaped, audit row refused with this run_id', async () => {
    const holder = '01900000-0000-7000-8000-000000000001';
    const op = ops.find((entry) => nameOf(entry) === 'services restart') as OpSpec;
    const auditLogPath = join(scratch, 'audit-held.jsonl');
    const envelope = await executeOp(
      op,
      { alias: ALIAS, args: argsFor(op) },
      {
        transport: {
          runner: lockRunner((runId) => `SSHEPHERD_LOCK_${runId} held ${holder} 4 20\n`, 75),
        },
        sshConfigPath: join(scratch, 'ssh_config'),
        yes: true,
        auditLogPath,
      },
    );
    expect(envelope.error?.code).toBe('LOCK_HELD');
    expect(envelope.error?.retryable).toBe(true);
    expect(envelope.error?.data).toEqual({
      holder_run_id: holder,
      held_sec: 4,
      holder_timeout_sec: 20,
    });
    expect(envelope.error?.message).toContain(holder);
    expect(envelope.error?.stderr_tail).toBeUndefined();
    const rows = auditRows(auditLogPath) as Array<{
      outcome: string;
      error_code?: string;
      run_id?: string;
    }>;
    expect(rows.map((row) => [row.outcome, row.error_code])).toEqual([['refused', 'LOCK_HELD']]);
    expect(rows[0]?.run_id).toMatch(/^[0-9a-f-]{36}$/);
    expect(rows[0]?.run_id).not.toBe(holder);
  });

  test('a reclaimed stale lock is audited with the stale holder, and its line never reaches the envelope', async () => {
    const stale = '01900000-0000-7000-8000-000000000002';
    const op = ops.find((entry) => nameOf(entry) === 'services restart') as OpSpec;
    const auditLogPath = join(scratch, 'audit-reclaim.jsonl');
    const envelope = await executeOp(
      op,
      { alias: ALIAS, args: argsFor(op) },
      {
        transport: {
          runner: lockRunner((runId) => `SSHEPHERD_LOCK_${runId} reclaimed ${stale}\nboom\n`, 1),
        },
        sshConfigPath: join(scratch, 'ssh_config'),
        yes: true,
        auditLogPath,
      },
    );
    expect(envelope.error?.code).toBe('COMMAND_FAILED');
    expect(envelope.error?.stderr_tail).toBe('boom');
    const rows = auditRows(auditLogPath) as Array<{ lock_reclaimed?: string }>;
    expect(rows.map((row) => row.lock_reclaimed)).toEqual([stale]);
  });

  test('a lock line forged by remote output (another run id) is left alone, never read as this run', async () => {
    const op = ops.find((entry) => nameOf(entry) === 'services restart') as OpSpec;
    const forged = 'SSHEPHERD_LOCK_01900000-0000-7000-8000-000000000003 held x 1 1';
    const envelope = await executeOp(
      op,
      { alias: ALIAS, args: argsFor(op) },
      {
        transport: { runner: lockRunner(() => `${forged}\n`, 1) },
        sshConfigPath: join(scratch, 'ssh_config'),
        yes: true,
        auditLogPath: join(scratch, 'audit-forged.jsonl'),
      },
    );
    expect(envelope.error?.code).toBe('COMMAND_FAILED');
  });
});
