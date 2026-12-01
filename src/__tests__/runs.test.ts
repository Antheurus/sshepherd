import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildDeployWaitContext, deployOps } from '../ops/deploy.ts';
import { buildRunScript, loadRecipe, type RecipeStep } from '../recipes.ts';
import { executeOp } from '../registry.ts';
import {
  finishedSteps,
  pendingSteps,
  planResume,
  type RunEntry,
  recipeRunsPath,
  reportSteps,
  rollbackSnapshots,
  saveRun,
  stripStepMarkers,
} from '../runs.ts';
import type { SpawnOutcome, SshRunner } from '../transport.ts';
import { type OpContext, OpError, type OpSpec } from '../types.ts';

const dir = mkdtempSync(join(tmpdir(), 'sshepherd-runs-'));
const saved = {
  state: process.env.SSHEPHERD_STATE_DIR,
  recipe: process.env.SSHEPHERD_RECIPE_PATH,
};
beforeAll(() => {
  process.env.SSHEPHERD_STATE_DIR = join(dir, 'state');
  mkdirSync(join(dir, 'bin'));
  writeFileSync(join(dir, 'bin', 'curl'), '#!/bin/sh\necho 200\n');
  writeFileSync(join(dir, 'bin', 'docker'), '#!/bin/sh\necho healthy\n');
  chmodSync(join(dir, 'bin', 'curl'), 0o755);
  chmodSync(join(dir, 'bin', 'docker'), 0o755);
});
afterAll(() => {
  for (const [key, value] of [
    ['SSHEPHERD_STATE_DIR', saved.state],
    ['SSHEPHERD_RECIPE_PATH', saved.recipe],
  ] as const) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
  rmSync(dir, { recursive: true, force: true });
});

const deployOp = (name: string): OpSpec => deployOps.find((op) => op.name === name) as OpSpec;

function shell(name: string, run: string, extra: Partial<RecipeStep> = {}): RecipeStep {
  return { kind: 'shell', name, run, mutates: true, ...extra } as RecipeStep;
}

/** Runs the tracked run script in a real `sh`, with stub `curl` / `docker` first on PATH. */
function drive(steps: RecipeStep[], skip = new Set<number>()) {
  const script = buildRunScript(steps, dir, undefined, [], { track: true, skip });
  const result = Bun.spawnSync(['sh', '-c', script], {
    env: { ...process.env, PATH: `${join(dir, 'bin')}:${process.env.PATH}` },
    timeout: 20_000,
  });
  const stdout = result.stdout.toString();
  const pending = pendingSteps(steps, { runId: null, skip, prior: null });
  return { exit: result.exitCode, stdout, report: reportSteps(stdout, pending) };
}

function refusal(work: () => unknown): OpError {
  try {
    work();
  } catch (err) {
    if (err instanceof OpError) {
      return err;
    }
    throw err;
  }
  throw new Error('expected a refusal');
}

describe('tracked run script (real sh)', () => {
  test.each<[string, RecipeStep]>([
    [
      'http-probe',
      {
        kind: 'http-probe',
        name: 'p',
        url: 'http://127.0.0.1/',
        expect_status: 200,
        retries: 1,
        interval: 0,
      },
    ],
    ['healthcheck', { kind: 'healthcheck', name: 'p', target: 'app', timeout: '4s' }],
  ])('a successful %s step does not end the run: the next step runs', (_kind, probe) => {
    const run = drive([probe, shell('after', 'echo AFTER-RAN')]);
    expect(run.exit).toBe(0);
    expect(stripStepMarkers(run.stdout)).toBe('AFTER-RAN\n');
    expect(run.report?.map((step) => step.status)).toEqual(['ok', 'ok']);
  });

  test('a step that calls exit is still the failed step', () => {
    const run = drive([shell('a', 'true'), shell('b', 'exit 7'), shell('c', 'echo never')]);
    expect(run.exit).toBe(7);
    expect(run.stdout).toContain('__SSHEPHERD_STEP_FAILED__ 1 shell b');
    expect(run.report?.map((step) => step.status)).toEqual(['ok', 'failed', 'not_run']);
  });

  test('a skipped step is not executed and keeps its index', () => {
    const run = drive([shell('a', 'echo A'), shell('b', 'echo B')], new Set([0]));
    expect(stripStepMarkers(run.stdout)).toBe('B\n');
    expect(run.report?.map((step) => [step.index, step.status])).toEqual([
      [0, 'skipped'],
      [1, 'ok'],
    ]);
    expect(typeof run.report?.[1]?.duration_ms).toBe('number');
  });

  test('output without a trailing newline survives the markers unchanged', () => {
    const run = drive([shell('a', 'printf one'), shell('b', 'printf two')]);
    expect(stripStepMarkers(run.stdout)).toBe('onetwo');
  });
});

describe('--from-step', () => {
  const steps: RecipeStep[] = [
    { kind: 'snapshot-tag', name: 'snap', image: 'api' },
    shell('build', 'make'),
    shell('warm', 'true', { idempotent: true }),
    shell('swap', 'swap'),
  ];
  function priorRun(recipe: string, ok: string[], over: Partial<RunEntry> = {}): string {
    const runId = `run-${recipe}`;
    saveRun(
      recipe,
      {
        run_id: runId,
        alias: 'box',
        at: '2026-12-01T00:00:00Z',
        status: 'failed',
        steps: pendingSteps(steps, { runId: null, skip: new Set(), prior: null }).map((step) => ({
          ...step,
          status: ok.includes(step.name) ? 'ok' : 'failed',
        })),
        ...over,
      },
      [],
    );
    return runId;
  }

  test('skips only steps ok in that run or marked idempotent', () => {
    const run = priorRun('resume-ok', ['snap', 'build']);
    expect([...planResume('resume-ok', 'box', steps, 'swap', run).skip]).toEqual([0, 1, 2]);
  });

  test('refuses, naming every step that is neither', () => {
    const run = priorRun('resume-refuse', ['snap']);
    const err = refusal(() => planResume('resume-refuse', 'box', steps, 'swap', run));
    expect(err.code).toBe('VALIDATION_ERROR');
    expect(err.message).toContain("would skip 'build', neither marked idempotent nor ok");
  });

  test('without --run only idempotent steps can be skipped', () => {
    expect(refusal(() => planResume('x', 'box', steps, 'swap', null)).message).toContain(
      "would skip 'snap', 'build'",
    );
  });

  test('a step edited since it succeeded is not ok any more', () => {
    const run = priorRun('resume-edit', ['snap', 'build']);
    const edited = steps.map((step) => (step.name === 'build' ? shell('build', 'make all') : step));
    expect(refusal(() => planResume('resume-edit', 'box', edited, 'swap', run)).message).toContain(
      "'build'",
    );
  });

  test('a snapshot already taken in the run is never retagged', () => {
    const run = priorRun('resume-snap', ['snap']);
    expect([...planResume('resume-snap', 'box', steps, 'snap', run).skip]).toEqual([0]);
  });

  test('unknown run, wrong alias, unread detached run and stray --run are refused', () => {
    const run = priorRun('resume-bad', ['snap'], { status: 'running' });
    expect(refusal(() => planResume('resume-bad', 'box', steps, 'swap', 'nope')).message).toContain(
      "unknown run id 'nope'",
    );
    expect(refusal(() => planResume('resume-bad', 'other', steps, 'swap', run)).message).toContain(
      "ran on 'box', not 'other'",
    );
    expect(refusal(() => planResume('resume-bad', 'box', steps, 'swap', run)).extras.hint).toBe(
      `Run sshepherd deploy wait --run ${run} first.`,
    );
    expect(refusal(() => planResume('resume-bad', 'box', steps, null, run)).code).toBe(
      'INVALID_ARGS',
    );
  });

  test('a continued run keeps the skipped steps ok for the next continue', () => {
    const run = priorRun('resume-twice', ['snap', 'build']);
    const resume = planResume('resume-twice', 'box', steps, 'swap', run);
    const finished = finishedSteps(pendingSteps(steps, resume), null);
    expect(finished.map((step) => step.status)).toEqual(['ok', 'ok', 'skipped', 'unknown']);
  });

  test('idempotent must be a boolean', () => {
    const path = join(dir, 'idem.toml');
    writeFileSync(
      path,
      'name = "i"\nalias = "box"\nworkdir = "/srv"\n[[step]]\nname = "s"\nkind = "shell"\nrun = "true"\nidempotent = "yes"\n',
    );
    expect(() => loadRecipe('i', path)).toThrow("'idempotent' must be true or false");
  });
});

describe('run state and rollback selection', () => {
  const record = (run_id: string, step = 'snap') => ({
    run_id,
    alias: 'box',
    step,
    image: 'api',
    ref: 'app:cur',
    image_id: `sha256:${run_id}`,
    tag: `app:pre-${run_id}`,
    at: '2026-12-01T00:00:00Z',
  });
  const entry = (run_id: string, over: Partial<RunEntry> = {}): RunEntry => ({
    run_id,
    alias: 'box',
    at: '2026-12-01T00:00:00Z',
    status: 'ok',
    steps: [{ name: 'snap', kind: 'snapshot-tag', status: 'ok', def: 'd' }],
    ...over,
  });

  test('keeps the last 20 runs, and recording a run twice does not duplicate it', () => {
    for (let index = 0; index < 23; index++) {
      saveRun('keep', entry(`r${index}`), [record(`r${index}`)]);
    }
    saveRun('keep', entry('r22'), [record('r22')]);
    const file = JSON.parse(readFileSync(recipeRunsPath('keep'), 'utf8'));
    expect(file.history).toHaveLength(20);
    expect(file.runs).toHaveLength(20);
    expect(file.history[0].run_id).toBe('r3');
  });

  test('the newest run with a snapshot by default; the named one with --run', () => {
    saveRun('pick', entry('old'), [record('old')]);
    saveRun('pick', entry('new'), [record('new'), record('new', 'snap2')]);
    expect(rollbackSnapshots('pick', 'box', null).map((r) => r.run_id)).toEqual(['new', 'new']);
    expect(rollbackSnapshots('pick', 'box', 'old').map((r) => r.run_id)).toEqual(['old']);
    expect(rollbackSnapshots('pick', 'other-box', null)).toEqual([]);
  });

  test('unknown run, a run with no snapshot, and an unread detached run are refused', () => {
    saveRun('sad', entry('bare', { steps: [] }), []);
    expect(refusal(() => rollbackSnapshots('sad', 'box', 'nope')).message).toContain(
      "unknown run id 'nope'",
    );
    expect(refusal(() => rollbackSnapshots('sad', 'box', 'bare')).message).toContain(
      "no snapshot is recorded for run 'bare'",
    );
    saveRun('sad', entry('live', { status: 'running', detached: { attempt: 'a' } }), []);
    expect(refusal(() => rollbackSnapshots('sad', 'box', null)).extras.hint).toBe(
      'Run sshepherd deploy wait --run live first, then roll back.',
    );
  });
});

const SECRET = 'runs-fake-secret-77';
const SSH_G: SpawnOutcome = {
  code: 0,
  stdout: 'hostname deploy-host.internal\n',
  stderr: '',
  timedOut: false,
};

function runnerReturning(outcome: Partial<SpawnOutcome>): SshRunner {
  return async (args) =>
    args[0] === '-G'
      ? SSH_G
      : args.includes('--')
        ? { code: 0, stdout: '', stderr: '', timedOut: false, ...outcome }
        : { code: 0, stdout: '', stderr: '', timedOut: false };
}

function recipeToml(name: string, steps: string): string {
  const path = join(dir, `${name}.toml`);
  writeFileSync(
    path,
    `format = 2\nname = "${name}"\nalias = "box"\nworkdir = "/srv/app"\n${steps}`,
  );
  process.env.SSHEPHERD_RECIPE_PATH = path;
  return path;
}

const TWO_STEPS =
  '[[step]]\nname = "a"\nkind = "shell"\nrun = "true"\n[[step]]\nname = "b"\nkind = "shell"\nrun = "false"\n';
const SNAP_STEPS =
  '[[step]]\nname = "snap"\nkind = "snapshot-tag"\nimage = "api"\n[[step]]\nname = "b"\nkind = "shell"\nrun = "false"\n';

const FAILED_STDOUT = [
  '__SSHEPHERD_STEP__ 0 begin 1000',
  '__SSHEPHERD_STEP__ 0 ok 1250',
  '__SSHEPHERD_STEP__ 1 begin 1250',
  '__SSHEPHERD_STEP__ 1 fail 1300',
  '__SSHEPHERD_STEP_FAILED__ 1 shell b',
  '',
].join('\n');

describe('deploy run through executeOp', () => {
  test.each([
    ['plain recipe', 'plain', TWO_STEPS],
    ['runtime recipe', 'runtime', SNAP_STEPS],
  ])('%s: steps, failed_step and a scrubbed tail_stderr', async (_label, name, steps) => {
    recipeToml(name, steps);
    const envelope = await executeOp(
      deployOp('run'),
      { alias: 'box', args: { recipe: name } },
      {
        yes: true,
        auditLogPath: join(dir, `${name}.jsonl`),
        transport: {
          runner: runnerReturning({
            code: 1,
            stdout: FAILED_STDOUT,
            stderr: `DB_PASSWORD=${SECRET}\ncannot reach deploy-host.internal\n`,
          }),
        },
      },
    );
    const data = envelope.data as Record<string, unknown>;
    expect(data.failed_step).toEqual({ index: 1, kind: 'shell', name: 'b' });
    expect(
      (data.steps as Array<Record<string, unknown>>).map((s) => [s.status, s.duration_ms]),
    ).toEqual([
      ['ok', 250],
      ['failed', 50],
    ]);
    expect(data.tail_stderr).toContain('cannot reach');
    expect(envelope.error?.stderr_tail).toContain('cannot reach');
    expect(JSON.stringify(envelope)).not.toContain(SECRET);
    expect(JSON.stringify(envelope)).not.toContain('deploy-host.internal');
    const file = JSON.parse(readFileSync(recipeRunsPath(name), 'utf8'));
    expect(file.history[0].run_id).toBe(data.run_id);
    expect(file.history[0].status).toBe('failed');
    expect(JSON.stringify(file)).not.toContain(SECRET);
  });

  test('an unwritable state directory keeps a successful run successful and says so', async () => {
    recipeToml('ro', TWO_STEPS);
    const blocked = join(dir, 'not-a-directory');
    writeFileSync(blocked, '');
    process.env.SSHEPHERD_STATE_DIR = blocked;
    try {
      const envelope = await executeOp(
        deployOp('run'),
        { alias: 'box', args: { recipe: 'ro' } },
        {
          yes: true,
          auditLogPath: join(dir, 'ro.jsonl'),
          transport: {
            runner: runnerReturning({
              stdout: '__SSHEPHERD_STEP__ 0 begin 1\n__SSHEPHERD_STEP__ 0 ok 2\n',
            }),
          },
        },
      );
      expect(envelope.ok).toBe(true);
      expect((envelope.data as { run_state_error: string }).run_state_error).toContain(
        'run state was not saved (',
      );
    } finally {
      process.env.SSHEPHERD_STATE_DIR = join(dir, 'state');
    }
  });

  test('--detach records a running run that deploy wait can find', async () => {
    recipeToml('det', TWO_STEPS);
    const envelope = await executeOp(
      deployOp('run'),
      { alias: 'box', args: { recipe: 'det', detach: true } },
      {
        yes: true,
        auditLogPath: join(dir, 'det.jsonl'),
        transport: { runner: runnerReturning({}) },
      },
    );
    const data = envelope.data as { run_id: string; detached: boolean; next: string };
    expect(data.detached).toBe(true);
    expect(data.next).toBe(`sshepherd deploy wait --run ${data.run_id}`);
    expect(buildDeployWaitContext({ run: data.run_id })).toEqual({
      alias: 'box',
      args: { run: data.run_id, recipe: 'det' },
    });
  });

  test('a lock held at launch records nothing', async () => {
    recipeToml('held', TWO_STEPS);
    let ran = 0;
    const runner: SshRunner = async (args) => {
      if (!args.includes('--')) {
        return args[0] === '-G' ? SSH_G : { code: 0, stdout: '', stderr: '', timedOut: false };
      }
      ran += 1;
      const command = args[args.length - 1] as string;
      const attempt = /SSHEPHERD_LOCK_([0-9a-f-]{36}) \(held/.exec(command)?.[1];
      return {
        code: 75,
        stdout: '',
        stderr: `SSHEPHERD_LOCK_${attempt} held 0190a0a0-0000-7000-8000-000000000001 5 3600\n`,
        timedOut: false,
      };
    };
    const envelope = await executeOp(
      deployOp('run'),
      { alias: 'box', args: { recipe: 'held', detach: true } },
      { yes: true, auditLogPath: join(dir, 'held.jsonl'), transport: { runner } },
    );
    expect(ran).toBe(1);
    expect(envelope.error?.code).toBe('LOCK_HELD');
    expect(() => readFileSync(recipeRunsPath('held'))).toThrow();
  });
});

describe('deploy wait', () => {
  const RUN = '0190a0a0-0000-7000-8000-00000000000a';
  function seed(): OpContext {
    saveRun(
      'waited',
      {
        run_id: RUN,
        alias: 'box',
        at: '2026-12-01T00:00:00Z',
        status: 'running',
        detached: { attempt: RUN },
        steps: [
          { name: 'snap', kind: 'snapshot-tag', status: 'not_run', def: 'd', image: 'api' },
          { name: 'q', kind: 'sql', status: 'not_run', def: 'e' },
        ],
      },
      [],
    );
    return buildDeployWaitContext({ run: RUN });
  }
  const reply = (waited: string, exitLine: string) =>
    [
      `__WAIT__ ${waited}`,
      '__SSHEPHERD_STEP__ 0 begin 10',
      '__SSHEPHERD_STEP_RESULT__ 0 image_id=sha256:abc tag=app:pre-x ref=app:cur',
      '__SSHEPHERD_STEP__ 0 ok 30',
      '__SSHEPHERD_STEP__ 1 begin 30',
      `__SSHEPHERD_STEP_RESULT__ 1 out=${Buffer.from(SECRET).toString('base64')}`,
      exitLine,
      `__SSHEPHERD_LOG_${RUN}__`,
      'log line',
      `__SSHEPHERD_ERR_${RUN}__`,
      `API_TOKEN=${SECRET}`,
    ].join('\n');

  async function wait(code: number, stdout: string) {
    return executeOp(deployOp('wait'), seed(), {
      auditLogPath: join(dir, 'wait.jsonl'),
      transport: { runner: runnerReturning({ code, stdout }) },
    });
  }

  test('success: final steps, the snapshot recorded, no raw host-step reply', async () => {
    const envelope = await wait(
      0,
      reply('ok 1 5 ended', '__SSHEPHERD_STEP__ 1 ok 90\n__SSHEPHERD_RUN_EXIT__ 0'),
    );
    const data = envelope.data as Record<string, unknown>;
    expect(envelope.ok).toBe(true);
    expect(data.status).toBe('ok');
    expect(data.output).toBe('log line');
    expect(data.results).toEqual([
      {
        index: 0,
        name: 'snap',
        kind: 'snapshot-tag',
        image_id: 'sha256:abc',
        tag: 'app:pre-x',
        ref: 'app:cur',
      },
      { index: 1, name: 'q', kind: 'sql' },
    ]);
    expect(rollbackSnapshots('waited', 'box', RUN)).toMatchObject([
      { image: 'api', ref: 'app:cur', image_id: 'sha256:abc', tag: 'app:pre-x' },
    ]);
  });

  test.each([
    [3, 'timeout 3 9 running', '', 'COMMAND_TIMEOUT', 'running', true],
    [4, 'ok 1 5 ended', '__SSHEPHERD_RUN_EXIT__ 2', 'COMMAND_FAILED', 'failed', false],
    [5, 'ok 1 5 died', '', 'COMMAND_FAILED', 'died', false],
    [6, 'ok 1 5 missing', '', 'COMMAND_FAILED', 'missing', false],
  ])('script exit %i', async (code, waited, exitLine, errorCode, status, retryable) => {
    const envelope = await wait(code, reply(waited, exitLine));
    const data = envelope.data as Record<string, unknown>;
    expect(envelope.error?.code).toBe(errorCode as never);
    expect(envelope.error?.retryable).toBe(retryable);
    expect(data.status).toBe(status);
    expect(data.tail_stderr).toBe('API_TOKEN=***');
    expect(JSON.stringify(envelope)).not.toContain(SECRET);
  });

  test('an unknown run id is refused before any ssh', () => {
    expect(refusal(() => buildDeployWaitContext({ run: 'nope' })).code).toBe('VALIDATION_ERROR');
  });
});

describe('deploy rollback from a snapshot', () => {
  test('checks the tag, moves the reference, recreates, and compares the container image id', () => {
    recipeToml('roll', SNAP_STEPS);
    saveRun('roll', null, [
      {
        run_id: 'r1',
        alias: 'box',
        step: 'snap',
        image: 'api',
        ref: 'app:cur',
        image_id: 'sha256:abc',
        tag: 'app:pre-r1',
        at: '2026-12-01T00:00:00Z',
      },
    ]);
    const command = deployOp('rollback').buildRemote({
      alias: 'box',
      args: { recipe: 'roll' },
    }) as string;
    const order = [
      'rollback-snapshot-image-missing',
      'docker tag ',
      'docker compose up -d --no-deps --force-recreate',
      'rollback-image-mismatch',
    ].map((part) => command.indexOf(part));
    expect(order.every((at) => at >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });
});
