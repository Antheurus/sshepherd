import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildRunScript, type RecipeStep } from '../recipes.ts';
import { pendingSteps, reportSteps, stripStepMarkers } from '../runs.ts';

const dir = mkdtempSync(join(tmpdir(), 'sshepherd-audit16-'));

beforeAll(() => {
  for (const variant of ['up', 'down']) {
    mkdirSync(join(dir, variant, 'bin'), { recursive: true });
    const healthy = variant === 'up';
    writeFileSync(
      join(dir, variant, 'bin', 'docker'),
      `#!/bin/sh\necho ${healthy ? 'healthy' : 'unhealthy'}\n`,
    );
    writeFileSync(join(dir, variant, 'bin', 'curl'), `#!/bin/sh\necho ${healthy ? 200 : 503}\n`);
    chmodSync(join(dir, variant, 'bin', 'docker'), 0o755);
    chmodSync(join(dir, variant, 'bin', 'curl'), 0o755);
  }
});
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

const marker = join(dir, 'after-ran');

function after(): RecipeStep {
  return {
    kind: 'shell',
    name: 'after',
    run: `touch ${marker}; echo AFTER-RAN`,
    mutates: true,
  } as RecipeStep;
}

const probes: Array<[string, RecipeStep]> = [
  ['healthcheck', { kind: 'healthcheck', name: 'p', target: 'app', timeout: '2s' } as RecipeStep],
  [
    'http-probe',
    {
      kind: 'http-probe',
      name: 'p',
      url: 'http://127.0.0.1/',
      expect_status: 200,
      retries: 1,
      interval: 0,
    } as RecipeStep,
  ],
];

function drive(steps: RecipeStep[], track: boolean, health: 'up' | 'down') {
  rmSync(marker, { force: true });
  const script = buildRunScript(steps, dir, undefined, [], { track });
  const result = Bun.spawnSync(['sh', '-c', script], {
    env: { ...process.env, PATH: `${join(dir, health, 'bin')}:${process.env.PATH}` },
    timeout: 20_000,
  });
  const stdout = result.stdout.toString();
  const pending = pendingSteps(steps, { runId: null, skip: new Set(), prior: null });
  return {
    exit: result.exitCode,
    stdout,
    report: reportSteps(stdout, pending),
    ranAfter: existsSync(marker),
  };
}

describe('audit-16: a probe step in the middle of a recipe', () => {
  for (const track of [true, false]) {
    test.each(
      probes,
    )(`a successful %s lets the next mutating step run (track=${track})`, (_kind, probe) => {
      const run = drive([probe, after()], track, 'up');
      expect(run.exit).toBe(0);
      expect(run.ranAfter).toBe(true);
      expect(stripStepMarkers(run.stdout)).toContain('AFTER-RAN');
    });

    test.each(
      probes,
    )(`a failing %s stops the run before the next step (track=${track})`, (_kind, probe) => {
      const run = drive([probe, after()], track, 'down');
      expect(run.exit).not.toBe(0);
      expect(run.ranAfter).toBe(false);
      expect(run.stdout).toContain(`__SSHEPHERD_STEP_FAILED__ 0 ${probe.kind} p`);
      if (track) {
        expect(run.report?.map((step) => step.status)).toEqual(['failed', 'not_run']);
      }
    });
  }
});
