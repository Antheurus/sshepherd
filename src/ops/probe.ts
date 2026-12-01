import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { configDir } from '../config-dir.ts';
import { PROBE_MAX_WARNINGS, PROBE_TIMEOUT_SEC } from '../limits.ts';
import { arg, optStrOrNull, reqStr } from '../op-args.ts';
import { type GuardReport, guardShell } from '../probe-guard.ts';
import {
  assertPinnedFiles,
  bindRecipe,
  buildRunScript,
  loadRecipe,
  PATH_REFUSED_MARKER,
  PLAN_RUN,
  parseFailedStepMarker,
  type Recipe,
  type RecipeStep,
  resolveRecipeAlias,
} from '../recipes.ts';
import { didYouMean } from '../suggest.ts';
import { parseTomlFile } from '../toml-parse.ts';
import {
  type EnvelopeWarning,
  type OpContext,
  OpError,
  type OpSpec,
  type RawResult,
} from '../types.ts';

const PROBE_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

/** Probes are read from this one directory and never from the working directory: a probe runs
 *  without `--yes`, so a file that came with a cloned repository must not be one. */
export function defaultProbesDir(): string {
  const override = process.env.SSHEPHERD_PROBES_DIR;
  return override && override.length > 0 ? override : join(configDir(), 'probes');
}

export function probePath(name: string): string {
  const dir = defaultProbesDir();
  const path = join(dir, `${name}.toml`);
  if (PROBE_NAME.test(name) && existsSync(path)) {
    return path;
  }
  let names: string[] = [];
  try {
    names = readdirSync(dir)
      .filter((file) => file.endsWith('.toml'))
      .map((file) => file.slice(0, -'.toml'.length));
  } catch {
    // no probes directory: nothing to suggest
  }
  throw new OpError('VALIDATION_ERROR', `probe '${name}' not found`, {
    hint: 'A probe is a recipe-format file at ~/.config/sshepherd/probes/<name>.toml (SSHEPHERD_PROBES_DIR overrides the directory).',
    did_you_mean: didYouMean(name, names),
  });
}

/** The probe file parsed on its own first, so a TOML mistake names the probe file and not a recipe
 *  path. */
function readProbeToml(name: string, path: string): Record<string, unknown> {
  return parseTomlFile(
    readFileSync(path, 'utf8'),
    `probe '${name}'`,
    'Fix the line the message names in the probe file (~/.config/sshepherd/probes/<name>.toml, or SSHEPHERD_PROBES_DIR).',
  );
}

/** The `[[step]]` tables as written, by name: the loader fills defaults (`mutates = true` on a
 *  shell step), so what the author actually declared is only here. */
export function rawStepTables(
  parsed: Record<string, unknown>,
): Map<string, Record<string, unknown>> {
  const steps = Array.isArray(parsed.step) ? parsed.step : [];
  const tables = new Map<string, Record<string, unknown>>();
  for (const step of steps) {
    if (typeof step === 'object' && step !== null) {
      const table = step as Record<string, unknown>;
      tables.set(String(table.name ?? ''), table);
    }
  }
  return tables;
}

const NOTHING: GuardReport = { writes: [], unverified: [] };

/** What one step does to the host, by its kind; shell text is read by the guard. */
export function guardStep(step: RecipeStep): GuardReport {
  switch (step.kind) {
    case 'shell':
      return guardShell(step.run);
    case 'compose':
      return guardShell(`docker compose ${step.run}`);
    case 'healthcheck':
    case 'http-probe':
    case 'wait':
    case 'wait-until':
    case 'env-check':
      return NOTHING;
    case 'sql':
      return step.mode === 'write'
        ? { writes: ['is a sql step with mode = "write"'], unverified: [] }
        : NOTHING;
    case 'http':
      return step.method === 'POST'
        ? { writes: ['is an http step that POSTs'], unverified: [] }
        : NOTHING;
    case 'migrate':
    case 'upload':
    case 'image-load':
    case 'snapshot-tag':
    case 'recreate':
    case 'build':
      return { writes: [`is a ${step.kind} step, which changes the host`], unverified: [] };
    default: {
      const exhaustiveCheck: never = step;
      throw new Error(`unhandled step kind: ${JSON.stringify(exhaustiveCheck)}`);
    }
  }
}

/** Step kinds whose script only `deploy run` can build today. */
const NOT_IN_PROBES = new Set<RecipeStep['kind']>(['sql', 'http', 'wait-until', 'env-check']);

interface ProbeCheck {
  recipe: Recipe;
  unverified: Array<{ step: string; reason: string }>;
}

/** Loads, binds and judges a probe for one call. Throws `PROBE_NOT_READ_ONLY` before anything is
 *  built for the host when a step holds a command sshepherd knows writes. */
function checkProbe(ctx: OpContext): ProbeCheck {
  const name = reqStr(ctx, 'probe');
  return checkReadOnly(name, probePath(name), ctx.alias, optStrOrNull(ctx, 'param'));
}

/** The probe rules applied to any recipe-format file. */
export function checkReadOnly(
  name: string,
  path: string,
  alias: string,
  param: string | null,
): ProbeCheck {
  const declared = rawStepTables(readProbeToml(name, path));
  const recipe = bindRecipe(loadRecipe(name, path), alias, param, true);
  const writes: string[] = [];
  const unverified: ProbeCheck['unverified'] = [];
  for (const step of recipe.steps) {
    const report = guardStep(step);
    if (step.kind === 'shell' && declared.get(step.name)?.mutates === true) {
      writes.push(`step '${step.name}' is declared mutates = true`);
    }
    writes.push(...report.writes.map((reason) => `step '${step.name}' ${reason}`));
    if (report.unverified.length > 0) {
      unverified.push({ step: step.name, reason: report.unverified.join(', ') });
    }
  }
  if (writes.length > 0) {
    throw new OpError('PROBE_NOT_READ_ONLY', `probe '${name}': ${writes.join('; ')}`, {
      hint: 'A probe only reads. Take the writing command out, or keep the file as a deploy recipe and run it with deploy run --yes.',
    });
  }
  const unsupported = recipe.steps.find((step) => NOT_IN_PROBES.has(step.kind));
  if (unsupported !== undefined) {
    throw new OpError(
      'VALIDATION_ERROR',
      `probe '${name}' step '${unsupported.name}': a probe cannot run a ${unsupported.kind} step`,
      {
        hint: 'Use shell, compose, healthcheck, http-probe or wait steps; sql, http, wait-until and env-check run in deploy recipes.',
      },
    );
  }
  assertPinnedFiles(recipe);
  return { recipe, unverified };
}

function probeWarnings(ctx: OpContext): EnvelopeWarning[] {
  const { unverified } = checkProbe(ctx);
  const shown = unverified.slice(0, PROBE_MAX_WARNINGS);
  const more = unverified.length - shown.length;
  return shown.map(({ step, reason }, index) => ({
    code: 'PROBE_READONLY_UNVERIFIED',
    message:
      more > 0 && index === shown.length - 1
        ? `sshepherd cannot confirm this step only reads (and ${more} more step(s) like it)`
        : 'sshepherd cannot confirm this step only reads',
    hint: 'It ran without --yes. Read the step; if it changes something, move it to a deploy recipe.',
    step,
    reason,
  }));
}

/** The `OpContext` of one probe call: the alias from the probe header or `--alias`. */
export function buildProbeOpContext(
  name: string,
  args: Record<string, string | boolean>,
): OpContext {
  const path = probePath(name);
  readProbeToml(name, path);
  const recipe = loadRecipe(name, path);
  return {
    alias: resolveRecipeAlias(recipe, typeof args.alias === 'string' ? args.alias : undefined),
    args: { ...args, probe: name },
  };
}

function shapeProbeError(raw: RawResult): Record<string, unknown> | undefined {
  const refused = new RegExp(`^${PATH_REFUSED_MARKER} (\\S+) (.*)$`, 'm').exec(raw.stdout);
  if (refused !== null) {
    return { path_refused: { param: refused[1], reason: refused[2] } };
  }
  const failedStep = parseFailedStepMarker(raw.stdout);
  return failedStep ? { failed_step: failedStep } : undefined;
}

const probeRun: OpSpec<{ probe: string; output: string }> = {
  group: 'probe',
  name: 'run',
  summary: 'Run a read-only probe from probes/<name>.toml; no --yes, known writers refused.',
  args: [
    arg('probe', 'positional', true, 'Probe name: ~/.config/sshepherd/probes/<name>.toml.'),
    arg(
      'alias',
      'flag',
      false,
      'The ssh alias to run on; required when the probe names several, and must match it.',
    ),
    arg('param', 'flag', false, 'name=value for a format-2 probe param, repeatable.'),
  ],
  mutating: false,
  exposes: 'content',
  maskEnvBlocks: true,
  timeoutSec: PROBE_TIMEOUT_SEC,
  truncateKeeps: 'tail',
  output: 'raw',
  buildRemote: (ctx) => {
    const { recipe } = checkProbe(ctx);
    return buildRunScript(recipe.steps, recipe.workdir, PLAN_RUN, recipe.pathChecks);
  },
  shape: (parsed, ctx) => ({ probe: reqStr(ctx, 'probe'), output: String(parsed).trim() }),
  shapeError: shapeProbeError,
  warnings: probeWarnings,
};

export const probeOps: OpSpec[] = [probeRun as OpSpec];
