import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import {
  DEPLOY_TIMEOUT_SEC,
  FILES_SYNC_CHUNK_BYTES,
  RECIPE_RUNS_KEEP,
  RECIPE_STAGE_CALL_TIMEOUT_SEC,
} from '../limits.ts';
import {
  arg,
  type ComposePsEntry,
  DEFAULT_LOG_TAIL,
  DEFAULT_TIMEOUT_SEC,
  DRY_RUN_ARG,
  LOG_TIMEOUT_SEC,
  optBool,
  optStr,
  optStrOrNull,
  reqStr,
  shapeComposePsEntry,
} from '../op-args.ts';
import { shellJoin, shq } from '../quote.ts';
import {
  assertPinnedFiles,
  bindRecipe,
  buildMigrateScript,
  buildRollbackCommand,
  buildRunScript,
  type DeployPlan,
  deployStageDir,
  loadRecipe,
  parseFailedStepMarker,
  planRecipe,
  type Recipe,
  recipeNeedsRuntime,
  STEP_RESULT_MARKER,
} from '../recipes.ts';
import { run, type TransportDeps } from '../transport.ts';
import {
  type AuditExtra,
  type ErrorInfo,
  type OpContext,
  OpError,
  type OpSpec,
  type RawResult,
  type RemoteLockHandle,
} from '../types.ts';
import { readStagePiece, syncStageScript } from './files.ts';

// ---------------------------------------------------------------------------
// deploy
// ---------------------------------------------------------------------------

function loadRecipeFromCtx(ctx: OpContext): ReturnType<typeof loadRecipe> {
  return loadRecipe(reqStr(ctx, 'recipe'));
}

/** The recipe with this call's alias and `--param` values filled in; `forRun` when the steps are
 *  about to execute rather than be shown as a plan. */
function boundRecipeFromCtx(ctx: OpContext, forRun: boolean): Recipe {
  return bindRecipe(loadRecipeFromCtx(ctx), ctx.alias, optStrOrNull(ctx, 'param'), forRun);
}

const ALIAS_ARG = arg(
  'alias',
  'flag',
  false,
  'The ssh alias to run on; required when a format-2 recipe names several (hosts = [...] or alias = "*"), and must match the recipe.',
);

const PARAM_ARG = arg(
  'param',
  'flag',
  false,
  'name=value for a format-2 recipe param, repeatable; a list param takes comma-separated items.',
);

/** Attributes a `COMMAND_FAILED` deploy/migrate failure to the step that actually failed,
 *  by recovering the `STEP_FAILURE_MARKER` line `buildRunScript` wraps each step to echo. */
function shapeDeployError(raw: RawResult): Record<string, unknown> | undefined {
  const failedStep = parseFailedStepMarker(raw.stdout);
  return failedStep ? { failed_step: failedStep } : undefined;
}

/** What one runtime step reported on success (`STEP_RESULT_MARKER` lines): a build's `pid` and
 *  `log`, a snapshot's `image_id` and `tag`, an upload's verified `sha256` and `dest`. */
interface StepResult {
  index: number;
  name: string;
  kind: string;
  [field: string]: string | number;
}

interface RuntimeRunResult {
  output: string;
  results: StepResult[];
}

/** Splits the run's stdout into the step results and the rest. `log`/`dest` run to the end of the
 *  line (a path may hold a blank); every other field is one word. */
function readStepResults(
  stdout: string,
  recipe: Recipe,
): { output: string; results: StepResult[] } {
  const results: StepResult[] = [];
  const kept: string[] = [];
  for (const line of stdout.split('\n')) {
    const match = new RegExp(`^${STEP_RESULT_MARKER} (\\d+) (.*)$`).exec(line);
    const step = match ? recipe.steps[Number(match[1])] : undefined;
    if (match === null || step === undefined) {
      kept.push(line);
      continue;
    }
    const result: StepResult = { index: Number(match[1]), name: step.name, kind: step.kind };
    let rest = match[2] as string;
    while (rest.length > 0) {
      const field = /^([a-z0-9_]+)=/.exec(rest);
      if (field === null) {
        break;
      }
      const key = field[1] as string;
      const value =
        key === 'log' || key === 'dest'
          ? rest.slice(field[0].length)
          : (rest.slice(field[0].length).split(' ')[0] as string);
      result[key] = key === 'pid' && /^\d+$/.test(value) ? Number(value) : value;
      rest = rest.slice(field[0].length + value.length).trimStart();
    }
    results.push(result);
  }
  return { output: kept.join('\n').trim(), results };
}

/** `runs/<recipe>.json` beside the audit log's directory (`SSHEPHERD_STATE_DIR`): the image each
 *  `snapshot-tag` step tagged `pre-<run_id>`, newest last, the last `RECIPE_RUNS_KEEP` kept.
 *  `deploy rollback` reads it to find the image a run replaced. */
export function recipeRunsPath(recipe: string): string {
  const dir = process.env.SSHEPHERD_STATE_DIR;
  const root = dir && dir.length > 0 ? dir : join(homedir(), '.local', 'state', 'sshepherd');
  return join(root, 'runs', `${recipe.replace(/[^A-Za-z0-9._-]/g, '_')}.json`);
}

interface RunRecord {
  run_id: string;
  alias: string;
  step: string;
  image: string;
  image_id: string;
  tag: string;
  at: string;
}

function recordSnapshots(recipe: Recipe, runId: string, results: StepResult[]): void {
  const records: RunRecord[] = results
    .filter((result) => result.kind === 'snapshot-tag' && typeof result.tag === 'string')
    .map((result) => {
      const step = recipe.steps[result.index];
      return {
        run_id: runId,
        alias: recipe.alias,
        step: result.name,
        image: step?.kind === 'snapshot-tag' ? step.image : '',
        image_id: String(result.image_id ?? ''),
        tag: String(result.tag),
        at: new Date().toISOString(),
      };
    });
  if (records.length === 0) {
    return;
  }
  const path = recipeRunsPath(recipe.name);
  let runs: RunRecord[] = [];
  try {
    const parsed = JSON.parse(readFileSync(path, 'utf8')) as { runs?: unknown };
    runs = Array.isArray(parsed.runs) ? (parsed.runs as RunRecord[]) : [];
  } catch {
    // no file yet, or one this version cannot read: start the history over
  }
  const kept = [...runs, ...records].slice(-RECIPE_RUNS_KEEP);
  mkdirSync(join(path, '..'), { recursive: true, mode: 0o700 });
  const temp = `${path}.${runId}.tmp`;
  writeFileSync(temp, `${JSON.stringify({ recipe: recipe.name, runs: kept }, null, 2)}\n`, {
    mode: 0o600,
  });
  renameSync(temp, path);
}

function errorFromInfo(error: ErrorInfo, data?: Record<string, unknown>): OpError {
  return new OpError(error.code, error.message, {
    hint: error.hint,
    retryable: error.retryable,
    ...(error.remote_exit === undefined ? {} : { remote_exit: error.remote_exit }),
    ...(error.stderr_tail === undefined ? {} : { stderr_tail: error.stderr_tail }),
    ...(data === undefined ? {} : { data }),
  });
}

/** Every `upload` / `image-load` source staged into `/tmp/sshepherd-deploy-<run_id>/<step index>`,
 *  base64 in calls of `FILES_SYNC_CHUNK_BYTES` raw bytes (the `files sync` staging shape), before
 *  the lock is taken; the script checks each staged file's sha256 under the lock. */
async function stageSources(
  recipe: Recipe,
  stage: string,
  alias: string,
  transport: TransportDeps | undefined,
): Promise<boolean> {
  let first = true;
  for (const [index, step] of recipe.steps.entries()) {
    if (step.kind !== 'upload' && step.kind !== 'image-load') {
      continue;
    }
    let offset = 0;
    do {
      const piece = readStagePiece(step.source.abs, offset, FILES_SYNC_CHUNK_BYTES);
      const script = syncStageScript(stage, first, [[String(index), piece]]);
      const result = await run(alias, script, RECIPE_STAGE_CALL_TIMEOUT_SEC, transport);
      if (result.error !== null) {
        throw errorFromInfo({
          ...result.error,
          message: `deploy run: staging step '${step.name}' (${step.source.path}) failed: ${result.error.message}`,
        });
      }
      first = false;
      offset += piece.length;
    } while (offset < step.source.size_bytes);
  }
  return !first;
}

/** `deploy run` for a recipe holding a runtime step: sources staged, then the whole script under
 *  the alias's remote lock with this run's id in it, then each step's result read back and every
 *  `snapshot-tag` recorded in the runs file (also when a later step failed: the tag exists). */
async function runRuntimeRecipe(
  recipe: Recipe,
  ctx: OpContext,
  sshConfigPath: string,
  transportDeps: TransportDeps | undefined,
  lock: RemoteLockHandle | undefined,
): Promise<RuntimeRunResult> {
  if (lock === undefined) {
    throw new Error('deploy run: a runtime recipe runs only under the remote lock executeOp takes');
  }
  const transport = transportDeps && { ...transportDeps, sshConfigPath };
  const stage = deployStageDir(lock.runId);
  let staged = false;
  let scriptRan = false;
  try {
    assertPinnedFiles(recipe);
    staged = await stageSources(recipe, stage, ctx.alias, transport);
    assertPinnedFiles(recipe);
    const result = await run(
      ctx.alias,
      lock.wrap(
        buildRunScript(recipe.steps, recipe.workdir, { runId: lock.runId, stage }),
        DEPLOY_TIMEOUT_SEC,
      ),
      DEPLOY_TIMEOUT_SEC,
      transport,
      { stdoutCap: 'drain-tail' },
    );
    const settled = lock.settle(result.raw.commandStderr);
    if (settled.held !== null) {
      throw errorFromInfo(settled.held, settled.held.data);
    }
    scriptRan = true;
    const { output, results } = readStepResults(result.raw.stdout, recipe);
    recordSnapshots(recipe, lock.runId, results);
    if (result.error !== null) {
      const failedStep = parseFailedStepMarker(result.raw.stdout);
      throw errorFromInfo(result.error, {
        ...(failedStep === undefined ? {} : { failed_step: failedStep }),
        results,
      });
    }
    return { output, results };
  } finally {
    if (staged && !scriptRan) {
      await run(
        ctx.alias,
        shellJoin(['rm', '-rf', '--', stage]),
        RECIPE_STAGE_CALL_TIMEOUT_SEC,
        transport,
      );
    }
  }
}

/** The sha256 of every file a recipe sends, by step name: a `script` file, an `upload` or
 *  `image-load` source. Never the contents; an unreadable recipe adds nothing to the row. */
function stepFileHashes(ctx: OpContext): AuditExtra | undefined {
  let recipe: Recipe;
  try {
    recipe = boundRecipeFromCtx(ctx, !optBool(ctx, 'dry-run', false));
  } catch {
    return undefined;
  }
  const stepSha256: Record<string, string> = {};
  for (const step of recipe.steps) {
    const file =
      step.kind === 'upload' || step.kind === 'image-load'
        ? step.source
        : step.kind === 'shell' || step.kind === 'migrate'
          ? step.script
          : undefined;
    if (file !== undefined) {
      stepSha256[step.name] = file.sha256;
    }
  }
  return Object.keys(stepSha256).length === 0 ? undefined : { stepSha256 };
}

const deployRun: OpSpec<DeployPlan | { output: string } | RuntimeRunResult> = {
  group: 'deploy',
  name: 'run',
  summary: 'Execute (or --dry-run plan) a deploy recipe in resolved dependency order.',
  args: [
    arg('recipe', 'positional', true, 'Recipe name.'),
    arg(
      'dry-run',
      'flag',
      false,
      'Print the resolved plan; execute nothing, no confirmation needed.',
    ),
    ALIAS_ARG,
    PARAM_ARG,
  ],
  mutating: true,
  exposes: 'content',
  timeoutSec: DEPLOY_TIMEOUT_SEC,
  truncateKeeps: 'tail',
  maskEnvBlocks: true,
  output: 'raw',
  buildRemote: (ctx) => {
    if (optBool(ctx, 'dry-run', false)) {
      return null;
    }
    const recipe = boundRecipeFromCtx(ctx, true);
    if (recipeNeedsRuntime(recipe.steps)) {
      return null;
    }
    assertPinnedFiles(recipe);
    return buildRunScript(recipe.steps, recipe.workdir);
  },
  shape: (parsed) => ({ output: (parsed as string).trim() }),
  shapeError: shapeDeployError,
  runLocal: (ctx, sshConfigPath, transport, lock) =>
    optBool(ctx, 'dry-run', false)
      ? planRecipe(boundRecipeFromCtx(ctx, false))
      : runRuntimeRecipe(boundRecipeFromCtx(ctx, true), ctx, sshConfigPath, transport, lock),
  ownDryRun: true,
  auditFields: (ctx) => stepFileHashes(ctx),
  plan: (ctx) => {
    const recipe = boundRecipeFromCtx(ctx, false);
    return {
      remote_command: buildRunScript(recipe.steps, recipe.workdir),
      undo: recipe.rollback
        ? `sshepherd deploy rollback ${recipe.name} --yes runs the recipe's [rollback] block.`
        : `The recipe declares no [rollback] block, so sshepherd has no undo for it; redeploy the previous version with its own recipe.`,
    };
  },
};

const deployStatus: OpSpec<ComposePsEntry[]> = {
  group: 'deploy',
  name: 'status',
  summary: 'docker compose ps for the recipe workdir — live image tag/health per service.',
  args: [arg('recipe', 'positional', true, 'Recipe name.'), ALIAS_ARG],
  mutating: false,
  exposes: 'metadata',
  timeoutSec: DEFAULT_TIMEOUT_SEC,
  output: 'ndjson',
  buildRemote: (ctx) => {
    const recipe = loadRecipeFromCtx(ctx);
    return shellJoin(['sh', '-c', `cd ${shq(recipe.workdir)} && docker compose ps --format json`]);
  },
  shape: (parsed) =>
    (parsed as unknown[])
      .map(shapeComposePsEntry)
      .filter((entry): entry is ComposePsEntry => entry !== null),
};

const deployRollback: OpSpec<{ output: string }> = {
  group: 'deploy',
  name: 'rollback',
  summary: 'Roll back using the recipe [rollback] block — refuses when the recipe declares none.',
  args: [arg('recipe', 'positional', true, 'Recipe name.'), DRY_RUN_ARG, ALIAS_ARG],
  mutating: true,
  exposes: 'content',
  timeoutSec: DEPLOY_TIMEOUT_SEC,
  truncateKeeps: 'tail',
  maskEnvBlocks: true,
  output: 'raw',
  buildRemote: (ctx) => buildRollbackCommand(loadRecipeFromCtx(ctx)),
  shape: (parsed) => ({ output: (parsed as string).trim() }),
  plan: (ctx) => ({
    remote_command: buildRollbackCommand(loadRecipeFromCtx(ctx)),
    undo: `sshepherd deploy run ${reqStr(ctx, 'recipe')} --yes deploys the recipe forward again.`,
  }),
};

const deployLogs: OpSpec<{ output: string }> = {
  group: 'deploy',
  name: 'logs',
  summary: 'docker compose logs (tail) for the recipe workdir.',
  args: [
    arg('recipe', 'positional', true, 'Recipe name.'),
    arg('tail', 'flag', false, `Number of lines (default ${DEFAULT_LOG_TAIL}).`),
    ALIAS_ARG,
  ],
  mutating: false,
  exposes: 'content',
  timeoutSec: LOG_TIMEOUT_SEC,
  truncateKeeps: 'tail',
  output: 'raw',
  buildRemote: (ctx) => {
    const recipe = loadRecipeFromCtx(ctx);
    const tail = optStr(ctx, 'tail', String(DEFAULT_LOG_TAIL));
    return shellJoin([
      'sh',
      '-c',
      `cd ${shq(recipe.workdir)} && docker compose logs --tail=${shq(tail)} --timestamps`,
    ]);
  },
  shape: (parsed) => ({ output: parsed as string }),
};

const deployMigrate: OpSpec<{ output: string }> = {
  group: 'deploy',
  name: 'migrate',
  summary: 'Run only the migrate-kind steps of a recipe, in resolved order.',
  args: [arg('recipe', 'positional', true, 'Recipe name.'), DRY_RUN_ARG, ALIAS_ARG, PARAM_ARG],
  mutating: true,
  exposes: 'content',
  timeoutSec: DEPLOY_TIMEOUT_SEC,
  truncateKeeps: 'tail',
  maskEnvBlocks: true,
  output: 'raw',
  buildRemote: (ctx) => {
    const recipe = boundRecipeFromCtx(ctx, true);
    assertPinnedFiles(recipe);
    return buildMigrateScript(recipe.steps, recipe.workdir);
  },
  plan: (ctx) => {
    const recipe = boundRecipeFromCtx(ctx, false);
    return {
      remote_command: buildMigrateScript(recipe.steps, recipe.workdir),
      undo: "sshepherd never reverses a migration; the application's own down migration (or a db backup taken first with sshepherd db backup) is the way back.",
    };
  },
  shape: (parsed) => ({ output: (parsed as string).trim() }),
  shapeError: shapeDeployError,
  auditFields: (ctx) => stepFileHashes(ctx),
};

export const deployOps = [
  deployRun,
  deployStatus,
  deployRollback,
  deployLogs,
  deployMigrate,
] as OpSpec[];
