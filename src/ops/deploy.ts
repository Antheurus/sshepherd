import { DEPLOY_TIMEOUT_SEC } from '../limits.ts';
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
  bindRecipe,
  buildMigrateScript,
  buildRollbackCommand,
  buildRunScript,
  type DeployPlan,
  loadRecipe,
  parseFailedStepMarker,
  planRecipe,
  type Recipe,
} from '../recipes.ts';
import type { OpContext, OpSpec, RawResult } from '../types.ts';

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

const deployRun: OpSpec<DeployPlan | { output: string }> = {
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
    return buildRunScript(recipe.steps, recipe.workdir);
  },
  shape: (parsed) => ({ output: (parsed as string).trim() }),
  shapeError: shapeDeployError,
  runLocal: (ctx) => planRecipe(boundRecipeFromCtx(ctx, false)),
  ownDryRun: true,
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
};

export const deployOps = [
  deployRun,
  deployStatus,
  deployRollback,
  deployLogs,
  deployMigrate,
] as OpSpec[];
