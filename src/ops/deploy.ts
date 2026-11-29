import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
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
  BUILD_EXIT_MARKER,
  bindRecipe,
  buildMigrateScript,
  buildRollbackCommand,
  buildRunScript,
  type DeployPlan,
  deployStageDir,
  type EnvCheckStep,
  type HostStep,
  type HttpStep,
  isHostStep,
  loadRecipe,
  PATH_REFUSED_MARKER,
  PLAN_RUN,
  parseFailedStepMarker,
  planRecipe,
  type Recipe,
  type RecipeStep,
  type RunInfo,
  recipeNeedsRuntime,
  runStateDir,
  type SqlStep,
  STEP_RESULT_MARKER,
  type WaitUntilStep,
} from '../recipes.ts';
import { buildDbOpContext } from '../targets.ts';
import { run, type TransportDeps } from '../transport.ts';
import {
  type AuditExtra,
  type ErrorInfo,
  type OpContext,
  OpError,
  type OpSpec,
  Premasked,
  type RawResult,
  type RemoteLockHandle,
} from '../types.ts';
import { dbOps } from './db.ts';
import { DOTENV_AWK } from './env.ts';
import { readStagePiece, syncStageScript } from './files.ts';
import { httpScript, shapeHttp } from './http.ts';
import { checkFunction, parseCondition, waitLoopScript } from './wait.ts';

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
  const refused = new RegExp(`^${PATH_REFUSED_MARKER} (\\S+) (.*)$`, 'm').exec(raw.stdout);
  if (refused !== null) {
    return { path_refused: { param: refused[1], reason: refused[2] } };
  }
  return failedStep ? { failed_step: failedStep } : undefined;
}

/** What one runtime step reported on success (`STEP_RESULT_MARKER` lines): a build's `pid` and
 *  `log`, a snapshot's `image_id` and `tag`, an upload's verified `sha256` and `dest`; a host
 *  executor step's shaped result (`resolveHostSteps`). */
interface StepResult {
  index: number;
  name: string;
  kind: string;
  [field: string]: unknown;
}

/** Turns a host executor step's raw result fields into what the step reports. */
type ResultShaper = (fields: StepResult) => Record<string, unknown>;

interface ResolvedRecipe {
  recipe: Recipe;
  shapers: Map<number, ResultShaper>;
}

function hostOp(ops: OpSpec[], name: string): OpSpec {
  const op = ops.find((candidate) => candidate.name === name);
  if (op === undefined) {
    throw new Error(`deploy: no ${name} op to run a recipe step through`);
  }
  return op;
}

/** The executor's output, base64 in one word of the result line, so a multi-line reply (rows,
 *  a response body) survives `readStepResults`. */
function outLine(index: number): string {
  return `echo "${STEP_RESULT_MARKER} ${index} out=$(printf '%s' "$o" | base64 | tr -d '\\n')"`;
}

function decodedOut(fields: StepResult): string {
  return typeof fields.out === 'string' ? Buffer.from(fields.out, 'base64').toString('utf8') : '';
}

function unwrap(shaped: unknown): Record<string, unknown> {
  const data = shaped instanceof Premasked ? shaped.data : shaped;
  return typeof data === 'object' && data !== null ? (data as Record<string, unknown>) : {};
}

function stepError(recipe: Recipe, step: HostStep, message: string): OpError {
  return new OpError('VALIDATION_ERROR', `recipe '${recipe.name}' step '${step.name}': ${message}`);
}

/** `sql`: the pg target's own `db query` (read) or `db exec` (write) command, as those ops build
 *  it from targets.toml, so the read-only transaction, row cap, timeouts and column masking, or
 *  the write login, transaction and statement guards, are theirs. */
function sqlStep(
  recipe: Recipe,
  step: SqlStep,
  index: number,
): { lines: string[]; shape: ResultShaper } {
  const timeout = String(step.timeout);
  if (step.mode === 'read') {
    const ctx = buildDbOpContext(step.target, {
      sql: step.query,
      'max-rows': String(step.max_rows),
      timeout,
    });
    if (ctx.alias !== recipe.alias) {
      throw stepError(
        recipe,
        step,
        `pg-target '${step.target}' is on alias '${ctx.alias}', not the run's alias '${recipe.alias}'`,
      );
    }
    const query = hostOp(dbOps, 'query');
    return {
      lines: [`o=$(${query.buildRemote(ctx)}) || exit 1`, outLine(index)],
      shape: (fields) => {
        const text = decodedOut(fields).trim();
        return unwrap(query.shape(text === '' ? null : JSON.parse(text), ctx));
      },
    };
  }
  const exec = hostOp(dbOps, 'exec');
  let temp: string | null = null;
  let path = step.file?.abs;
  if (path === undefined) {
    temp = mkdtempSync(join(tmpdir(), 'sshepherd-sql-'));
    path = join(temp, 'step.sql');
    writeFileSync(path, step.query, { mode: 0o600 });
  }
  const ctx = buildDbOpContext(step.target, { file: path, timeout });
  try {
    if (ctx.alias !== recipe.alias) {
      throw stepError(
        recipe,
        step,
        `pg-target '${step.target}' is on alias '${ctx.alias}', not the run's alias '${recipe.alias}'`,
      );
    }
    const command = exec.buildRemote(ctx);
    const parse = (exec.output as { parse: (stdout: string) => unknown }).parse;
    return {
      lines: [`o=$(${command}) || exit 1`, outLine(index)],
      shape: (fields) => {
        const data = unwrap(exec.shape(parse(decodedOut(fields)), ctx));
        const statements = Array.isArray(data.statements)
          ? (data.statements as Array<{ row_count: number | null }>)
          : [];
        return {
          committed: data.committed,
          row_count: statements.reduce((sum, statement) => sum + (statement.row_count ?? 0), 0),
          statements: data.statements,
          tables: data.tables,
          sql_sha256: data.sql_sha256,
        };
      },
    };
  } finally {
    if (temp !== null) {
      rmSync(temp, { recursive: true, force: true });
    }
  }
}

/** Follows `extract`'s dot path into the parsed body; null when the body is not JSON or the path
 *  leads nowhere. */
function extractPath(body: unknown, path: string): unknown {
  if (typeof body !== 'string') {
    return null;
  }
  let value: unknown;
  try {
    value = JSON.parse(body);
  } catch {
    return null;
  }
  for (const key of path.split('.')) {
    if (typeof value !== 'object' || value === null || !Object.hasOwn(value, key)) {
      return null;
    }
    value = (value as Record<string, unknown>)[key];
  }
  return value ?? null;
}

/** `http`: the `http get` / `http send` script itself (localhost or allowlisted URL, the `.env`
 *  value read into a header on the host and masked out of the body, header names only), with a
 *  cookie jar for this step under the run's directory, removed when the step ends. curl reads the
 *  jar's settings from `$CURL_HOME/.curlrc`, so the http executor stays as it is. */
function httpStep(
  recipe: Recipe,
  step: HttpStep,
  index: number,
  run: RunInfo,
): { lines: string[]; shape: ResultShaper } {
  const root = recipe.workdir.replace(/\/+$/, '');
  const header = step.header;
  const args: Record<string, string> = {
    url: step.url,
    ...(header === null
      ? {}
      : {
          auth: `env:${header.key}@file=${root}/.env`,
          ...(header.prefix === '' ? { 'auth-header': header.name } : {}),
        }),
    ...(step.json === null ? {} : { json: step.json }),
  };
  const ctx: OpContext = { alias: recipe.alias, args };
  const script = httpScript(ctx, step.method);
  const label = step.method === 'GET' ? 'http get' : 'http send';
  return {
    lines: [
      `j=${runStateDir(run.runId)}/step-${index}.http`,
      'mkdir -p -- "$j" || exit 1',
      `printf 'cookie = "%s/jar"\\ncookie-jar = "%s/jar"\\n' "$j" "$j" > "$j/.curlrc" || exit 1`,
      ...(step.method === 'HEAD' ? [`echo head >> "$j/.curlrc"`] : []),
      `o=$(CURL_HOME="$j" ${script}); rc=$?`,
      'rm -rf -- "$j"',
      outLine(index),
      '[ "$rc" = 0 ] || exit 1',
      'set -- $(printf \'%s\\n\' "$o" | head -n 1)',
      `[ "$1" = __HTTP__ ] && [ "$2" = ${step.expect} ] || { echo http-unexpected-status >&2; exit 1; }`,
    ],
    shape: (fields) => {
      let data: Record<string, unknown>;
      try {
        data = unwrap(shapeHttp(decodedOut(fields), ctx, label));
      } catch (err) {
        return { error: err instanceof Error ? err.message : String(err) };
      }
      return {
        status: data.status,
        expect: step.expect,
        ms: data.ms,
        headers_names: data.headers_names,
        body_bytes: data.body_bytes,
        ...(step.extract === null ? {} : { extract: extractPath(data.body, step.extract) }),
      };
    },
  };
}

const WAIT_RESULT = /^__WAIT__ (\S+) (\d+) (\d+) (\S*)$/m;

/** `wait-until`: the `wait for` polling loop, around its own `url:` / `port-open:` check, or a
 *  check for a file under the workdir, or for a `build` step's log to end with its exit marker
 *  (a non-zero build fails the step at once). */
function waitUntilStep(
  recipe: Recipe,
  step: WaitUntilStep,
  index: number,
  run: RunInfo,
): { lines: string[]; shape: ResultShaper } {
  const root = recipe.workdir.replace(/\/+$/, '');
  let check: string[];
  if (step.until.startsWith('file:')) {
    check = [
      `f=${shq(`${root}/${step.until.slice('file:'.length)}`)}`,
      'check() {',
      '  if [ -e "$f" ]; then st=present; return 0; fi',
      '  st=absent; return 1',
      '}',
    ];
  } else if (step.until.startsWith('build:')) {
    const name = step.until.slice('build:'.length);
    const at = recipe.steps.findIndex((candidate) => candidate.name === name);
    if (at < 0 || at >= index || recipe.steps[at]?.kind !== 'build') {
      throw stepError(recipe, step, `until build:${name} names no build step that runs before it`);
    }
    check = [
      `l=${runStateDir(run.runId)}/step-${at}.build.log`,
      'check() {',
      '  [ -f "$l" ] || { st=no-log; return 1; }',
      '  x=$(tail -n 1 "$l")',
      `  case "$x" in "${BUILD_EXIT_MARKER} "*) ;; *) st=building; return 1 ;; esac`,
      `  st=exit-\${x#"${BUILD_EXIT_MARKER} "}`,
      '  [ "$st" = exit-0 ] && return 0',
      `  printf '__WAIT__ failed %s %s %s\\n' "$n" "$(($(now_ms) - start))" "$st"; exit 5`,
      '}',
    ];
  } else {
    check = checkFunction(parseCondition(step.until));
  }
  const loop = waitLoopScript(check, null, step.timeout * 1000, step.interval);
  return {
    lines: [`o=$(${loop}); rc=$?`, outLine(index), '[ "$rc" = 0 ] || exit 1'],
    shape: (fields) => {
      const [, outcome, attempts, elapsed, state] = WAIT_RESULT.exec(decodedOut(fields)) ?? [];
      return {
        until: step.until,
        met: outcome === 'ok',
        attempts: Number(attempts ?? 0),
        elapsed_ms: Number(elapsed ?? 0),
        last_state: outcome === undefined ? 'no-result' : (state ?? ''),
      };
    },
  };
}

/** `env-check`: the env file's keys read on the host by `env keys`' own dotenv reader, which
 *  prints names, set/empty and a length bucket and never a value; only missing or empty names
 *  come back. */
function envCheckStep(
  recipe: Recipe,
  step: EnvCheckStep,
  index: number,
): { lines: string[]; shape: ResultShaper } {
  const result = `${STEP_RESULT_MARKER} ${index}`;
  return {
    lines: [
      `cd ${shq(recipe.workdir)} || exit 1`,
      `f=${shq(step.file)}`,
      `[ -f "$f" ] || { echo "${result} missing_file=1"; exit 1; }`,
      `k=$(awk ${shq(DOTENV_AWK)} "$f") || exit 1`,
      'm=',
      `for n in ${step.required.map(shq).join(' ')}; do`,
      `  printf '%s\\n' "$k" | awk -F '\\t' -v n="$n" '$1 == n { s = $2 } END { exit s != "set" }' || m="$m,$n"`,
      'done',
      `echo "${result} missing=\${m#,}"`,
      '[ -z "$m" ]',
    ],
    shape: (fields) => ({
      file: step.file,
      required: step.required,
      missing:
        fields.missing_file === '1'
          ? step.required
          : String(fields.missing ?? '')
              .split(',')
              .filter((key) => key.length > 0),
      ...(fields.missing_file === '1' ? { file_missing: true } : {}),
    }),
  };
}

/** Every `sql`, `http`, `wait-until` and `env-check` step given its shell (`remote`) for this run,
 *  with the function that shapes what it reports. Validation the executors do (the pg target, the
 *  URL, the auth file's allowlist entry, the SQL guards) fails here, before anything is sent. */
function resolveHostSteps(recipe: Recipe, run: RunInfo): ResolvedRecipe {
  const shapers = new Map<number, ResultShaper>();
  const steps = recipe.steps.map((step, index): RecipeStep => {
    if (!isHostStep(step)) {
      return step;
    }
    const built =
      step.kind === 'sql'
        ? sqlStep(recipe, step, index)
        : step.kind === 'http'
          ? httpStep(recipe, step, index, run)
          : step.kind === 'wait-until'
            ? waitUntilStep(recipe, step, index, run)
            : envCheckStep(recipe, step, index);
    shapers.set(index, built.shape);
    return { ...step, remote: built.lines.join('\n') };
  });
  return { recipe: { ...recipe, steps }, shapers };
}

function shapeHostResults(results: StepResult[], shapers: Map<number, ResultShaper>): StepResult[] {
  return results.map((result) => {
    const shape = shapers.get(result.index);
    return shape === undefined
      ? result
      : { index: result.index, name: result.name, kind: result.kind, ...shape(result) };
  });
}

/** A `path-under-workdir` value the host refused, as `VALIDATION_ERROR` naming it; nothing ran. */
function pathRefusal(recipe: Recipe, stdout: string): OpError | null {
  const match = new RegExp(`^${PATH_REFUSED_MARKER} (\\S+) (.*)$`, 'm').exec(stdout);
  if (match === null) {
    return null;
  }
  return new OpError(
    'VALIDATION_ERROR',
    `recipe '${recipe.name}' --param ${match[1]}: the path ${match[2]}; no step ran`,
    {
      hint: 'Pass a path that exists under the workdir, through directories only root or the login user can write.',
    },
  );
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
  bound: Recipe,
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
  const runInfo = { runId: lock.runId, stage };
  const { recipe: resolved, shapers } = resolveHostSteps(bound, runInfo);
  const recipe = resolved;
  let staged = false;
  let scriptRan = false;
  try {
    assertPinnedFiles(recipe);
    staged = await stageSources(recipe, stage, ctx.alias, transport);
    assertPinnedFiles(recipe);
    const result = await run(
      ctx.alias,
      lock.wrap(
        buildRunScript(recipe.steps, recipe.workdir, runInfo, recipe.pathChecks),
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
    const refused = pathRefusal(recipe, result.raw.stdout);
    if (refused !== null) {
      throw refused;
    }
    const read = readStepResults(result.raw.stdout, recipe);
    const output = read.output;
    const results = shapeHostResults(read.results, shapers);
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
          : step.kind === 'sql'
            ? step.file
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
    if (recipeNeedsRuntime(recipe.steps) || (recipe.pathChecks ?? []).length > 0) {
      return null;
    }
    assertPinnedFiles(recipe);
    return buildRunScript(recipe.steps, recipe.workdir);
  },
  shape: (parsed) => ({ output: (parsed as string).trim() }),
  shapeError: shapeDeployError,
  runLocal: (ctx, sshConfigPath, transport, lock) =>
    optBool(ctx, 'dry-run', false)
      ? planRecipe(resolveHostSteps(boundRecipeFromCtx(ctx, false), PLAN_RUN).recipe)
      : runRuntimeRecipe(boundRecipeFromCtx(ctx, true), ctx, sshConfigPath, transport, lock),
  ownDryRun: true,
  auditFields: (ctx) => stepFileHashes(ctx),
  plan: (ctx) => {
    const recipe = resolveHostSteps(boundRecipeFromCtx(ctx, false), PLAN_RUN).recipe;
    return {
      remote_command: buildRunScript(recipe.steps, recipe.workdir, PLAN_RUN, recipe.pathChecks),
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
    return buildMigrateScript(recipe.steps, recipe.workdir, recipe.pathChecks);
  },
  plan: (ctx) => {
    const recipe = boundRecipeFromCtx(ctx, false);
    return {
      remote_command: buildMigrateScript(recipe.steps, recipe.workdir, recipe.pathChecks),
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
