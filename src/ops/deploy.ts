import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { configDir } from '../config-dir.ts';
import { describeError } from '../errors.ts';
import {
  DEPLOY_DETACH_LAUNCH_TIMEOUT_SEC,
  DEPLOY_DETACH_LOG_HEAD_BYTES,
  DEPLOY_DETACH_LOG_TAIL_BYTES,
  DEPLOY_DETACH_LOG_TAIL_SLOTS,
  DEPLOY_DETACH_MAX_SEC,
  DEPLOY_DETACH_START_WAIT_SEC,
  DEPLOY_GC_DEFAULT_AGE_DAYS,
  DEPLOY_GC_MAX_AGE_DAYS,
  DEPLOY_GC_MIN_AGE_DAYS,
  DEPLOY_GC_REMOTE_MAX_DIRS,
  DEPLOY_GC_REMOTE_TIMEOUT_SEC,
  DEPLOY_LIST_MAX_FILES,
  DEPLOY_LOG_TAIL_READ_BYTES,
  DEPLOY_TAIL_STDERR_MAX_BYTES,
  DEPLOY_TAIL_STDERR_MAX_LINES,
  DEPLOY_TIMEOUT_SEC,
  DEPLOY_WAIT_DEFAULT_TIMEOUT_SEC,
  DEPLOY_WAIT_POLL_INTERVAL_SEC,
  FILES_SYNC_CHUNK_BYTES,
  KILL_AFTER_SEC,
  RECIPE_RUNS_KEEP,
  RECIPE_STAGE_CALL_TIMEOUT_SEC,
  WAIT_MAX_TIMEOUT_SEC,
  WAIT_MIN_TIMEOUT_SEC,
  WAIT_REPLY_GRACE_SEC,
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
  STEP_FAILURE_MARKER,
  STEP_RESULT_MARKER,
  type WaitUntilStep,
} from '../recipes.ts';
import {
  assertRunStateReadable,
  findRun,
  finishedSteps,
  type PrunedRecords,
  pendingSteps,
  planResume,
  pruneRunRecords,
  type ResumePlan,
  type RunEntry,
  type RunStep,
  reportSteps,
  rollbackSnapshots,
  runSummary,
  type SnapshotRecord,
  STEP_STATUS_MARKER,
  type StepReport,
  saveRun,
  stripStepMarkers,
} from '../runs.ts';
import { maskPemBodyChunks, maskPemLines, scrub } from '../scrub.ts';
import { buildDbOpContext } from '../targets.ts';
import { parseTomlFile } from '../toml-parse.ts';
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
  type RemoteReport,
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

/** The last lines of a failed run's stderr: masked first, then cut at a line (or word) boundary so
 *  a cut cannot split a `KEY=value` pair. The envelope's scrub pass runs over it again. */
function tailStderr(stderr: string): string {
  const masked = scrub({ stderr }, { maskAddresses: false, maskEnvBlocks: true }).value.stderr;
  const lines = masked.trimEnd().split('\n').slice(-DEPLOY_TAIL_STDERR_MAX_LINES);
  while (lines.length > 1 && Buffer.byteLength(lines.join('\n')) > DEPLOY_TAIL_STDERR_MAX_BYTES) {
    lines.shift();
  }
  const tail = lines.join('\n');
  const bytes = Buffer.from(tail, 'utf8');
  if (bytes.length <= DEPLOY_TAIL_STDERR_MAX_BYTES) {
    return tail;
  }
  return bytes
    .subarray(bytes.length - DEPLOY_TAIL_STDERR_MAX_BYTES)
    .toString('utf8')
    .replace(/^\S*\s/, '');
}

/** Attributes a `COMMAND_FAILED` deploy/migrate failure to the step that actually failed,
 *  by recovering the `STEP_FAILURE_MARKER` line `buildRunScript` wraps each step to echo, with
 *  every step's status and the failed run's stderr tail beside it. */
function failureData(
  stdout: string,
  stderr: string,
  report: StepReport[] | null,
  runId: string | undefined,
): Record<string, unknown> | undefined {
  const refused = new RegExp(`^${PATH_REFUSED_MARKER} (\\S+) (.*)$`, 'm').exec(stdout);
  if (refused !== null) {
    return { path_refused: { param: refused[1], reason: refused[2] } };
  }
  const failedStep = parseFailedStepMarker(stdout);
  if (failedStep === undefined && report === null) {
    return undefined;
  }
  const tail = tailStderr(stderr);
  const partial =
    failedStep === undefined
      ? maskPemBodyChunks(maskPemLines(stripStepMarkers(stdout).split('\n'))).join('\n')
      : '';
  return {
    ...(failedStep === undefined ? {} : { failed_step: failedStep }),
    ...(report === null
      ? {}
      : { ...(runId === undefined ? {} : { run_id: runId }), steps: report }),
    ...(tail === '' ? {} : { tail_stderr: tail }),
    ...(partial === '' ? {} : { partial_stdout: partial }),
  };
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

/** Splits the run's stdout into the step results and the rest. `log`/`dest` run to the end of the
 *  line (a path may hold a blank); every other field is one word. */
function readStepResults(
  stdout: string,
  steps: ReadonlyArray<{ name: string; kind: string }>,
): { output: string; results: StepResult[] } {
  const results: StepResult[] = [];
  const kept: string[] = [];
  for (const line of stdout.split('\n')) {
    const match = new RegExp(`^${STEP_RESULT_MARKER} (\\d+) (.*)$`).exec(line);
    const step = match ? steps[Number(match[1])] : undefined;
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

/** The run on the host has happened (or started) by the time its state is written, so a write that
 *  fails never turns its result into an error: the reply says the state is missing instead. */
function persistRun(
  recipe: string,
  entry: RunEntry | null,
  snapshots: SnapshotRecord[],
): { run_state_error?: string } {
  try {
    saveRun(recipe, entry, snapshots);
    return {};
  } catch (err) {
    if (err instanceof OpError) {
      return { run_state_error: `run state was not saved: ${err.message}. ${err.extras.hint}` };
    }
    const code = (err as NodeJS.ErrnoException).code ?? 'unknown';
    return {
      run_state_error: `run state was not saved (${code}): --from-step, deploy wait and a snapshot rollback cannot use this run; make SSHEPHERD_STATE_DIR writable`,
    };
  }
}

function snapshotRecords(
  runId: string,
  alias: string,
  steps: RunStep[],
  results: StepResult[],
): SnapshotRecord[] {
  return results
    .filter((result) => result.kind === 'snapshot-tag' && typeof result.tag === 'string')
    .map((result) => ({
      run_id: runId,
      alias,
      step: result.name,
      image: steps[result.index]?.image ?? '',
      ...(typeof result.ref === 'string' ? { ref: result.ref } : {}),
      image_id: String(result.image_id ?? ''),
      tag: String(result.tag),
      at: new Date().toISOString(),
    }));
}

/** One `deploy run` call as its state sees it: the bound recipe, what `--from-step` skips, and
 *  the run id (the continued run's under `--run`, else this call's own). */
interface RunContext {
  recipe: Recipe;
  resume: ResumePlan;
  runId: string | undefined;
}

function runContext(ctx: OpContext, forRun: boolean): RunContext {
  const recipe = boundRecipeFromCtx(ctx, forRun);
  const resume = planResume(
    recipe.name,
    ctx.alias,
    recipe.steps,
    optStrOrNull(ctx, 'from-step'),
    optStrOrNull(ctx, 'run'),
  );
  return { recipe, resume, runId: resume.runId ?? ctx.runId };
}

/** Persists what a finished (or interrupted) attached run did, and returns its step report. */
function recordRun(
  ctx: OpContext,
  run: RunContext,
  stdout: string,
  results: StepResult[],
  ok: boolean,
): { steps: StepReport[] | null; note: { run_state_error?: string } } {
  const steps = pendingSteps(run.recipe.steps, run.resume);
  const report = reportSteps(stdout, steps);
  const { runId } = run;
  if (runId === undefined) {
    return { steps: report, note: {} };
  }
  const entry: RunEntry = {
    run_id: runId,
    alias: ctx.alias,
    at: new Date().toISOString(),
    status: ok ? 'ok' : 'failed',
    steps: finishedSteps(steps, report),
  };
  const note = persistRun(
    run.recipe.name,
    report === null ? null : entry,
    snapshotRecords(runId, ctx.alias, steps, results),
  );
  return { steps: report, note };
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
  skip: ReadonlySet<number>,
): Promise<boolean> {
  let first = true;
  for (const [index, step] of recipe.steps.entries()) {
    if (skip.has(index) || (step.kind !== 'upload' && step.kind !== 'image-load')) {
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
 *  `snapshot-tag` recorded in the run state (also when a later step failed: the tag exists). */
async function runRuntimeRecipe(
  call: RunContext,
  ctx: OpContext,
  sshConfigPath: string,
  transportDeps: TransportDeps | undefined,
  lock: RemoteLockHandle,
  report: RemoteReport,
): Promise<Record<string, unknown>> {
  const transport = transportDeps && { ...transportDeps, sshConfigPath };
  const stage = deployStageDir(lock.runId);
  const { skip } = call.resume;
  const runId = call.runId ?? lock.runId;
  const runInfo = { runId, stage };
  const { recipe, shapers } = resolveHostSteps(call.recipe, runInfo);
  let staged = false;
  let scriptRan = false;
  try {
    assertPinnedFiles(recipe);
    staged = await stageSources(recipe, stage, ctx.alias, transport, skip);
    assertPinnedFiles(recipe);
    const result = await run(
      ctx.alias,
      lock.wrap(
        buildRunScript(recipe.steps, recipe.workdir, runInfo, recipe.pathChecks, {
          skip,
          track: true,
        }),
        DEPLOY_TIMEOUT_SEC,
      ),
      DEPLOY_TIMEOUT_SEC,
      transport,
      { stdoutCap: 'drain-tail' },
    );
    const settled = lock.settle(result.raw.commandStderr);
    report.identity = result.identity;
    report.commandStderr = settled.stderr;
    if (settled.held !== null) {
      throw errorFromInfo(settled.held, settled.held.data);
    }
    scriptRan = true;
    const refused = pathRefusal(recipe, result.raw.stdout);
    if (refused !== null) {
      throw refused;
    }
    const read = readStepResults(stripStepMarkers(result.raw.stdout), recipe.steps);
    const results = shapeHostResults(read.results, shapers);
    const { steps, note } = recordRun(
      ctx,
      { ...call, runId },
      result.raw.stdout,
      results,
      result.error === null,
    );
    if (result.error !== null) {
      report.failureData = {
        ...failureData(result.raw.stdout, settled.stderr, steps, runId),
        results,
        ...note,
      };
      throw errorFromInfo(result.error, report.failureData);
    }
    return {
      output: read.output,
      results,
      ...(steps === null ? {} : { run_id: runId, steps }),
      ...note,
    };
  } finally {
    if (staged && !scriptRan) {
      await removeStage(ctx.alias, stage, transport);
    }
  }
}

async function removeStage(
  alias: string,
  stage: string,
  transport: TransportDeps | undefined,
): Promise<void> {
  await run(alias, shellJoin(['rm', '-rf', '--', stage]), RECIPE_STAGE_CALL_TIMEOUT_SEC, transport);
}

/** The last line of a detached run's log: its exit status (the `build` step's marker shape). */
const RUN_EXIT_MARKER = '__SSHEPHERD_RUN_EXIT__';
const LOCK_REFUSED_EXIT = 75;

/** The lines `deploy wait` reads back from a detached run's log; the log cap never cuts them. */
const DETACH_MARKERS = `^(${STEP_STATUS_MARKER}|${STEP_FAILURE_MARKER}|${STEP_RESULT_MARKER}|${RUN_EXIT_MARKER}|${PATH_REFUSED_MARKER}) `;

/** Copies stdin to stdout: the first `head` bytes and the marker lines as they arrive, the last
 *  `tail` bytes at the end. It exits at the line holding `stop`, so a process a step left holding
 *  the pipe cannot keep the run open. */
const CAP_AWK = [
  'function hold(l) {',
  '  if (length(l) >= tail) { cut += length(l) - tail + 1; l = substr(l, length(l) - tail + 2) }',
  '  ring[++n % slots] = l; size += length(l) + 1',
  '  while (size > tail || n - first >= slots) { i = ++first % slots; size -= length(ring[i]) + 1; cut += length(ring[i]) + 1 }',
  '}',
  'function emit(l) {',
  '  if (!over && used + length(l) < head) { used += length(l) + 1; print l; fflush() }',
  '  else { over = 1; hold(l) }',
  '}',
  '{ p = index($0, stop) }',
  'p && (keep == 0 || p == 1) { if (keep == 1) last = $0; else if (p > 1) emit(substr($0, 1, p - 1)); exit }',
  'index($0, "__SSHEPHERD_") == 1 && $0 ~ marks { print; fflush(); next }',
  '{ emit($0) }',
  'END {',
  '  if (cut) printf "[sshepherd: %d bytes cut from the middle of this log]\\n", cut',
  '  for (i = first + 1; i <= n; i++) print ring[i % slots]',
  '  if (last != "") print last',
  '}',
].join('\n');

/** The script a detached run is started as: `command` under `timeout`, its output and errors each
 *  capped, then the exit marker once both are written. mawk reads a pipe in blocks unless told
 *  otherwise, which would hide the first step from the launch. */
export function detachScript(attempt: string, command: string): string {
  const errorsEnd = `__SSHEPHERD_ERR_END_${attempt}__`;
  return [
    'rm -f -- "$0"',
    'a=awk',
    "awk -W version < /dev/null 2>&1 | grep -q '^mawk' && a='awk -W interactive'",
    `cap() { LC_ALL=C $a -v stop="$1" -v keep="$2" -v marks=${shq(DETACH_MARKERS)} -v head=${DEPLOY_DETACH_LOG_HEAD_BYTES} -v tail=${DEPLOY_DETACH_LOG_TAIL_BYTES} -v slots=${DEPLOY_DETACH_LOG_TAIL_SLOTS} ${shq(CAP_AWK)}; }`,
    `p="\${0%.sh}.fifo"`,
    'mkfifo "$p" || exit 1',
    '{',
    `  cap ${errorsEnd} 0 < "$p" >&2 &`,
    '  e=$!',
    '  exec 5> "$p"',
    '  rm -f -- "$p"',
    `  timeout -k ${KILL_AFTER_SEC} ${DEPLOY_DETACH_MAX_SEC} ${command} 2>&5 5>&-`,
    '  s=$?',
    `  echo ${errorsEnd} >&5`,
    '  exec 5>&-',
    '  wait "$e"',
    `  printf '\\n%s %s\\n' ${RUN_EXIT_MARKER} "$s"`,
    `} | cap ${RUN_EXIT_MARKER} 1`,
    '',
  ].join('\n');
}

/** Writes the run script on the host (0600, removed as it starts) and starts it in its own session
 *  with `nohup`, so it outlives the ssh call; the script takes the alias's remote lock itself and
 *  holds it until it ends. The launch waits for the first step or the exit marker, so a held lock
 *  or a refused param is answered here. */
function launchScript(runId: string, attempt: string, command: string): string {
  const encoded = Buffer.from(detachScript(attempt, command), 'utf8').toString('base64');
  const lines = [
    `d=${runStateDir(runId)}`,
    `f="$d/detach-"${shq(attempt)}`,
    'm=$(umask); umask 077',
    'mkdir -p -- "$d" || exit 1',
    `printf %s ${encoded} | base64 -d > "$f.sh" || exit 1`,
    ': > "$f.log" && : > "$f.err" && : > "$f.pid" || exit 1',
    'umask "$m"',
    'if command -v setsid >/dev/null 2>&1; then s=setsid; else s=; fi',
    '$s nohup sh "$f.sh" > "$f.log" 2> "$f.err" < /dev/null &',
    'echo $! > "$f.pid"',
    'i=0',
    `while [ "$i" -lt ${DEPLOY_DETACH_START_WAIT_SEC} ]; do`,
    `  grep -q -e '^${STEP_STATUS_MARKER} ' -e '^${RUN_EXIT_MARKER} ' "$f.log" && break`,
    '  i=$((i + 1)); sleep 1',
    'done',
    `grep '^SSHEPHERD_LOCK_' "$f.err" >&2`,
    `grep -q -E '^SSHEPHERD_LOCK_${attempt} (held|unwritable)' "$f.err" && exit ${LOCK_REFUSED_EXIT}`,
    `grep '^${PATH_REFUSED_MARKER} ' "$f.log" && exit 1`,
    'exit 0',
  ];
  return shellJoin(['sh', '-c', lines.join('\n')]);
}

async function launchDetached(
  call: RunContext,
  ctx: OpContext,
  sshConfigPath: string,
  transportDeps: TransportDeps | undefined,
  lock: RemoteLockHandle,
  report: RemoteReport,
): Promise<Record<string, unknown>> {
  const transport = transportDeps && { ...transportDeps, sshConfigPath };
  const stage = deployStageDir(lock.runId);
  const { skip } = call.resume;
  const runId = call.runId ?? lock.runId;
  const runInfo = { runId, stage };
  const { recipe } = resolveHostSteps(call.recipe, runInfo);
  let staged = false;
  let handedOver = false;
  try {
    assertPinnedFiles(recipe);
    staged = await stageSources(recipe, stage, ctx.alias, transport, skip);
    assertPinnedFiles(recipe);
    const command = lock.wrap(
      buildRunScript(recipe.steps, recipe.workdir, runInfo, recipe.pathChecks, {
        skip,
        track: true,
      }),
      DEPLOY_DETACH_MAX_SEC,
    );
    const result = await run(
      ctx.alias,
      launchScript(runId, lock.runId, command),
      DEPLOY_DETACH_LAUNCH_TIMEOUT_SEC,
      transport,
    );
    const settled = lock.settle(result.raw.commandStderr);
    report.identity = result.identity;
    report.commandStderr = settled.stderr;
    if (settled.held !== null) {
      throw errorFromInfo(settled.held, settled.held.data);
    }
    const refused = pathRefusal(recipe, result.raw.stdout);
    if (refused !== null) {
      throw refused;
    }
    // the launch reply can be lost after the run started, so the run is recorded either way
    handedOver = true;
    const steps = pendingSteps(call.recipe.steps, call.resume);
    const note = persistRun(
      recipe.name,
      {
        run_id: runId,
        alias: ctx.alias,
        at: new Date().toISOString(),
        status: 'running',
        detached: { attempt: lock.runId },
        steps,
      },
      [],
    );
    const next = `sshepherd deploy wait --run ${runId}`;
    if (result.error !== null) {
      throw errorFromInfo(
        { ...result.error, hint: `The run may have started: check with ${next}.` },
        { run_id: runId, ...note },
      );
    }
    return {
      run_id: runId,
      detached: true,
      steps: steps.map((step, index) => ({
        index,
        name: step.name,
        kind: step.kind,
        status: step.skip ? 'skipped' : 'not_run',
      })),
      next,
      ...note,
    };
  } finally {
    if (staged && !handedOver) {
      await removeStage(ctx.alias, stage, transport);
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

function planWithSkips(call: RunContext): DeployPlan {
  const plan = planRecipe(resolveHostSteps(call.recipe, PLAN_RUN).recipe);
  return {
    ...plan,
    steps: plan.steps.map((step, index) =>
      call.resume.skip.has(index) ? { ...step, skipped: true } : step,
    ),
  };
}

async function runDeploy(
  ctx: OpContext,
  sshConfigPath: string,
  transport: TransportDeps | undefined,
  lock: RemoteLockHandle | undefined,
  report: RemoteReport,
): Promise<Record<string, unknown>> {
  const call = runContext(ctx, true);
  assertRunStateReadable(call.recipe.name);
  if (lock === undefined) {
    throw new Error('deploy run: a recipe runs only under the remote lock executeOp takes');
  }
  return optBool(ctx, 'detach', false)
    ? launchDetached(call, ctx, sshConfigPath, transport, lock, report)
    : runRuntimeRecipe(call, ctx, sshConfigPath, transport, lock, report);
}

const deployRun: OpSpec<DeployPlan | Record<string, unknown>> = {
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
    arg(
      'detach',
      'flag',
      false,
      `Start the run on the host and return its run_id at once; read it with deploy wait --run <id>. The host stops it after ${DEPLOY_DETACH_MAX_SEC} s.`,
    ),
    arg(
      'from-step',
      'flag',
      false,
      'Start at this step. Each earlier step must be marked idempotent in the recipe or have succeeded in the --run run.',
    ),
    arg('run', 'flag', false, 'With --from-step: the run_id of the run to continue.'),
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
    if (optBool(ctx, 'dry-run', false) || optBool(ctx, 'detach', false)) {
      return null;
    }
    const { recipe, resume } = runContext(ctx, true);
    assertRunStateReadable(recipe.name);
    if (recipeNeedsRuntime(recipe.steps) || (recipe.pathChecks ?? []).length > 0) {
      return null;
    }
    assertPinnedFiles(recipe);
    return buildRunScript(recipe.steps, recipe.workdir, PLAN_RUN, [], {
      skip: resume.skip,
      track: true,
    });
  },
  shape: (parsed, ctx) => {
    const stdout = parsed as string;
    const output = stripStepMarkers(stdout).trim();
    if (!stdout.includes(STEP_STATUS_MARKER)) {
      return { output };
    }
    const call = runContext(ctx, true);
    const { steps, note } = recordRun(ctx, call, stdout, [], true);
    return { output, ...(steps === null ? {} : { run_id: call.runId, steps }), ...note };
  },
  shapeError: (raw, ctx) => {
    if (!raw.stdout.includes(STEP_STATUS_MARKER)) {
      return failureData(raw.stdout, raw.commandStderr, null, undefined);
    }
    const call = runContext(ctx, true);
    const { steps, note } = recordRun(ctx, call, raw.stdout, [], false);
    return { ...failureData(raw.stdout, raw.commandStderr, steps, call.runId), ...note };
  },
  runLocal: (ctx, sshConfigPath, transport, lock, report) =>
    optBool(ctx, 'dry-run', false)
      ? planWithSkips(runContext(ctx, false))
      : runDeploy(ctx, sshConfigPath, transport, lock, report ?? {}),
  ownDryRun: true,
  auditFields: (ctx) => stepFileHashes(ctx),
  plan: (ctx) => {
    const { recipe: bound, resume } = runContext(ctx, false);
    const recipe = resolveHostSteps(bound, PLAN_RUN).recipe;
    return {
      remote_command: buildRunScript(recipe.steps, recipe.workdir, PLAN_RUN, recipe.pathChecks, {
        skip: resume.skip,
        track: true,
      }),
      undo: recipe.rollback
        ? `sshepherd deploy rollback ${recipe.name} --yes restores the recorded snapshot, or runs the recipe's [rollback] block when there is none.`
        : recipe.steps.some((step) => step.kind === 'snapshot-tag')
          ? `sshepherd deploy rollback ${recipe.name} --yes restores the image the snapshot-tag step recorded.`
          : `The recipe declares no [rollback] block and no snapshot-tag step, so sshepherd has no undo for it; redeploy the previous version with its own recipe.`,
    };
  },
};

// ---------------------------------------------------------------------------
// deploy wait
// ---------------------------------------------------------------------------

const WAIT_RUN_EXIT = { stillRunning: 3, failed: 4, died: 5, missing: 6 };

function detachedRun(ctx: OpContext): { recipe: string; entry: RunEntry; attempt: string } {
  const runId = reqStr(ctx, 'run');
  const { recipe, entry } = findRun(runId);
  if (entry.detached === undefined) {
    throw new OpError(
      'VALIDATION_ERROR',
      `run '${runId}' was not started with --detach; deploy run already returned its result`,
    );
  }
  return { recipe, entry, attempt: entry.detached.attempt };
}

/** The alias and recipe `deploy wait --run <id>` runs against, read from the run state. */
export function buildDeployWaitContext(args: Record<string, string | boolean>): OpContext {
  const ctx = { alias: '', args };
  const { recipe, entry } = detachedRun(ctx);
  return { alias: entry.alias, args: { ...args, recipe } };
}

function waitBudgetSec(ctx: OpContext): number {
  const raw = optStrOrNull(ctx, 'timeout');
  if (raw === null) {
    return DEPLOY_WAIT_DEFAULT_TIMEOUT_SEC;
  }
  const value = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
  if (!Number.isInteger(value) || value < WAIT_MIN_TIMEOUT_SEC || value > WAIT_MAX_TIMEOUT_SEC) {
    throw new OpError(
      'INVALID_ARGS',
      `deploy wait: --timeout must be a whole number of seconds from ${WAIT_MIN_TIMEOUT_SEC} to ${WAIT_MAX_TIMEOUT_SEC}`,
    );
  }
  return value;
}

const logSentinel = (attempt: string): string => `__SSHEPHERD_LOG_${attempt}__`;
const errSentinel = (attempt: string): string => `__SSHEPHERD_ERR_${attempt}__`;

/** Polls the detached run on the host until its log ends with the exit marker, its process is gone,
 *  or the deadline; then prints its status markers and the end of its output and stderr. */
function waitRunScript(ctx: OpContext): string {
  const { entry, attempt } = detachedRun(ctx);
  const file = `f=${runStateDir(entry.run_id)}"/detach-"${shq(attempt)}`;
  const check = [
    file,
    `ended() { case "$(tail -n 1 "$f.log" 2>/dev/null)" in "${RUN_EXIT_MARKER} "*) return 0 ;; esac; return 1; }`,
    // alive while the launched shell runs, or anything in the session `setsid` gave it does:
    // `timeout` moves to a process group of its own, so the group is not enough
    'alive() {',
    '  p=$(cat "$f.pid" 2>/dev/null)',
    '  [ -n "$p" ] || return 1',
    `  if kill -0 "$p" 2>/dev/null && { [ ! -r "/proc/$p/cmdline" ] || tr '\\\\0' ' ' < "/proc/$p/cmdline" | grep -qF -- ${shq(`detach-${attempt}.sh`)}; }; then return 0; fi`,
    `  cat /proc/[0-9]*/stat 2>/dev/null | awk -v s="$p" '{ sub(/^.*[)] /, ""); if ($4 == s && $1 != "Z") f = 1 } END { exit !f }'`,
    '}',
    'check() {',
    '  if ended; then st=ended; return 0; fi',
    '  if [ ! -f "$f.log" ]; then st=missing; return 0; fi',
    '  if alive; then st=running; return 1; fi',
    '  if ended; then st=ended; return 0; fi',
    '  st=died; return 0',
    '}',
  ];
  const loop = waitLoopScript(
    check,
    null,
    (waitBudgetSec(ctx) - WAIT_REPLY_GRACE_SEC) * 1000,
    DEPLOY_WAIT_POLL_INTERVAL_SEC,
  );
  const lines = [
    `w=$(${loop}); r=$?`,
    `printf '%s\\n' "$w"`,
    file,
    'if [ -f "$f.log" ]; then',
    `  grep -a -E ${shq(DETACH_MARKERS)} "$f.log"`,
    `  echo ${logSentinel(attempt)}`,
    `  tail -c ${DEPLOY_LOG_TAIL_READ_BYTES} "$f.log"`,
    `  printf '\\n%s\\n' ${errSentinel(attempt)}`,
    `  tail -c ${DEPLOY_LOG_TAIL_READ_BYTES} "$f.err"`,
    'fi',
    `[ "$r" = 0 ] || exit ${WAIT_RUN_EXIT.stillRunning}`,
    'case "$w" in',
    `  *' missing') exit ${WAIT_RUN_EXIT.missing} ;;`,
    `  *' died') exit ${WAIT_RUN_EXIT.died} ;;`,
    'esac',
    `[ "$(tail -n 1 "$f.log")" = "${RUN_EXIT_MARKER} 0" ] || exit ${WAIT_RUN_EXIT.failed}`,
  ];
  return shellJoin(['sh', '-c', lines.join('\n')]);
}

/** A byte-bounded tail starts mid-line; that fragment is dropped. */
function wholeLines(tail: string): string {
  return Buffer.byteLength(tail) < DEPLOY_LOG_TAIL_READ_BYTES
    ? tail
    : tail.slice(tail.indexOf('\n') + 1);
}

/** The detached run's reply as data, recording what it did in the run state. A host step's raw
 *  `out=` reply is dropped: it is base64, which neither the scrubber nor column masking reads. */
function readDetached(stdout: string, ctx: OpContext): Record<string, unknown> {
  const { recipe, entry, attempt } = detachedRun(ctx);
  const [head = '', rest = ''] = stdout.split(`${logSentinel(attempt)}\n`);
  const [log = '', errors = ''] = rest.split(`\n${errSentinel(attempt)}\n`);
  const waited = /^__WAIT__ (\S+) \d+ \d+ (\S*)$/m.exec(head);
  const exit = new RegExp(`^${RUN_EXIT_MARKER} (\\d+)$`, 'm').exec(head);
  const status =
    exit !== null
      ? exit[1] === '0'
        ? 'ok'
        : 'failed'
      : waited?.[1] === 'timeout'
        ? 'running'
        : waited?.[2] === 'missing'
          ? 'missing'
          : 'died';
  const results = readStepResults(head, entry.steps).results.map(
    ({ out: _out, ...result }) => result as StepResult,
  );
  const marked = reportSteps(head, entry.steps);
  const steps: StepReport[] = (
    marked ??
    entry.steps.map((step, index) => ({
      index,
      name: step.name,
      kind: step.kind,
      status: step.skip ? ('skipped' as const) : ('not_run' as const),
      duration_ms: null,
    }))
  ).map((step) =>
    status === 'died' && step.status === 'running' ? { ...step, status: 'unknown' } : step,
  );
  const note = persistRun(
    recipe,
    status === 'running' || status === 'missing'
      ? null
      : {
          ...entry,
          status: status === 'ok' ? 'ok' : status === 'failed' ? 'failed' : 'unknown',
          steps: finishedSteps(entry.steps, marked),
        },
    snapshotRecords(entry.run_id, entry.alias, entry.steps, results),
  );
  const output = readStepResults(stripStepMarkers(wholeLines(log)), entry.steps)
    .output.split('\n')
    .filter(
      (line) =>
        !line.startsWith(`${RUN_EXIT_MARKER} `) && !line.startsWith(`${STEP_FAILURE_MARKER} `),
    )
    .join('\n')
    .trim();
  const failedStep = parseFailedStepMarker(head);
  const refused = new RegExp(`^${PATH_REFUSED_MARKER} (\\S+) (.*)$`, 'm').exec(head);
  const tail = status === 'ok' ? '' : tailStderr(wholeLines(errors));
  return {
    run_id: entry.run_id,
    recipe,
    status,
    exit_code: exit === null ? null : Number(exit[1]),
    steps,
    results,
    output,
    ...(failedStep === undefined ? {} : { failed_step: failedStep }),
    ...(refused === null ? {} : { path_refused: { param: refused[1], reason: refused[2] } }),
    ...(tail === '' ? {} : { tail_stderr: tail }),
    ...note,
  };
}

function refineDetachedError(
  _stderr: string,
  error: ErrorInfo,
  ctx: OpContext,
): ErrorInfo | undefined {
  const runId = reqStr(ctx, 'run');
  const exit = error.remote_exit;
  const base = (info: ErrorInfo): ErrorInfo => ({
    ...info,
    ...(exit === undefined ? {} : { remote_exit: exit }),
  });
  if (exit === WAIT_RUN_EXIT.stillRunning) {
    return base({
      ...describeError(
        'COMMAND_TIMEOUT',
        `run '${runId}' had not finished within ${waitBudgetSec(ctx) - WAIT_REPLY_GRACE_SEC} s; it is still running on the host`,
        { hint: `Run sshepherd deploy wait --run ${runId} again; data.steps says where it is.` },
      ),
      retryable: true,
    });
  }
  if (exit === WAIT_RUN_EXIT.failed) {
    return base(
      describeError('COMMAND_FAILED', `run '${runId}' failed`, {
        hint: 'data.failed_step and data.tail_stderr say where and why; fix the cause, then deploy run with --from-step <name> --run <id>.',
      }),
    );
  }
  if (exit === WAIT_RUN_EXIT.died) {
    return base(
      describeError(
        'COMMAND_FAILED',
        `the host process of run '${runId}' is gone and wrote no exit status (killed, or the host restarted)`,
        {
          hint: 'data.steps says how far it got; check the host before running again. Its remote lock, if left behind, is reclaimed on its own once stale.',
        },
      ),
    );
  }
  if (exit === WAIT_RUN_EXIT.missing) {
    return base(
      describeError('COMMAND_FAILED', `the host has no log for run '${runId}'`, {
        hint: 'The run never started there, or its files under ~/.local/state/sshepherd/runs were removed.',
      }),
    );
  }
  return undefined;
}

const deployWait: OpSpec<Record<string, unknown>> = {
  group: 'deploy',
  name: 'wait',
  summary:
    'Block until a --detach run ends: every step with status and duration; a failed run adds failed_step and tail_stderr.',
  args: [
    arg('run', 'flag', true, 'The run_id deploy run --detach returned.'),
    arg(
      'timeout',
      'flag',
      false,
      `Seconds for the whole call (${WAIT_MIN_TIMEOUT_SEC}-${WAIT_MAX_TIMEOUT_SEC}, default ${DEPLOY_WAIT_DEFAULT_TIMEOUT_SEC}); polling stops ${WAIT_REPLY_GRACE_SEC} s before it to report.`,
    ),
  ],
  mutating: false,
  exposes: 'content',
  timeoutSec: DEPLOY_WAIT_DEFAULT_TIMEOUT_SEC,
  truncateKeeps: 'tail',
  maskEnvBlocks: true,
  output: 'raw',
  buildRemote: (ctx) => waitRunScript(ctx),
  shape: (parsed, ctx) => readDetached(parsed as string, ctx),
  shapeError: (raw: RawResult, ctx) =>
    raw.stdout.includes('__WAIT__ ') ? readDetached(raw.stdout, ctx) : undefined,
  refineError: refineDetachedError,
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

const ROLLBACK_MARKER = '__SSHEPHERD_ROLLBACK__';

/** Restores every snapshot of one run: all tags checked first, then each reference is pointed back
 *  at its recorded image, its services recreated, and each container's image id compared with the
 *  record, so a rollback that did not land on the old image fails. */
function snapshotRollbackScript(recipe: Recipe, records: SnapshotRecord[]): string {
  const declared = recipe.steps.flatMap((step) => (step.kind === 'recreate' ? step.services : []));
  const checks: string[] = [`cd ${shq(recipe.workdir)} || exit 1`];
  const restores: string[] = [];
  records.forEach((record, index) => {
    const isReference = record.image.includes(':') || record.image.includes('/');
    const ref = record.ref ?? (isReference ? record.image : null);
    if (ref === null) {
      throw new OpError(
        'VALIDATION_ERROR',
        `the snapshot of step '${record.step}' (run '${record.run_id}') records no image reference to restore; nothing ran`,
        { hint: `Restore it by hand from the tag ${record.tag}, or use a newer run's snapshot.` },
      );
    }
    checks.push(
      `[ "$(docker image inspect --format '{{.Id}}' ${shq(record.tag)})" = ${shq(record.image_id)} ] || { echo rollback-snapshot-image-missing ${shq(record.tag)} >&2; exit 1; }`,
    );
    if (isReference) {
      checks.push(
        `v${index}=$(for c in $(docker compose ps -aq); do [ "$(docker inspect --format '{{.Config.Image}}' "$c")" = ${shq(ref)} ] && docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$c"; done | sort -u)`,
        ...(declared.length === 0
          ? []
          : [`[ -n "$v${index}" ] || v${index}=${shq([...new Set(declared)].join(' '))}`]),
        `[ -n "$v${index}" ] || { echo rollback-no-service-uses ${shq(ref)} >&2; exit 1; }`,
      );
    } else {
      checks.push(`v${index}=${shq(record.image)}`);
    }
    restores.push(
      `old=$(docker image inspect --format '{{.Id}}' ${shq(ref)} 2>/dev/null) || old=none`,
      `docker tag ${shq(record.image_id)} ${shq(ref)} || exit 1`,
      `docker compose up -d --no-deps --force-recreate $v${index} || exit 1`,
      `for s in $v${index}; do`,
      '  ids=$(docker compose ps -aq "$s") || exit 1',
      '  [ -n "$ids" ] || { echo "rollback-no-container $s" >&2; exit 1; }',
      '  for c in $ids; do',
      `    now=$(docker inspect --format '{{.Image}}' "$c") || exit 1`,
      `    [ "$now" = ${shq(record.image_id)} ] || { echo "rollback-image-mismatch: service $s runs $now, not the snapshot; compose may name another image than "${shq(ref)} >&2; exit 1; }`,
      '  done',
      `  echo "${ROLLBACK_MARKER} $s ${record.image_id} $old "${shq(ref)}`,
      'done',
    );
  });
  return shellJoin(['sh', '-c', [...checks, ...restores].join('\n')]);
}

/** Recorded snapshots first (the exact image the run replaced); the recipe's `[rollback]` block
 *  when the alias has none. */
function rollbackCommand(ctx: OpContext): { command: string; records: SnapshotRecord[] } {
  const recipe = loadRecipeFromCtx(ctx);
  const records = rollbackSnapshots(recipe.name, ctx.alias, optStrOrNull(ctx, 'run'));
  return {
    command:
      records.length === 0 ? buildRollbackCommand(recipe) : snapshotRollbackScript(recipe, records),
    records,
  };
}

const deployRollback: OpSpec<Record<string, unknown>> = {
  group: 'deploy',
  name: 'rollback',
  summary:
    'Restore the images the last snapshot-tag run recorded; without a snapshot, run the recipe [rollback] block, else refuse.',
  args: [
    arg('recipe', 'positional', true, 'Recipe name.'),
    arg(
      'run',
      'flag',
      false,
      'Restore the snapshot of this run_id (default: the newest run that recorded one).',
    ),
    DRY_RUN_ARG,
    ALIAS_ARG,
  ],
  mutating: true,
  exposes: 'content',
  timeoutSec: DEPLOY_TIMEOUT_SEC,
  truncateKeeps: 'tail',
  maskEnvBlocks: true,
  output: 'raw',
  buildRemote: (ctx) => rollbackCommand(ctx).command,
  shape: (parsed, ctx) => {
    const lines = (parsed as string).split('\n');
    const restored = lines
      .filter((line) => line.startsWith(`${ROLLBACK_MARKER} `))
      .map((line) => {
        const [, service, image_id, replaced, ref] = line.split(' ');
        return {
          service,
          image_id,
          replaced_image_id: replaced === 'none' ? null : replaced,
          ref,
        };
      });
    const output = lines
      .filter((line) => !line.startsWith(`${ROLLBACK_MARKER} `))
      .join('\n')
      .trim();
    return restored.length === 0
      ? { output }
      : { output, run_id: rollbackCommand(ctx).records[0]?.run_id, restored };
  },
  plan: (ctx) => ({
    remote_command: rollbackCommand(ctx).command,
    undo: `sshepherd deploy run ${reqStr(ctx, 'recipe')} --yes deploys the recipe forward again; a replaced image stays on the host under its id.`,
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

/** `deploy migrate` runs a subset of the recipe, so its steps are numbered within that subset. */
function migrateReport(stdout: string, ctx: OpContext): StepReport[] | null {
  if (!stdout.includes(STEP_STATUS_MARKER)) {
    return null;
  }
  const migrations = boundRecipeFromCtx(ctx, true).steps.filter((step) => step.kind === 'migrate');
  return reportSteps(
    stdout,
    pendingSteps(migrations, { runId: null, skip: new Set(), prior: null }),
  );
}

const deployMigrate: OpSpec<Record<string, unknown>> = {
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
    return buildMigrateScript(recipe.steps, recipe.workdir, recipe.pathChecks, { track: true });
  },
  plan: (ctx) => {
    const recipe = boundRecipeFromCtx(ctx, false);
    return {
      remote_command: buildMigrateScript(recipe.steps, recipe.workdir, recipe.pathChecks, {
        track: true,
      }),
      undo: "sshepherd never reverses a migration; the application's own down migration (or a db backup taken first with sshepherd db backup) is the way back.",
    };
  },
  shape: (parsed, ctx) => {
    const steps = migrateReport(parsed as string, ctx);
    return {
      output: stripStepMarkers(parsed as string).trim(),
      ...(steps === null ? {} : { steps }),
    };
  },
  shapeError: (raw, ctx) =>
    failureData(raw.stdout, raw.commandStderr, migrateReport(raw.stdout, ctx), undefined),
  auditFields: (ctx) => stepFileHashes(ctx),
};

// ---------------------------------------------------------------------------
// deploy list / deploy gc
// ---------------------------------------------------------------------------

const ARCHIVE_DIR = '.archive';
const GC_MARKER = '__SSHEPHERD_GC__';
const DAY_MS = 86_400_000;

interface ListedRecipe {
  recipe: string;
  file: string;
  /** `user`: the recipes directory, which `gc` archives from; `repo`: `.sshepherd/` of the
   *  working directory, which only git changes. */
  source: 'user' | 'repo';
  run_count: number;
  last_run: string | null;
  modified_at: string;
  stale: boolean;
  unreadable?: true;
}

/** `SSHEPHERD_RECIPES_DIR` (a copy under review) replaces both places a name resolves from. */
function recipesDirs(): Array<{ dir: string; source: ListedRecipe['source']; pattern: RegExp }> {
  const override = process.env.SSHEPHERD_RECIPES_DIR;
  if (override) {
    if (!existsSync(override)) {
      throw new OpError('VALIDATION_ERROR', 'SSHEPHERD_RECIPES_DIR does not exist', {
        hint: 'Point SSHEPHERD_RECIPES_DIR at a directory of recipe .toml files, or unset it.',
      });
    }
    return [{ dir: override, source: 'user', pattern: /^(.+)\.toml$/ }];
  }
  return [
    { dir: join(process.cwd(), '.sshepherd'), source: 'repo', pattern: /^deploy\.(.+)\.toml$/ },
    {
      dir: join(configDir(), 'recipes'),
      source: 'user',
      pattern: /^(.+)\.toml$/,
    },
  ];
}

function userRecipesDir(): string {
  return recipesDirs().find((entry) => entry.source === 'user')?.dir as string;
}

/** The name a recipe records its runs under (`''`: the file's); null when it is not TOML. */
function declaredName(path: string): string | null {
  try {
    const parsed = parseTomlFile(readFileSync(path, 'utf8'), 'recipe', '');
    return typeof parsed.name === 'string' ? parsed.name : '';
  } catch {
    return null;
  }
}

function listRecipes(olderThanDays: number): ListedRecipe[] {
  const found = recipesDirs().flatMap(({ dir, source, pattern }) =>
    (existsSync(dir) ? readdirSync(dir).sort() : []).flatMap((file) => {
      const stem = pattern.exec(file)?.[1];
      return stem === undefined ? [] : [{ dir, source, file, stem }];
    }),
  );
  if (found.length > DEPLOY_LIST_MAX_FILES) {
    throw new OpError(
      'VALIDATION_ERROR',
      `${found.length} recipe files; deploy list and gc read at most ${DEPLOY_LIST_MAX_FILES}`,
    );
  }
  const cutoff = Date.now() - olderThanDays * DAY_MS;
  return found.flatMap(({ dir, source, file, stem }) => {
    const path = join(dir, file);
    let modified: Date;
    try {
      modified = statSync(path).mtime;
    } catch {
      return []; // a dangling link: nothing to list or move
    }
    const name = declaredName(path);
    const recipe = name || stem;
    const summary = runSummary(recipe);
    const lastRun = summary.last_run === null ? 0 : Date.parse(summary.last_run);
    return [
      {
        recipe,
        file,
        source,
        ...summary,
        modified_at: modified.toISOString(),
        stale: Math.max(modified.getTime(), lastRun) < cutoff,
        ...(name === null ? { unreadable: true as const } : {}),
      },
    ];
  });
}

function olderThanDays(ctx: OpContext): number {
  const raw = optStrOrNull(ctx, 'older-than');
  if (raw === null) {
    return DEPLOY_GC_DEFAULT_AGE_DAYS;
  }
  const days = Number(/^(\d+)d$/.exec(raw)?.[1] ?? Number.NaN);
  if (!(days >= DEPLOY_GC_MIN_AGE_DAYS && days <= DEPLOY_GC_MAX_AGE_DAYS)) {
    throw new OpError(
      'INVALID_ARGS',
      `--older-than must be a whole number of days from ${DEPLOY_GC_MIN_AGE_DAYS}d to ${DEPLOY_GC_MAX_AGE_DAYS}d`,
    );
  }
  return days;
}

const OLDER_THAN_ARG = arg(
  'older-than',
  'flag',
  false,
  `Age as <n>d (default ${DEPLOY_GC_DEFAULT_AGE_DAYS}d): stale means no run and no edit within it.`,
);

function listReport(ctx: OpContext): Record<string, unknown> {
  const days = olderThanDays(ctx);
  const all = listRecipes(days);
  const stale = all.filter((entry) => entry.stale);
  return {
    older_than_days: days,
    recipes_dir: userRecipesDir(),
    runs_kept_per_recipe: RECIPE_RUNS_KEEP,
    total: all.length,
    stale_count: stale.length,
    never_run_count: all.filter((entry) => entry.run_count === 0).length,
    recipes: optBool(ctx, 'stale', false) ? stale : all,
  };
}

const deployList: OpSpec<Record<string, unknown>> = {
  group: 'deploy',
  name: 'list',
  summary:
    'Every recipe on this machine with run_count, last_run (runs recorded here since 0.4.0) and whether it is stale; opens no ssh connection.',
  args: [arg('stale', 'flag', false, 'Only the stale ones.'), OLDER_THAN_ARG],
  mutating: false,
  exposes: 'metadata',
  timeoutSec: DEFAULT_TIMEOUT_SEC,
  output: 'raw',
  buildRemote: () => null,
  runLocal: (ctx) => listReport(ctx),
  shape: (parsed) => parsed as Record<string, unknown>,
};

/** Lists, or removes, the run directories on the host in which nothing changed within the age.
 *  Only a real directory named like a run id is looked at, and one `find` cannot read is kept. */
function pruneRunsScript(days: number, apply: boolean): string {
  const lines = [
    'r="$HOME/.local/state/sshepherd/runs"; n=0',
    'for d in "$r"/*; do',
    '  [ -d "$d" ] && [ ! -L "$d" ] || continue',
    `  b=\${d##*/}`,
    '  case $b in *[!0-9a-f-]*) continue ;; ????????-????-????-????-????????????) ;; *) continue ;; esac',
    `  f=$(find "$d" -mmin -${days * 1_440}) || continue`,
    '  [ -z "$f" ] || continue',
    '  n=$((n + 1))',
    `  if [ "$n" -gt ${DEPLOY_GC_REMOTE_MAX_DIRS} ]; then echo "${GC_MARKER} - 0 more"; break; fi`,
    '  k=$(du -sk "$d" | cut -f1)',
    apply ? '  if rm -rf -- "$d"; then s=removed; else s=failed; fi' : '  s=old',
    `  echo "${GC_MARKER} $b \${k:-0} $s"`,
    'done',
    'exit 0',
  ];
  return shellJoin(['sh', '-c', lines.join('\n')]);
}

interface HostRun {
  run_id: string;
  size_kb: number;
  status: string;
}

async function pruneHostRuns(
  alias: string,
  days: number,
  apply: boolean,
  transport: TransportDeps | undefined,
  lock: RemoteLockHandle | undefined,
  report: RemoteReport | undefined,
): Promise<{ runs: HostRun[]; more: boolean }> {
  const script = pruneRunsScript(days, apply);
  const result = await run(
    alias,
    lock === undefined ? script : lock.wrap(script, DEPLOY_GC_REMOTE_TIMEOUT_SEC),
    DEPLOY_GC_REMOTE_TIMEOUT_SEC,
    transport,
  );
  const settled = lock?.settle(result.raw.commandStderr);
  if (report !== undefined) {
    report.identity = result.identity;
    report.commandStderr = settled?.stderr ?? result.raw.commandStderr;
  }
  if (settled?.held) {
    throw errorFromInfo(settled.held, settled.held.data);
  }
  if (result.error !== null) {
    throw errorFromInfo(result.error);
  }
  const marks = result.raw.stdout
    .split('\n')
    .filter((line) => line.startsWith(`${GC_MARKER} `))
    .map((line) => line.split(' '));
  return {
    runs: marks
      .filter(([, , , status]) => status !== 'more')
      .map(([, run_id = '', size, status = '']) => ({ run_id, size_kb: Number(size), status })),
    more: marks.some(([, , , status]) => status === 'more'),
  };
}

/** Moves a recipe into `.archive/` under its own name, or a time-stamped one when that name is
 *  taken: an earlier archived copy is never overwritten. */
function archiveRecipe(dir: string, file: string): string {
  const archive = join(dir, ARCHIVE_DIR);
  mkdirSync(archive, { recursive: true, mode: 0o700 });
  const stem = file.slice(0, -'.toml'.length);
  let target = file;
  for (let attempt = 1; existsSync(join(archive, target)); attempt++) {
    target = `${stem}.${new Date().toISOString().replace(/[^0-9]/g, '')}-${attempt}.toml`;
  }
  renameSync(join(dir, file), join(archive, target));
  return `${ARCHIVE_DIR}/${target}`;
}

const GC_UNDO = `Move a file from ${ARCHIVE_DIR}/ back into the recipes directory to restore a recipe. Trimmed run records and removed host run directories (logs) cannot be restored.`;

/** The filesystem's code for a failed write; an error without one is not a write failure. */
function fsErrno(err: unknown): string {
  const code = (err as NodeJS.ErrnoException).code;
  if (typeof code !== 'string') {
    throw err;
  }
  return code;
}

const GC_WRITE_HINT =
  'Check that this user can write the directory the message names (for recipes also its .archive/, which must be a directory on the same filesystem) and that the disk has space, then run deploy gc again; what data lists as moved stays moved.';

async function runGc(
  ctx: OpContext,
  transport: TransportDeps | undefined,
  lock: RemoteLockHandle | undefined,
  report: RemoteReport | undefined,
): Promise<Record<string, unknown>> {
  const apply = !optBool(ctx, 'dry-run', false);
  const days = olderThanDays(ctx);
  const dir = userRecipesDir();
  // every run state file is read before anything changes, here or on the host
  pruneRunRecords(false);
  const mine = listRecipes(days).filter((entry) => entry.source === 'user');
  // the host first: a held lock or an unreachable host changes nothing here either
  const readHost = apply || optBool(ctx, GC_READ_HOST_ARG, false);
  const host =
    ctx.alias === '' || !readHost
      ? null
      : await pruneHostRuns(ctx.alias, days, apply, transport, lock, report);
  const archive: Array<Record<string, unknown>> = [];
  const skipped: Array<{ recipe: string; file: string; reason: string }> = [];
  let failed: { recipe: string; file: string; errno: string } | undefined;
  for (const entry of mine.filter((candidate) => candidate.stale)) {
    const { recipe, file, run_count, last_run, modified_at } = entry;
    const reason = entry.unreadable
      ? 'not readable as TOML, so its run history cannot be matched'
      : lstatSync(join(dir, file)).isSymbolicLink()
        ? 'a symbolic link'
        : null;
    if (reason !== null) {
      skipped.push({ recipe, file, reason });
      continue;
    }
    try {
      archive.push({
        recipe,
        file,
        run_count,
        last_run,
        modified_at,
        ...(apply ? { archived_to: archiveRecipe(dir, file) } : {}),
      });
    } catch (err) {
      failed = { recipe, file, errno: fsErrno(err) };
      break;
    }
  }
  // a failure from here on must still answer with what has already changed
  let runRecords: PrunedRecords[] = [];
  let trimError: unknown;
  if (failed === undefined) {
    try {
      runRecords = pruneRunRecords(apply);
    } catch (err) {
      trimError = err;
    }
  }
  const data = {
    dry_run: !apply,
    older_than_days: days,
    recipes_dir: dir,
    checked: mine.length,
    archive,
    skipped,
    ...(failed === undefined ? {} : { failed }),
    run_records: runRecords,
    host_runs: host,
    notes: [
      ...(apply ? [] : ['Dry run: nothing changed. Add --yes to apply.']),
      ...(host !== null
        ? []
        : ctx.alias === ''
          ? ['Run directories on hosts were not looked at; add --alias <alias> for one host.']
          : ['--dry-run opens no ssh; leave it (and --yes) out to list the host run directories.']),
      ...(failed === undefined
        ? []
        : [
            'Stopped at data.failed: later recipes were not tried and run records were not trimmed.',
          ]),
      ...(trimError === undefined ? [] : ['Run records may be only partly trimmed.']),
      'Run history is what this machine recorded since 0.4.0; a recipe with none is judged by its file age.',
    ],
    undo: GC_UNDO,
  };
  const hostFailed = host?.runs.filter((entry) => entry.status === 'failed').length ?? 0;
  if (failed === undefined && trimError === undefined && hostFailed === 0) {
    return data;
  }
  if (report !== undefined) {
    report.failureData = data;
  }
  const moved = apply ? archive.length : 0;
  if (failed !== undefined) {
    throw new OpError(
      'VALIDATION_ERROR',
      `recipe '${failed.recipe}' (${failed.file}) could not be moved to ${ARCHIVE_DIR}/ in the recipes directory ${dir} (${failed.errno}); ${moved} moved before it`,
      { hint: GC_WRITE_HINT },
    );
  }
  if (trimError instanceof OpError) {
    throw trimError;
  }
  if (trimError !== undefined) {
    throw new OpError(
      'VALIDATION_ERROR',
      `run records could not be trimmed in the sshepherd state directory (${fsErrno(trimError)}); ${moved} recipe(s) moved`,
      { hint: GC_WRITE_HINT },
    );
  }
  throw new OpError(
    'COMMAND_FAILED',
    `${hostFailed} run directories on the host were not removed`,
    {
      hint: 'data.host_runs names them; check their owner and permissions.',
    },
  );
}

/** Set by the CLI, never a flag: `deploy gc` without --yes or --dry-run also lists the host. */
export const GC_READ_HOST_ARG = 'read-host';

const deployGc: OpSpec<Record<string, unknown>> = {
  group: 'deploy',
  name: 'gc',
  summary:
    "Archive stale recipes into recipes/.archive/ and trim run state (a dry run unless --yes); --alias also removes that host's old run directories.",
  args: [
    OLDER_THAN_ARG,
    arg('alias', 'flag', false, 'Also prune the run directories on this ssh alias.'),
    DRY_RUN_ARG,
  ],
  mutating: true,
  ownDryRun: true,
  exposes: 'metadata',
  timeoutSec: DEPLOY_GC_REMOTE_TIMEOUT_SEC,
  output: 'raw',
  buildRemote: () => null,
  runLocal: (ctx, sshConfigPath, transport, lock, report) =>
    runGc(ctx, transport && { ...transport, sshConfigPath }, lock, report),
  shape: (parsed) => parsed as Record<string, unknown>,
  plan: () => ({
    remote_command: null,
    local_action: 'archive stale recipes and trim run state',
    undo: GC_UNDO,
  }),
};

export const deployOps = [
  deployList,
  deployGc,
  deployRun,
  deployWait,
  deployStatus,
  deployRollback,
  deployLogs,
  deployMigrate,
] as OpSpec[];
