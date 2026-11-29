import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import {
  HTTP_CONNECT_TIMEOUT_SEC,
  RECIPE_HTTP_PROBE_TIMEOUT_SEC,
  RECIPE_MAX_DURATION_SEC,
  RECIPE_MAX_HOSTS,
  RECIPE_MAX_LIST_ITEMS,
  RECIPE_MAX_PARAM_BYTES,
  RECIPE_MAX_PARAMS,
} from './limits.ts';
import { shellJoin, shq } from './quote.ts';
import { didYouMean } from './suggest.ts';
import { parseTomlFile } from './toml-parse.ts';
import { type OpContext, OpError } from './types.ts';

/**
 * Typed deploy-recipe steps (Kamal-style declarative, research.md §"deploy recipes").
 * `shell`/`migrate`/`compose` embed `run` verbatim into the remote shell — this is the
 * ONE named pressure valve for raw shell (research.md: "raw shell allowed only inside a
 * declared, named, versioned recipe step"), never quoted, because a step legitimately
 * contains shell syntax like `&&` or flags. Everything else (workdir, targets, urls) is
 * still routed through `shq`/`shellJoin` like every other op in the registry.
 */
export interface ShellStep {
  kind: 'shell';
  name: string;
  run: string;
  mutates: boolean;
  depends_on?: string;
}

export interface ComposeStep {
  kind: 'compose';
  name: string;
  run: string;
  depends_on?: string;
}

export interface MigrateStep {
  kind: 'migrate';
  name: string;
  run: string;
  depends_on?: string;
}

export interface HealthcheckStep {
  kind: 'healthcheck';
  name: string;
  target: string;
  timeout: string;
  depends_on?: string;
}

export interface HttpProbeStep {
  kind: 'http-probe';
  name: string;
  url: string;
  expect_status: number;
  retries: number;
  interval: number;
  depends_on?: string;
}

export interface WaitStep {
  kind: 'wait';
  name: string;
  seconds: number;
  depends_on?: string;
}

export type RecipeStep =
  | ShellStep
  | ComposeStep
  | MigrateStep
  | HealthcheckStep
  | HttpProbeStep
  | WaitStep;

export type RollbackSpec =
  | { strategy: 'previous-tag'; tag: string }
  | { strategy: 'compose-file'; file: string };

/** A param type a single value has; `list` holds items of one of the other types. */
export type RecipeScalarType =
  | { type: 'int'; min: number; max: number }
  | { type: 'enum'; values: string[] }
  | { type: 'duration' }
  | { type: 'string'; pattern: RegExp; source: string };

export type RecipeParamType =
  | RecipeScalarType
  | { type: 'path-under-workdir' }
  | { type: 'list'; items: RecipeScalarType };

export interface RecipeParam {
  name: string;
  spec: RecipeParamType;
  /** The value used when the call omits the param; `null` makes the param required. */
  default: string | null;
}

export interface Recipe {
  name: string;
  /** The one alias the recipe deploys to; empty for a format-2 recipe naming several, or any. */
  alias: string;
  workdir: string;
  description: string;
  steps: RecipeStep[];
  rollback: RollbackSpec | null;
  format: 1 | 2;
  /** Aliases the recipe may run on (`[alias]` for a single-alias header); `'*'` is any alias. */
  hosts: string[] | '*';
  params: RecipeParam[];
}

export interface PlanStep {
  name: string;
  kind: RecipeStep['kind'];
  mutates: boolean;
  depends_on: string | null;
  remote_command: string;
}

export interface DeployPlan {
  recipe: string;
  alias: string;
  workdir: string;
  steps: PlanStep[];
}

/** Overridable via `SSHEPHERD_RECIPE_PATH` for tests — mirrors targets.ts's SSHEPHERD_TARGETS_PATH override. */
export function resolveRecipePath(name: string): string {
  const override = process.env.SSHEPHERD_RECIPE_PATH;
  if (override && override.length > 0) {
    return override;
  }
  const inRepo = join(process.cwd(), '.sshepherd', `deploy.${name}.toml`);
  if (existsSync(inRepo)) {
    return inRepo;
  }
  return join(homedir(), '.config', 'sshepherd', 'recipes', `${name}.toml`);
}

/** Recipe names that resolve today: `.sshepherd/deploy.<name>.toml` in the working directory
 *  and `<name>.toml` in the user recipes directory — what a misspelt name is compared against. */
function listRecipeNames(): string[] {
  const names: string[] = [];
  const sources: Array<{ dir: string; pattern: RegExp }> = [
    { dir: join(process.cwd(), '.sshepherd'), pattern: /^deploy\.(.+)\.toml$/ },
    { dir: join(homedir(), '.config', 'sshepherd', 'recipes'), pattern: /^(.+)\.toml$/ },
  ];
  for (const { dir, pattern } of sources) {
    let files: string[] = [];
    try {
      files = readdirSync(dir);
    } catch {
      // a missing recipes directory just means no candidates from it
    }
    for (const file of files) {
      const name = pattern.exec(file)?.[1];
      if (name !== undefined) {
        names.push(name);
      }
    }
  }
  return names;
}

interface RawStep {
  name?: unknown;
  kind?: unknown;
  run?: unknown;
  mutates?: unknown;
  depends_on?: unknown;
  target?: unknown;
  timeout?: unknown;
  url?: unknown;
  expect_status?: unknown;
  retries?: unknown;
  interval?: unknown;
  seconds?: unknown;
}

function readDependsOn(raw: RawStep): string | undefined {
  return typeof raw.depends_on === 'string' && raw.depends_on.length > 0
    ? raw.depends_on
    : undefined;
}

function readStep(raw: unknown): RecipeStep {
  if (typeof raw !== 'object' || raw === null) {
    throw new Error('recipe step is not a table');
  }
  const r = raw as RawStep;
  const name = typeof r.name === 'string' && r.name.length > 0 ? r.name : null;
  if (!name) {
    throw new Error("recipe step is missing 'name'");
  }
  const kind = typeof r.kind === 'string' ? r.kind : '';
  const dependsOn = readDependsOn(r);

  switch (kind) {
    case 'shell': {
      const run = typeof r.run === 'string' ? r.run : '';
      if (!run) {
        throw new Error(`step '${name}': shell step needs 'run'`);
      }
      const mutates = typeof r.mutates === 'boolean' ? r.mutates : true;
      return { kind: 'shell', name, run, mutates, depends_on: dependsOn };
    }
    case 'compose': {
      const run = typeof r.run === 'string' ? r.run : '';
      if (!run) {
        throw new Error(`step '${name}': compose step needs 'run'`);
      }
      return { kind: 'compose', name, run, depends_on: dependsOn };
    }
    case 'migrate': {
      const run = typeof r.run === 'string' ? r.run : '';
      if (!run) {
        throw new Error(`step '${name}': migrate step needs 'run'`);
      }
      return { kind: 'migrate', name, run, depends_on: dependsOn };
    }
    case 'healthcheck': {
      const target = typeof r.target === 'string' ? r.target : '';
      if (!target) {
        throw new Error(`step '${name}': healthcheck step needs 'target'`);
      }
      const timeout = typeof r.timeout === 'string' && r.timeout.length > 0 ? r.timeout : '30s';
      return { kind: 'healthcheck', name, target, timeout, depends_on: dependsOn };
    }
    case 'http-probe': {
      const url = typeof r.url === 'string' ? r.url : '';
      if (!url) {
        throw new Error(`step '${name}': http-probe step needs 'url'`);
      }
      const expectStatus = typeof r.expect_status === 'number' ? r.expect_status : 200;
      const retries = typeof r.retries === 'number' ? r.retries : 3;
      const interval = typeof r.interval === 'number' ? r.interval : 5;
      return {
        kind: 'http-probe',
        name,
        url,
        expect_status: expectStatus,
        retries,
        interval,
        depends_on: dependsOn,
      };
    }
    case 'wait': {
      const seconds = typeof r.seconds === 'number' ? r.seconds : 0;
      if (seconds <= 0) {
        throw new Error(`step '${name}': wait step needs a positive 'seconds'`);
      }
      return { kind: 'wait', name, seconds, depends_on: dependsOn };
    }
    default:
      throw new Error(`step '${name}': unknown kind '${kind}'`);
  }
}

function readRollback(raw: unknown): RollbackSpec | null {
  if (typeof raw !== 'object' || raw === null) {
    return null;
  }
  const r = raw as Record<string, unknown>;
  const strategy = typeof r.strategy === 'string' ? r.strategy : '';
  if (strategy === 'previous-tag') {
    const tag = typeof r.tag === 'string' ? r.tag : '';
    if (!tag) {
      throw new Error("rollback strategy 'previous-tag' needs 'tag'");
    }
    return { strategy: 'previous-tag', tag };
  }
  if (strategy === 'compose-file') {
    const file = typeof r.file === 'string' ? r.file : '';
    if (!file) {
      throw new Error("rollback strategy 'compose-file' needs 'file'");
    }
    return { strategy: 'compose-file', file };
  }
  throw new Error(`rollback: unknown strategy '${strategy}'`);
}

/**
 * Declared-order-preserving topological sort: a step with `depends_on` is placed
 * immediately after the dependency is resolved, independent steps keep file order.
 * Rejects an unknown `depends_on` target and a dependency cycle — never silently drops
 * or guesses an order (the LMS gotcha: `migrate depends_on up` must sort after `up`
 * even when declared earlier in the file).
 */
export function resolveStepOrder(steps: RecipeStep[]): RecipeStep[] {
  const byName = new Map<string, RecipeStep>();
  for (const step of steps) {
    byName.set(step.name, step);
  }
  for (const step of steps) {
    if (step.depends_on !== undefined && !byName.has(step.depends_on)) {
      throw new Error(`recipe step '${step.name}' depends_on unknown step '${step.depends_on}'`);
    }
  }

  const resolved: RecipeStep[] = [];
  const visiting = new Set<string>();
  const visited = new Set<string>();

  function visit(step: RecipeStep): void {
    if (visited.has(step.name)) {
      return;
    }
    if (visiting.has(step.name)) {
      throw new Error(`recipe has a dependency cycle at step '${step.name}'`);
    }
    visiting.add(step.name);
    if (step.depends_on !== undefined) {
      const dep = byName.get(step.depends_on);
      if (dep) {
        visit(dep);
      }
    }
    visiting.delete(step.name);
    visited.add(step.name);
    resolved.push(step);
  }

  for (const step of steps) {
    visit(step);
  }
  return resolved;
}

/** Parses `'60s'`/`'2m'` into seconds — no other units, matches the TOML example's shape. */
function parseDurationSeconds(text: string): number {
  const match = /^(\d+)(s|m)?$/.exec(text.trim());
  if (!match) {
    throw new Error(`invalid duration '${text}' — expected e.g. '60s' or '2m'`);
  }
  const value = Number.parseInt(match[1] as string, 10);
  return match[2] === 'm' ? value * 60 : value;
}

function cdPrefix(workdir: string): string {
  return `cd ${shq(workdir)}`;
}

function healthcheckScript(target: string, timeoutSec: number): string {
  const t = shq(target);
  return (
    `to=${timeoutSec}; el=0; while true; do ` +
    `st=$(docker inspect --format '{{.State.Health.Status}}' ${t} 2>/dev/null || echo unknown); ` +
    `if [ "$st" = healthy ]; then exit 0; fi; ` +
    `el=$((el+2)); if [ "$el" -ge "$to" ]; then echo healthcheck-timeout >&2; exit 1; fi; ` +
    'sleep 2; done'
  );
}

/** The one curl every request on the host runs (`http get|send`, `wait for --until url:`, the
 *  http-probe step): bounded by `maxTime` (seconds, or shell text that expands to them), never
 *  through a proxy, http and https only. `flags` (output, method, body) go before `urlRef`. */
export function hostCurlCommand(urlRef: string, maxTime: string, flags: string): string {
  return `curl ${flags} --max-time ${maxTime} --connect-timeout ${HTTP_CONNECT_TIMEOUT_SEC} --noproxy '*' --proto '=http,https' ${urlRef}`;
}

/** The http-probe executor: prints the status code `urlRef` (shell text naming the URL) answers
 *  with, within `maxTime` seconds. */
export function httpStatusCommand(urlRef: string, maxTime: string): string {
  return hostCurlCommand(urlRef, maxTime, "-s -o /dev/null -w '%{http_code}'");
}

function httpProbeScript(
  url: string,
  expectStatus: number,
  retries: number,
  interval: number,
): string {
  const u = shq(url);
  return (
    `i=0; while [ "$i" -lt ${retries} ]; do ` +
    `code=$(${httpStatusCommand(u, String(RECIPE_HTTP_PROBE_TIMEOUT_SEC))} || echo 000); ` +
    `if [ "$code" = "${expectStatus}" ]; then exit 0; fi; ` +
    'i=$((i+1)); sleep ' +
    `${interval}; done; echo http-probe-failed >&2; exit 1`
  );
}

/** The unwrapped shell fragment for one step — combined with `&&` for a multi-step script. */
function buildStepInnerScript(step: RecipeStep, workdir: string): string {
  switch (step.kind) {
    case 'shell':
    case 'migrate':
      return `${cdPrefix(workdir)} && ${step.run}`;
    case 'compose':
      return `${cdPrefix(workdir)} && docker compose ${step.run}`;
    case 'healthcheck':
      return healthcheckScript(step.target, parseDurationSeconds(step.timeout));
    case 'http-probe':
      return httpProbeScript(step.url, step.expect_status, step.retries, step.interval);
    case 'wait':
      return `sleep ${step.seconds}`;
    default: {
      const exhaustiveCheck: never = step;
      throw new Error(`unhandled step kind: ${JSON.stringify(exhaustiveCheck)}`);
    }
  }
}

function stepMutates(step: RecipeStep): boolean {
  switch (step.kind) {
    case 'shell':
      return step.mutates;
    case 'compose':
    case 'migrate':
      return true;
    case 'healthcheck':
    case 'http-probe':
    case 'wait':
      return false;
    default: {
      const exhaustiveCheck: never = step;
      throw new Error(`unhandled step kind: ${JSON.stringify(exhaustiveCheck)}`);
    }
  }
}

/** Prefix of the marker a wrapped step echoes to STDOUT (never stderr — the transport
 *  discards stderr entirely) on failure, so the caller can attribute a `COMMAND_FAILED`
 *  to the step that actually failed. */
export const STEP_FAILURE_MARKER = '__SSHEPHERD_STEP_FAILED__';

/**
 * Wraps one step's inner script so a non-zero exit echoes a parseable failure marker
 * before aborting the `&&` chain (`exit 1` keeps the stop-on-first-failure semantics).
 * The marker text is built entirely from author-controlled recipe data (the step's own
 * declared index/kind/name) and passed to `echo` as a single `shq`-quoted argument, so
 * a step name containing shell metacharacters cannot break out of the wrapper.
 */
function wrapStepScript(inner: string, index: number, kind: string, name: string): string {
  const marker = `${STEP_FAILURE_MARKER} ${index} ${kind} ${name}`;
  return `{ ${inner} ; } || { echo ${shq(marker)}; exit 1; }`;
}

export interface FailedStep {
  index: number;
  kind: string;
  name: string;
}

/**
 * Recovers which step failed from the deploy script's captured STDOUT. Returns
 * `undefined` when no step wrapper fired (e.g. a transport-level failure that never
 * reached the remote script at all).
 */
export function parseFailedStepMarker(stdout: string): FailedStep | undefined {
  const pattern = new RegExp(`^${STEP_FAILURE_MARKER} (\\d+) (\\S+) (.+)$`, 'm');
  const match = pattern.exec(stdout);
  if (!match) {
    return undefined;
  }
  return { index: Number(match[1]), kind: match[2] as string, name: match[3] as string };
}

/** One ssh round trip for the whole recipe: every step wrapped + joined with `&&` so the
 *  first failure stops the rest and echoes a `STEP_FAILURE_MARKER` line identifying itself. */
export function buildRunScript(steps: RecipeStep[], workdir: string): string {
  const combined = steps
    .map((step, index) =>
      wrapStepScript(buildStepInnerScript(step, workdir), index, step.kind, step.name),
    )
    .join(' && ');
  return shellJoin(['sh', '-c', combined]);
}

/** Runs only the `migrate`-kind steps, in their already-resolved order (LMS: after `up`, never a bare `artisan migrate`). */
export function buildMigrateScript(steps: RecipeStep[], workdir: string): string {
  const migrateSteps = steps.filter((step): step is MigrateStep => step.kind === 'migrate');
  if (migrateSteps.length === 0) {
    throw new Error('recipe has no migrate steps');
  }
  return buildRunScript(migrateSteps, workdir);
}

/** Refuses when the recipe declares no `[rollback]` block — never infers a rollback. */
export function buildRollbackCommand(recipe: Recipe): string {
  if (!recipe.rollback) {
    throw new Error(
      `recipe '${recipe.name}' declares no [rollback] block — refusing to guess a rollback`,
    );
  }
  const cd = cdPrefix(recipe.workdir);
  if (recipe.rollback.strategy === 'previous-tag') {
    return shellJoin([
      'sh',
      '-c',
      `${cd} && IMAGE_TAG=${shq(recipe.rollback.tag)} docker compose up -d`,
    ]);
  }
  return shellJoin(['sh', '-c', `${cd} && docker compose -f ${shq(recipe.rollback.file)} up -d`]);
}

/** The dry-run plan: resolved order, exact remote command per step, which steps mutate — executes nothing. */
export function planRecipe(recipe: Recipe): DeployPlan {
  return {
    recipe: recipe.name,
    alias: recipe.alias,
    workdir: recipe.workdir,
    steps: recipe.steps.map((step) => ({
      name: step.name,
      kind: step.kind,
      mutates: stepMutates(step),
      depends_on: step.depends_on ?? null,
      remote_command: shellJoin(['sh', '-c', buildStepInnerScript(step, recipe.workdir)]),
    })),
  };
}

// ---------------------------------------------------------------------------
// format 2 — typed [params], ${name} substitution, multi-alias header
// ---------------------------------------------------------------------------

const PARAM_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,31}$/;

/** Fields each param type may carry beside `type`, `default` and `required`. */
const PARAM_FIELDS: Record<RecipeParamType['type'], string[]> = {
  int: ['min', 'max'],
  enum: ['values'],
  duration: [],
  string: ['pattern'],
  'path-under-workdir': [],
  list: ['items'],
};

const SCALAR_TYPES = new Set(['int', 'enum', 'duration', 'string']);

function isTable(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const SHELL_METACHARS = /[;&|`$<>(){}[\]*?!~#'"\\]/;

/** A NUL, line break, tab, escape or any other C0 control character, or DEL. */
function hasControlChar(value: string): boolean {
  return [...value].some((char) => {
    const code = char.codePointAt(0) ?? 0;
    return code <= 0x1f || code === 0x7f;
  });
}

function readParamType(
  where: string,
  raw: Record<string, unknown>,
  inList: boolean,
): RecipeParamType {
  const type = raw.type;
  if (typeof type !== 'string' || !Object.hasOwn(PARAM_FIELDS, type)) {
    throw new Error(
      `${where} has type ${JSON.stringify(type)}; expected one of ${Object.keys(PARAM_FIELDS).join(', ')}`,
    );
  }
  if (inList && !SCALAR_TYPES.has(type)) {
    throw new Error(
      `${where} is a list item of type ${type}; items are int, enum, duration or string`,
    );
  }
  const common = inList ? ['type'] : ['type', 'default', 'required'];
  const allowed = new Set([...common, ...(PARAM_FIELDS[type as RecipeParamType['type']] ?? [])]);
  const unknown = Object.keys(raw).filter((key) => !allowed.has(key));
  if (unknown.length > 0) {
    throw new Error(`${where} has unknown field(s) ${unknown.join(', ')} for type ${type}`);
  }
  if (type === 'int') {
    const min = raw.min ?? 0;
    const max = raw.max ?? Number.MAX_SAFE_INTEGER;
    if (
      typeof min !== 'number' ||
      typeof max !== 'number' ||
      !Number.isSafeInteger(min) ||
      !Number.isSafeInteger(max) ||
      min < 0 ||
      min > max
    ) {
      throw new Error(`${where} needs whole numbers 0 <= min <= max`);
    }
    return { type, min, max };
  }
  if (type === 'enum') {
    const values = raw.values;
    if (
      !Array.isArray(values) ||
      values.length === 0 ||
      values.some(
        (value) =>
          typeof value !== 'string' ||
          value.length === 0 ||
          value.startsWith('-') ||
          value.includes(',') ||
          hasControlChar(value),
      )
    ) {
      throw new Error(
        `${where}.values must be a non-empty list of non-empty strings, none starting with - or holding a comma or control character`,
      );
    }
    return { type, values: values as string[] };
  }
  if (type === 'string') {
    const source = raw.pattern;
    if (typeof source !== 'string' || source.length === 0) {
      throw new Error(`${where} is type string, which needs a pattern (anchored ^...$)`);
    }
    if (!source.startsWith('^') || !source.endsWith('$') || source.endsWith('\\$')) {
      throw new Error(`${where}.pattern must be anchored: start with ^ and end with $`);
    }
    let pattern: RegExp;
    try {
      pattern = new RegExp(`^(?:${source})$`, 'u');
    } catch {
      throw new Error(`${where}.pattern is not a valid regular expression`);
    }
    return { type, pattern, source };
  }
  if (type === 'list') {
    if (!isTable(raw.items)) {
      throw new Error(
        `${where}.items must be a table naming the item type, e.g. { type = "enum", values = [...] }`,
      );
    }
    return { type, items: readParamType(`${where}.items`, raw.items, true) as RecipeScalarType };
  }
  if (type === 'duration') {
    return { type };
  }
  return { type: 'path-under-workdir' };
}

function describeType(spec: RecipeParamType): string {
  switch (spec.type) {
    case 'int':
      return `int from ${spec.min} to ${spec.max}`;
    case 'enum':
      return `one of ${spec.values.join(', ')}`;
    case 'duration':
      return `duration such as 30s, 5m or 2h (at most ${RECIPE_MAX_DURATION_SEC}s)`;
    case 'string':
      return `string matching ${spec.source}`;
    case 'path-under-workdir':
      return 'path under the workdir';
    case 'list':
      return `comma-separated list of ${describeType(spec.items)}`;
    default: {
      const exhaustiveCheck: never = spec;
      throw new Error(`unhandled param type: ${JSON.stringify(exhaustiveCheck)}`);
    }
  }
}

function badParam(name: string, problem: string, spec: RecipeParamType): OpError {
  return new OpError(
    'INVALID_ARGS',
    `--param ${name}: ${problem}; expected ${describeType(spec)}`,
    {
      hint: `Pass --param ${name}=<${describeType(spec)}>.`,
    },
  );
}

/** One word's universal gates, then its type: never empty, never an option, never a control
 *  character (the same rules `exec` holds a value to, research A7). */
function checkScalar(
  name: string,
  value: string,
  spec: RecipeParamType,
  item: RecipeScalarType | null,
): void {
  const own = item ?? spec;
  if (value.length === 0) {
    throw badParam(name, item ? 'a list item is empty' : 'the value is empty', spec);
  }
  if (value.startsWith('-')) {
    throw badParam(
      name,
      "the value starts with '-', so a command would read it as an option",
      spec,
    );
  }
  switch (own.type) {
    case 'int': {
      const number = /^(0|[1-9][0-9]{0,15})$/.test(value) ? Number(value) : Number.NaN;
      if (!(number >= own.min && number <= own.max)) {
        throw badParam(name, `'${value}' is not a whole number in range`, spec);
      }
      return;
    }
    case 'enum':
      if (!own.values.includes(value)) {
        throw badParam(name, `'${value}' is not a declared value`, spec);
      }
      return;
    case 'duration': {
      const match = /^(0|[1-9][0-9]{0,9})(s|m|h)$/.exec(value);
      const unit = match?.[2] === 'h' ? 3600 : match?.[2] === 'm' ? 60 : 1;
      const seconds = match ? Number(match[1]) * unit : Number.NaN;
      if (!(seconds <= RECIPE_MAX_DURATION_SEC)) {
        throw badParam(name, `'${value}' is not a duration in range`, spec);
      }
      return;
    }
    case 'string':
      if (!own.pattern.test(value)) {
        throw badParam(name, 'the value does not match the declared pattern', spec);
      }
      return;
    default:
      return;
  }
}

function checkPathUnderWorkdir(
  name: string,
  value: string,
  workdir: string,
  spec: RecipeParamType,
): void {
  const root = workdir.replace(/\/+$/, '');
  if (value.split('/').some((part) => part === '..' || part === '.')) {
    throw badParam(name, 'the path must not contain a . or .. segment', spec);
  }
  if (value.startsWith('/') && value !== root && !value.startsWith(`${root}/`)) {
    throw badParam(name, `the path is outside the workdir ${workdir}`, spec);
  }
}

/** Checks one value against its param and returns the words it fills: one for a scalar, one per
 *  item for a list. */
function paramWords(param: RecipeParam, value: string, workdir: string): string[] {
  const { name, spec } = param;
  const bytes = Buffer.byteLength(value, 'utf8');
  if (bytes > RECIPE_MAX_PARAM_BYTES) {
    throw badParam(
      name,
      `the value is ${bytes} bytes; the limit is ${RECIPE_MAX_PARAM_BYTES}`,
      spec,
    );
  }
  if (hasControlChar(value)) {
    throw badParam(name, 'the value contains a NUL, line break or other control character', spec);
  }
  if (SHELL_METACHARS.test(value)) {
    throw badParam(
      name,
      'the value contains a shell metacharacter (; & | ` $ < > ( ) { } [ ] * ? ! ~ #, a quote or a backslash)',
      spec,
    );
  }
  if (spec.type === 'list') {
    const items = value.split(',');
    if (items.length > RECIPE_MAX_LIST_ITEMS) {
      throw badParam(name, `${items.length} items; the limit is ${RECIPE_MAX_LIST_ITEMS}`, spec);
    }
    for (const item of items) {
      checkScalar(name, item, spec, spec.items);
    }
    return items;
  }
  checkScalar(name, value, spec, null);
  if (spec.type === 'path-under-workdir') {
    checkPathUnderWorkdir(name, value, workdir, spec);
  }
  return [value];
}

function readParams(recipeName: string, raw: unknown, workdir: string): RecipeParam[] {
  if (raw === undefined) {
    return [];
  }
  if (!isTable(raw)) {
    throw new Error(`recipe '${recipeName}': [params] must be a table of param tables`);
  }
  const names = Object.keys(raw);
  if (names.length > RECIPE_MAX_PARAMS) {
    throw new Error(
      `recipe '${recipeName}' declares ${names.length} params; the limit is ${RECIPE_MAX_PARAMS}`,
    );
  }
  return names.map((name) => {
    const where = `recipe '${recipeName}' [params.${name}]`;
    const entry = raw[name];
    if (!PARAM_NAME.test(name) || !isTable(entry)) {
      throw new Error(`${where} must be a table named with letters, digits and _ (at most 32)`);
    }
    const spec = readParamType(where, entry, false);
    const fallback = entry.default;
    if (fallback !== undefined && typeof fallback !== 'string' && typeof fallback !== 'number') {
      throw new Error(`${where}.default must be a string or a number`);
    }
    const required = entry.required;
    if (required !== undefined && typeof required !== 'boolean') {
      throw new Error(`${where}.required must be true or false`);
    }
    if (required === true && fallback !== undefined) {
      throw new Error(`${where} is required and has a default; drop one of them`);
    }
    if (required === false && fallback === undefined) {
      throw new Error(`${where} is not required, so it needs a default`);
    }
    const param: RecipeParam = {
      name,
      spec,
      default: fallback === undefined ? null : String(fallback),
    };
    if (param.default !== null) {
      try {
        paramWords(param, param.default, workdir);
      } catch (err) {
        throw new Error(
          `${where}.default is refused: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
    return param;
  });
}

type TemplatePart = { text: string } | { param: string };

/** `${name}` is a param, `$${...}` a literal `${...}`, `${env:KEY}` is left for the http step;
 *  any other `$` is shell text. */
const TEMPLATE_TOKEN = /\$\$\{|\$\{([^}]*)\}/g;

function parseTemplate(text: string, where: string): TemplatePart[] {
  const parts: TemplatePart[] = [];
  let last = 0;
  for (const match of text.matchAll(TEMPLATE_TOKEN)) {
    parts.push({ text: text.slice(last, match.index) });
    last = match.index + match[0].length;
    const inner = match[1];
    if (inner === undefined) {
      parts.push({ text: '${' });
    } else if (inner.startsWith('env:')) {
      parts.push({ text: match[0] });
    } else if (PARAM_NAME.test(inner)) {
      parts.push({ param: inner });
    } else {
      throw new Error(
        `${where} has \${${inner}}, which is not a param reference; write $\${${inner}} for a literal \${${inner}}`,
      );
    }
  }
  parts.push({ text: text.slice(last) });
  return parts;
}

/** The fields of a step that take `${name}`: `run` is shell text, so each word lands `shq`-quoted;
 *  `target` and `url` are quoted whole later, so a scalar value lands inside that one word. */
function templateFields(step: RecipeStep): Array<{ field: string; text: string; shell: boolean }> {
  switch (step.kind) {
    case 'shell':
    case 'compose':
    case 'migrate':
      return [{ field: 'run', text: step.run, shell: true }];
    case 'healthcheck':
      return [{ field: 'target', text: step.target, shell: false }];
    case 'http-probe':
      return [{ field: 'url', text: step.url, shell: false }];
    default:
      return [];
  }
}

type ShellFrameKind = 'sq' | 'dq' | 'cmdsub' | 'backtick' | 'arith' | 'brace';

const SHELL_FRAME_LABEL: Record<ShellFrameKind, string> = {
  sq: "inside '...'",
  dq: 'inside "..."',
  cmdsub: 'inside $(...)',
  backtick: 'inside backticks',
  arith: 'inside $((...))',
  brace: `inside \${...}`,
};

const REPARSING_SHELLS = new Set(['sh', 'bash', 'dash', 'ash', 'zsh', 'ksh']);
const REPARSING_COMMANDS = new Set(['eval', 'ssh', 'xargs', 'watch']);
const RUNS_COMMAND_FLAG = /^-[A-Za-z]*c[A-Za-z]*$/;
const SUDO_SHELL_FLAG = /^-[A-Za-z]*[si][A-Za-z]*$/;
const PARAM_MARK = '\u0000';

/** Why a simple command hands its words to a second shell parse, or null when it does not. */
function reparseReason(words: string[]): string | null {
  for (let at = 0; at < words.length; at += 1) {
    const word = words[at] as string;
    const name = word.slice(word.lastIndexOf('/') + 1);
    const rest = words.slice(at + 1);
    if (REPARSING_COMMANDS.has(name)) {
      return `runs ${name}`;
    }
    const runsFlag = rest.some((next) => RUNS_COMMAND_FLAG.test(next));
    if (REPARSING_SHELLS.has(name)) {
      if (runsFlag) {
        return `runs ${name} -c`;
      }
      if (rest.every((next) => next.startsWith('-') || next.startsWith('+'))) {
        return `runs ${name} reading its script from stdin`;
      }
    }
    if (word.includes('$') && runsFlag) {
      return 'runs a command named by an expansion with -c';
    }
    if (
      (name === 'su' || name === 'runuser') &&
      (runsFlag || rest.some((next) => next === '--command' || next.startsWith('--command=')))
    ) {
      return `runs ${name} -c`;
    }
    if (
      name === 'sudo' &&
      rest.some((next) => SUDO_SHELL_FLAG.test(next) || next === '--shell' || next === '--login')
    ) {
      return 'runs sudo -s or -i';
    }
  }
  return null;
}

/**
 * Load-time position rule for a `run`: a POSIX-sh quote-state scan that accepts `${name}` only as
 * part of a plain unquoted word, and refuses it anywhere in a field whose command re-parses an
 * argument as shell. Anything the scan does not follow (an unterminated quote, a heredoc) refuses.
 */
function checkShellPlacement(parts: TemplatePart[], where: string): void {
  const cells: Array<string | { param: string }> = [];
  for (const part of parts) {
    if ('param' in part) {
      cells.push(part);
    } else {
      cells.push(...part.text);
    }
  }
  const firstParam = parts.find((part): part is { param: string } => 'param' in part);
  const named = `\${${firstParam?.param ?? ''}}`;
  function refuse(problem: string): never {
    throw new Error(
      `${where} ${problem}; a param must be a plain unquoted word (the value is quoted for you) and must never reach a nested shell`,
    );
  }
  const frames: Array<{ kind: ShellFrameKind; depth: number }> = [];
  const commands: string[][] = [[]];
  const savedWords: string[] = [];
  let word = '';
  const endWord = (): void => {
    if (word !== '') {
      (commands[commands.length - 1] as string[]).push(word);
    }
    word = '';
  };
  const endCommand = (): void => {
    endWord();
    commands.push([]);
  };
  const enterCommand = (kind: 'cmdsub' | 'backtick'): void => {
    savedWords.push(`${word}$`);
    word = '';
    commands.push([]);
    frames.push({ kind, depth: 0 });
  };
  const leaveCommand = (): void => {
    endCommand();
    frames.pop();
    word = savedWords.pop() ?? '';
  };

  for (let i = 0; i < cells.length; i += 1) {
    const cell = cells[i] as string | { param: string };
    if (typeof cell !== 'string') {
      const frame = frames[frames.length - 1];
      if (frame !== undefined) {
        refuse(
          `has \${${cell.param}} ${SHELL_FRAME_LABEL[frame.kind]}, where the shell would read its value as code`,
        );
      }
      word += PARAM_MARK;
      continue;
    }
    const frame = frames[frames.length - 1];
    const next = cells[i + 1];
    if (frame?.kind === 'sq') {
      if (cell === "'") {
        frames.pop();
      } else {
        word += cell;
      }
      continue;
    }
    if (cell === '\\') {
      if (next === undefined) {
        refuse('ends with a backslash');
      }
      if (typeof next !== 'string') {
        refuse(`has a backslash right before \${${next.param}}, which would escape its quoting`);
      }
      word += next;
      i += 1;
      continue;
    }
    if (cell === '$') {
      if (next !== undefined && typeof next !== 'string') {
        refuse(`has a $ right before \${${next.param}}, which would change how its value is read`);
      }
      if (next === '(' && cells[i + 2] === '(') {
        frames.push({ kind: 'arith', depth: 0 });
        word += '$';
        i += 2;
      } else if (next === '(') {
        enterCommand('cmdsub');
        i += 1;
      } else if (next === '{') {
        frames.push({ kind: 'brace', depth: 0 });
        word += '$';
        i += 1;
      } else {
        word += cell;
      }
      continue;
    }
    if (cell === '`') {
      if (frame?.kind === 'backtick') {
        leaveCommand();
      } else {
        enterCommand('backtick');
      }
      continue;
    }
    if (cell === '"') {
      if (frame?.kind === 'dq') {
        frames.pop();
      } else {
        frames.push({ kind: 'dq', depth: 0 });
      }
      continue;
    }
    if (frame?.kind === 'dq') {
      word += cell;
      continue;
    }
    if (cell === "'") {
      frames.push({ kind: 'sq', depth: 0 });
      continue;
    }
    if (frame?.kind === 'brace') {
      if (cell === '}') {
        frames.pop();
      } else {
        word += cell;
      }
      continue;
    }
    if (frame?.kind === 'arith') {
      if (cell === '(') {
        frame.depth += 1;
      } else if (cell === ')' && frame.depth > 0) {
        frame.depth -= 1;
      } else if (cell === ')' && next === ')') {
        frames.pop();
        i += 1;
      } else if (cell === ')') {
        refuse('has a $(( that does not close with ))');
      }
      word += cell;
      continue;
    }
    if (frame?.kind === 'cmdsub' && cell === ')' && frame.depth === 0) {
      leaveCommand();
      continue;
    }
    if (frame?.kind === 'cmdsub' && (cell === '(' || cell === ')')) {
      frame.depth += cell === '(' ? 1 : -1;
    }
    if (cell === '<' && next === '<') {
      refuse(`has a heredoc or here-string beside ${named}`);
    }
    if (cell === ' ' || cell === '\t' || cell === '<' || cell === '>') {
      endWord();
    } else if (';&|()\n'.includes(cell)) {
      endCommand();
    } else {
      word += cell;
    }
  }
  const open = frames[frames.length - 1];
  if (open !== undefined) {
    refuse(`has an unterminated ${SHELL_FRAME_LABEL[open.kind].replace('inside ', '')}`);
  }
  endCommand();
  for (const command of commands) {
    const reason = reparseReason(command);
    if (reason !== null) {
      refuse(`uses ${named} in a command that ${reason}, which re-parses its arguments as shell`);
    }
  }
}

/** Load-time check: every `${name}` names a declared param, and a list fills only a `run`. */
function checkTemplates(recipeName: string, steps: RecipeStep[], params: RecipeParam[]): void {
  const byName = new Map(params.map((param) => [param.name, param]));
  for (const step of steps) {
    for (const { field, text, shell } of templateFields(step)) {
      const where = `recipe '${recipeName}' step '${step.name}' ${field}`;
      const parts = parseTemplate(text, where);
      for (const part of parts) {
        if (!('param' in part)) {
          continue;
        }
        const param = byName.get(part.param);
        if (param === undefined) {
          throw new Error(
            `${where} uses \${${part.param}}, which [params] does not declare (declared: ${[...byName.keys()].join(', ') || 'none'})`,
          );
        }
        if (!shell && param.spec.type === 'list') {
          throw new Error(
            `${where} uses list param \${${part.param}}; a list fills only a run command`,
          );
        }
      }
      if (shell && parts.some((part) => 'param' in part)) {
        checkShellPlacement(parts, where);
      }
    }
  }
}

function renderTemplate(text: string, words: Map<string, string[]>, shell: boolean): string {
  return parseTemplate(text, text)
    .map((part) => {
      if (!('param' in part)) {
        return part.text;
      }
      const filled = words.get(part.param) ?? [];
      return shell ? filled.map(shq).join(' ') : filled.join('');
    })
    .join('');
}

function renderStep(step: RecipeStep, words: Map<string, string[]>): RecipeStep {
  switch (step.kind) {
    case 'shell':
    case 'compose':
    case 'migrate':
      return { ...step, run: renderTemplate(step.run, words, true) };
    case 'healthcheck':
      return { ...step, target: renderTemplate(step.target, words, false) };
    case 'http-probe':
      return { ...step, url: renderTemplate(step.url, words, false) };
    default:
      return step;
  }
}

/** `--param` arrives as a JSON list of `name=value` strings (the CLI packs every repeated flag). */
function readParamPairs(raw: string | null): string[] {
  if (raw === null) {
    return [];
  }
  let given: unknown = null;
  try {
    given = JSON.parse(raw);
  } catch {
    // not the CLI's packed list; refused below
  }
  if (!Array.isArray(given) || given.some((item) => typeof item !== 'string')) {
    throw new OpError('INVALID_ARGS', '--param must be name=value', {
      hint: 'Pass one --param name=value per param.',
    });
  }
  return given as string[];
}

function readGivenValues(recipe: Recipe, pairs: string[]): Map<string, string> {
  const declared = recipe.params.map((param) => param.name);
  const takes = `'${recipe.name}' takes ${declared.join(', ') || 'no params'}`;
  if (pairs.length > RECIPE_MAX_PARAMS) {
    throw new OpError(
      'INVALID_ARGS',
      `${pairs.length} --param values given; the limit is ${RECIPE_MAX_PARAMS}`,
      {
        hint: `${takes}.`,
      },
    );
  }
  const values = new Map<string, string>();
  for (const pair of pairs) {
    const at = pair.indexOf('=');
    const name = at < 0 ? pair : pair.slice(0, at);
    if (at < 0 || !PARAM_NAME.test(name)) {
      throw new OpError('INVALID_ARGS', '--param must be name=value', { hint: `${takes}.` });
    }
    if (!declared.includes(name)) {
      throw new OpError('INVALID_ARGS', `recipe '${recipe.name}' declares no param '${name}'`, {
        hint: `${takes}.`,
        did_you_mean: didYouMean(name, declared),
      });
    }
    if (values.has(name)) {
      throw new OpError('INVALID_ARGS', `--param ${name} is given twice`, {
        hint: 'Pass each param once.',
      });
    }
    values.set(name, pair.slice(at + 1));
  }
  return values;
}

/**
 * Binds a loaded recipe to one call: the alias it runs on and its `--param` values (`paramArg`,
 * the CLI's packed JSON list). A format-1 recipe comes back unchanged and refuses any param; a
 * format-2 one has every `${name}` filled, each value through `shq` in a `run`. `forRun` refuses
 * a `path-under-workdir` param, whose host-side check is not built yet; a plan may still show it.
 */
export function bindRecipe(
  recipe: Recipe,
  alias: string,
  paramArg: string | null,
  forRun: boolean,
): Recipe {
  const pairs = readParamPairs(paramArg);
  if (recipe.format === 1) {
    if (pairs.length > 0) {
      throw new OpError(
        'INVALID_ARGS',
        `recipe '${recipe.name}' is format 1; format-1 recipes take no params`,
        {
          hint: 'Drop --param, or move the recipe to format = 2 with a [params] table (references/recipes-v2.md).',
        },
      );
    }
    return recipe;
  }
  const given = readGivenValues(recipe, pairs);
  const words = new Map<string, string[]>();
  for (const param of recipe.params) {
    const value = given.get(param.name) ?? param.default;
    if (value === null) {
      throw new OpError(
        'INVALID_ARGS',
        `recipe '${recipe.name}' needs --param ${param.name}=<value>`,
        {
          hint: `${param.name} is required: ${describeType(param.spec)}.`,
        },
      );
    }
    words.set(param.name, paramWords(param, value, recipe.workdir));
  }
  const pathParam = recipe.params.find((param) => param.spec.type === 'path-under-workdir');
  if (forRun && pathParam !== undefined) {
    throw new OpError(
      'VALIDATION_ERROR',
      `recipe '${recipe.name}' declares path param '${pathParam.name}'; path params arrive in the next release step, so it cannot run yet`,
      {
        hint: 'Run it with --dry-run to see the plan, or retype the param as string with a pattern.',
      },
    );
  }
  return { ...recipe, alias, steps: recipe.steps.map((step) => renderStep(step, words)) };
}

/** The alias a call runs a recipe on: the CLI's `--alias` when given, which must be one the recipe
 *  names; otherwise the recipe's only alias. Never a fan-out over several. */
export function resolveRecipeAlias(recipe: Recipe, given: string | undefined): string {
  const named = recipe.hosts === '*' ? [] : recipe.hosts;
  if (given === undefined) {
    if (named.length === 1) {
      return named[0] as string;
    }
    throw new OpError(
      'INVALID_ARGS',
      `recipe '${recipe.name}' runs on several aliases; pass --alias <alias>`,
      {
        hint:
          recipe.hosts === '*'
            ? 'The recipe runs on any alias; name the one to use with --alias.'
            : `Pass --alias with one of: ${named.join(', ')}.`,
      },
    );
  }
  if (recipe.hosts !== '*' && !named.includes(given)) {
    throw new OpError('INVALID_ARGS', `recipe '${recipe.name}' does not run on alias '${given}'`, {
      hint: `Pass --alias with one of: ${named.join(', ')}.`,
      did_you_mean: didYouMean(given, named),
    });
  }
  return given;
}

function readFormat(name: string, raw: unknown): 1 | 2 {
  if (raw === undefined || raw === 1) {
    return 1;
  }
  if (raw === 2) {
    return 2;
  }
  throw new Error(`recipe '${name}' has format ${JSON.stringify(raw)}; expected 1 or 2`);
}

/** The format-2 header: `alias = "<one>"`, `alias = "*"` (any alias), or `hosts = [...]`. */
function readHosts(name: string, parsed: Record<string, unknown>): string[] | '*' {
  const { alias, hosts } = parsed;
  if (alias !== undefined && hosts !== undefined) {
    throw new Error(`recipe '${name}' sets both 'alias' and 'hosts'; use one`);
  }
  if (hosts !== undefined) {
    if (
      !Array.isArray(hosts) ||
      hosts.length === 0 ||
      hosts.some((host) => typeof host !== 'string' || host.length === 0 || host === '*')
    ) {
      throw new Error(`recipe '${name}': 'hosts' must be a non-empty list of alias names`);
    }
    if (hosts.length > RECIPE_MAX_HOSTS) {
      throw new Error(
        `recipe '${name}' names ${hosts.length} hosts; the limit is ${RECIPE_MAX_HOSTS}`,
      );
    }
    return [...new Set(hosts as string[])];
  }
  if (typeof alias !== 'string' || alias.length === 0) {
    throw new Error(`recipe '${name}' is missing 'alias'`);
  }
  return alias === '*' ? '*' : [alias];
}

/** Loads + validates a recipe TOML into a typed `Recipe` with steps already dependency-ordered. */
export function loadRecipe(name: string, path?: string): Recipe {
  const resolvedPath = path ?? resolveRecipePath(name);
  let text: string;
  try {
    text = readFileSync(resolvedPath, 'utf8');
  } catch {
    throw new OpError('VALIDATION_ERROR', `recipe '${name}' not found`, {
      hint: 'Use a recipe name that exists, or create it with setup deploy-recipe scaffold.',
      did_you_mean: didYouMean(name, listRecipeNames()),
    });
  }
  const parsed = parseTomlFile(
    text,
    `recipe '${name}'`,
    'Fix the line the message names in the recipe file (SSHEPHERD_RECIPE_PATH, else .sshepherd/deploy.<name>.toml, else ~/.config/sshepherd/recipes/<name>.toml), then run the command again.',
  );
  const recipeName = typeof parsed.name === 'string' && parsed.name.length > 0 ? parsed.name : name;
  const format = readFormat(name, parsed.format);
  const hosts = format === 2 ? readHosts(name, parsed) : null;
  const alias =
    hosts === null
      ? typeof parsed.alias === 'string'
        ? parsed.alias
        : ''
      : hosts !== '*' && hosts.length === 1
        ? (hosts[0] as string)
        : '';
  const workdir = typeof parsed.workdir === 'string' ? parsed.workdir : '';
  const description = typeof parsed.description === 'string' ? parsed.description : '';
  if (hosts === null && !alias) {
    throw new Error(`recipe '${name}' is missing 'alias'`);
  }
  if (!workdir) {
    throw new Error(`recipe '${name}' is missing 'workdir'`);
  }

  const rawSteps = Array.isArray(parsed.step) ? parsed.step : [];
  if (rawSteps.length === 0) {
    throw new Error(`recipe '${name}' has no steps`);
  }
  const steps = rawSteps.map(readStep);

  const seenNames = new Set<string>();
  for (const step of steps) {
    if (seenNames.has(step.name)) {
      throw new Error(`recipe '${name}' has duplicate step '${step.name}'`);
    }
    seenNames.add(step.name);
  }

  const orderedSteps = resolveStepOrder(steps);
  const rollback = readRollback(parsed.rollback);
  const params = format === 2 ? readParams(name, parsed.params, workdir) : [];
  if (format === 2) {
    checkTemplates(name, orderedSteps, params);
  }

  return {
    name: recipeName,
    alias,
    workdir,
    description,
    steps: orderedSteps,
    rollback,
    format,
    hosts: hosts ?? [alias],
    params,
  };
}

/**
 * Resolves a recipe name into the `OpContext` a `deploy`/`config` op's `buildRemote`
 * reads — `ctx.alias` becomes the recipe's ssh alias, mirroring `buildDbOpContext`
 * (targets.ts). `buildRemote`/`runLocal` reload the recipe fresh via `ctx.args.recipe`
 * (same resolution path), so no step data needs to be flattened into `ctx.args`.
 */
export function buildDeployOpContext(
  recipeName: string,
  extraArgs: Record<string, string | boolean>,
  path?: string,
): OpContext {
  const recipe = loadRecipe(recipeName, path);
  return {
    alias: resolveRecipeAlias(
      recipe,
      typeof extraArgs.alias === 'string' ? extraArgs.alias : undefined,
    ),
    args: { ...extraArgs, recipe: recipeName },
  };
}
