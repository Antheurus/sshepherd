import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { configDir } from './config-dir.ts';
import { SHELL_PROGRAMS } from './known-writes.ts';
import {
  DB_EXEC_MAX_SQL_BYTES,
  DB_QUERY_MAX_ROWS,
  DEPLOY_BUILD_LOG_HEAD_BYTES,
  DEPLOY_BUILD_LOG_TAIL_BYTES,
  DEPLOY_TIMEOUT_SEC,
  HTTP_CONNECT_TIMEOUT_SEC,
  RECIPE_HTTP_PROBE_TIMEOUT_SEC,
  RECIPE_MAX_DURATION_SEC,
  RECIPE_MAX_HOSTS,
  RECIPE_MAX_LIST_ITEMS,
  RECIPE_MAX_PARAM_BYTES,
  RECIPE_MAX_PARAMS,
  RECIPE_SCRIPT_MAX_BYTES,
  RECIPE_SQL_MAX_ROWS,
  RECIPE_SQL_TIMEOUT_SEC,
  RECIPE_UPLOAD_MAX_BYTES,
  RECIPE_WAIT_UNTIL_TIMEOUT_SEC,
  WAIT_POLL_INTERVAL_SEC,
} from './limits.ts';
import { shellJoin, shq } from './quote.ts';
import { STEP_STATUS_MARKER } from './runs.ts';
import {
  hasControlChar,
  ownerWalkHelpers,
  pathUnderRoot,
  SHELL_METACHARS,
} from './shell-values.ts';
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
  /** Format 2: `run` was read from this file (`script = "..."`), pinned by its sha256. */
  script?: LocalFile;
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
  /** Shell text; empty for the `service` + `args` form. */
  run: string;
  depends_on?: string;
  script?: LocalFile;
  /** Format 2: `docker compose run --rm <service> <args...>` in place of `run`. */
  service?: string;
  args?: string[];
}

/** A file under the recipe's directory, read when the recipe loads and pinned by its sha256. */
export interface LocalFile {
  /** As the recipe wrote it, relative to the recipe file's directory. */
  path: string;
  abs: string;
  sha256: string;
  size_bytes: number;
}

export interface UploadStep {
  kind: 'upload';
  name: string;
  source: LocalFile;
  /** A path under `workdir`: relative to it, or absolute inside it. */
  dest: string;
  /** Octal permission bits; null keeps an overwritten file's bits, or 0644 for a new one. */
  mode: string | null;
  depends_on?: string;
}

export interface ImageLoadStep {
  kind: 'image-load';
  name: string;
  source: LocalFile;
  depends_on?: string;
}

export interface SnapshotTagStep {
  kind: 'snapshot-tag';
  name: string;
  /** An image reference with its tag (`repo:tag`), or a compose service name. */
  image: string;
  depends_on?: string;
}

export interface RecreateStep {
  kind: 'recreate';
  name: string;
  services: string[];
  depends_on?: string;
}

export interface BuildStep {
  kind: 'build';
  name: string;
  services: string[];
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

/** A step that runs one of sshepherd's own on-host executors (`db query` / `db exec`, `http`,
 *  `wait for`, `env keys`). Its script needs the pg target, the http allowlist and the run's id, so
 *  ops/deploy.ts resolves it into `remote` before the step is planned or run. */
interface HostExecutorStep {
  name: string;
  depends_on?: string;
  /** The step's shell, set by `resolveHostSteps` (ops/deploy.ts); unset straight after loading. */
  remote?: string;
}

export interface SqlStep extends HostExecutorStep {
  kind: 'sql';
  /** A pg-target name from targets.toml, as `db query` and `db exec` take it. */
  target: string;
  /** The SQL text: written inline as `query`, or read from `file` under the recipe's directory. */
  query: string;
  file?: LocalFile;
  mode: 'read' | 'write';
  max_rows: number;
  timeout: number;
}

export interface HttpStepHeader {
  name: string;
  /** Text before the value: `Bearer ` for `Authorization = "Bearer ${env:KEY}"`, else empty. */
  prefix: string;
  /** The workdir `.env` key whose value fills the header on the host. */
  key: string;
}

export interface HttpStep extends HostExecutorStep {
  kind: 'http';
  url: string;
  method: 'GET' | 'HEAD' | 'POST';
  expect: number;
  /** A dot path (`data.items.0.id`) into the JSON body, copied into the step's result. */
  extract: string | null;
  header: HttpStepHeader | null;
  json: string | null;
}

/** `url:` and `port-open:` are `wait for --until` conditions; `file:` waits for a path under the
 *  workdir, `build:` for a `build` step's log to end with its exit marker. */
export interface WaitUntilStep extends HostExecutorStep {
  kind: 'wait-until';
  until: string;
  timeout: number;
  interval: number;
}

export interface EnvCheckStep extends HostExecutorStep {
  kind: 'env-check';
  required: string[];
  /** The env file, relative to the workdir. */
  file: string;
}

export type RecipeStep = { idempotent?: boolean } & (
  | ShellStep
  | ComposeStep
  | MigrateStep
  | HealthcheckStep
  | HttpProbeStep
  | WaitStep
  | UploadStep
  | ImageLoadStep
  | SnapshotTagStep
  | RecreateStep
  | BuildStep
  | SqlStep
  | HttpStep
  | WaitUntilStep
  | EnvCheckStep
);

export type HostStep = SqlStep | HttpStep | WaitUntilStep | EnvCheckStep;

const HOST_KINDS = new Set<RecipeStep['kind']>(['sql', 'http', 'wait-until', 'env-check']);

export function isHostStep(step: RecipeStep): step is HostStep {
  return HOST_KINDS.has(step.kind);
}

/** Step kinds that need this run's id or files staged on the host, so `deploy run` drives them
 *  itself (staging calls, then the script under the lock) instead of one plain remote command. */
const RUNTIME_KINDS = new Set<RecipeStep['kind']>([
  'upload',
  'image-load',
  'snapshot-tag',
  'build',
  ...HOST_KINDS,
]);

export function recipeNeedsRuntime(steps: RecipeStep[]): boolean {
  return steps.some((step) => RUNTIME_KINDS.has(step.kind));
}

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
  /** Set by `bindRecipe`: each `path-under-workdir` value, checked on the host before any step. */
  pathChecks?: PathCheck[];
}

export interface PathCheck {
  name: string;
  value: string;
}

export interface PlanStep {
  name: string;
  kind: RecipeStep['kind'];
  mutates: boolean;
  depends_on: string | null;
  remote_command: string;
  /** `upload` / `image-load`: the local file sent, by sha256 and size, never its contents. */
  source?: { path: string; sha256: string; size_bytes: number };
  /** A step whose `run` came from a `script` file. */
  script?: { path: string; sha256: string };
  /** A `--from-step` plan: this step would not run. */
  skipped?: true;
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
  return join(configDir(), 'recipes', `${name}.toml`);
}

export interface RecipeSource {
  dir: string;
  /** `repo`: `.sshepherd/` of the working directory; `user`: the recipes directory. */
  source: 'repo' | 'user';
  /** Its first group is the name the file is looked up by. */
  pattern: RegExp;
}

/** Where a recipe name resolves from, in the order it resolves; `override` (a copy under review,
 *  `SSHEPHERD_RECIPES_DIR`) replaces both places. */
export function recipeSources(override?: string): RecipeSource[] {
  if (override) {
    return [{ dir: override, source: 'user', pattern: /^(.+)\.toml$/ }];
  }
  return [
    { dir: join(process.cwd(), '.sshepherd'), source: 'repo', pattern: /^deploy\.(.+)\.toml$/ },
    { dir: join(configDir(), 'recipes'), source: 'user', pattern: /^(.+)\.toml$/ },
  ];
}

export interface RecipeFileEntry {
  source: RecipeSource['source'];
  dir: string;
  file: string;
  /** The name the file is looked up by. */
  stem: string;
}

/** Every recipe file of those places; a missing directory holds none. */
export function recipeFileEntries(sources: RecipeSource[] = recipeSources()): RecipeFileEntry[] {
  return sources.flatMap(({ dir, source, pattern }) =>
    (existsSync(dir) ? readdirSync(dir).sort() : []).flatMap((file) => {
      const stem = pattern.exec(file)?.[1];
      return stem === undefined ? [] : [{ source, dir, file, stem }];
    }),
  );
}

/** The `name` a recipe file declares (`''`: none); null when it cannot be read as TOML. */
export function declaredName(path: string): string | null {
  try {
    const parsed = parseTomlFile(readFileSync(path, 'utf8'), 'recipe', '');
    return typeof parsed.name === 'string' ? parsed.name : '';
  } catch {
    return null;
  }
}

/** The names more than one file records its runs under (its declared `name`, else the name it is
 *  looked up by), each with those files. One file reached by two paths counts once. */
export function recipeNameClashes(sources?: RecipeSource[]): Map<string, string[]> {
  const byName = new Map<string, Map<string, string>>();
  for (const { dir, file, stem } of recipeFileEntries(sources)) {
    const path = join(dir, file);
    const declared = declaredName(path);
    if (declared === null) {
      continue; // it cannot load, so it records no runs
    }
    const name = declared || stem;
    byName.set(name, (byName.get(name) ?? new Map()).set(realpathSync(path), path));
  }
  return new Map(
    [...byName].flatMap(([name, files]) =>
      files.size > 1 ? [[name, [...files.values()]] as const] : [],
    ),
  );
}

export function clashMessage(name: string, files: string[]): string {
  return `recipe name '${name}' is used by ${files.length} files: ${files.join(', ')}`;
}

/** Refuses an operation on run state two files would share: their histories and snapshots could not
 *  be told apart. `SSHEPHERD_RECIPE_PATH` names one exact file, so nothing else is in play. */
export function assertOwnRecipeName(name: string): void {
  if (process.env.SSHEPHERD_RECIPE_PATH) {
    return;
  }
  const files = recipeNameClashes().get(name);
  if (files !== undefined) {
    throw new OpError('RECIPE_NAME_CONFLICT', `${clashMessage(name, files)}; nothing ran`, {
      hint: 'Give one of the files its own name = "...", or move it out of the recipes directory.',
    });
  }
}

/** Recipe names that resolve today, what a misspelt name is compared against. */
function listRecipeNames(): string[] {
  try {
    return recipeFileEntries().map((entry) => entry.stem);
  } catch {
    return []; // an unlistable directory only costs the suggestion
  }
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
  script?: unknown;
  sha256?: unknown;
  source?: unknown;
  dest?: unknown;
  mode?: unknown;
  image?: unknown;
  services?: unknown;
  service?: unknown;
  args?: unknown;
  query?: unknown;
  file?: unknown;
  max_rows?: unknown;
  method?: unknown;
  expect?: unknown;
  extract?: unknown;
  headers?: unknown;
  json?: unknown;
  until?: unknown;
  required?: unknown;
}

function readDependsOn(raw: RawStep): string | undefined {
  return typeof raw.depends_on === 'string' && raw.depends_on.length > 0
    ? raw.depends_on
    : undefined;
}

/** What reading a step needs beyond the step itself: format 2 alone has the new kinds and fields,
 *  and their files resolve against the recipe file's directory. */
interface StepReadContext {
  format: 1 | 2;
  recipeDir: string;
}

function sha256Hex(bytes: Buffer): string {
  return new Bun.CryptoHasher('sha256').update(bytes).digest('hex');
}

/** Reads a step's local file (`source`, `script`): relative to the recipe's directory, inside it
 *  after every symlink is resolved, a regular file within `maxBytes`, and equal to `sha256` when
 *  the step pins one. */
function readLocalFile(
  where: string,
  field: string,
  raw: unknown,
  pin: unknown,
  recipeDir: string,
  maxBytes: number,
): { file: LocalFile; bytes: Buffer } {
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new Error(`${where} needs '${field}', a file path relative to the recipe's directory`);
  }
  if (isAbsolute(raw) || raw.includes('${')) {
    throw new Error(
      `${where} ${field} '${raw}' must be a literal path relative to the recipe's directory`,
    );
  }
  let abs: string;
  let root: string;
  try {
    root = realpathSync(recipeDir);
    abs = realpathSync(resolve(recipeDir, raw));
  } catch {
    throw new Error(`${where} ${field} '${raw}' does not exist next to the recipe`);
  }
  const rel = relative(root, abs);
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`${where} ${field} '${raw}' resolves outside the recipe's directory`);
  }
  const stat = statSync(abs);
  if (!stat.isFile()) {
    throw new Error(`${where} ${field} '${raw}' is not a regular file`);
  }
  if (stat.size > maxBytes) {
    throw new Error(`${where} ${field} '${raw}' is ${stat.size} bytes; the limit is ${maxBytes}`);
  }
  const bytes = readFileSync(abs);
  const sha256 = sha256Hex(bytes);
  if (pin !== undefined && (typeof pin !== 'string' || pin.toLowerCase() !== sha256)) {
    throw new Error(
      `${where} ${field} '${raw}' has sha256 ${sha256}, not the pinned ${String(pin)}; refusing a changed file`,
    );
  }
  return { file: { path: raw, abs, sha256, size_bytes: bytes.length }, bytes };
}

/** A step's `run`, or (format 2) the text of its `script` file: exactly one of them. */
function readRunOrScript(
  r: RawStep,
  where: string,
  kind: string,
  ctx: StepReadContext,
): { run: string; script?: LocalFile } {
  if (ctx.format === 2 && r.script !== undefined) {
    if (r.run !== undefined) {
      throw new Error(`${where} sets both 'run' and 'script'; use one`);
    }
    const { file, bytes } = readLocalFile(
      where,
      'script',
      r.script,
      r.sha256,
      ctx.recipeDir,
      RECIPE_SCRIPT_MAX_BYTES,
    );
    const text = bytes.toString('utf8');
    if (text.includes('\0') || !Buffer.from(text, 'utf8').equals(bytes)) {
      throw new Error(`${where} script '${file.path}' is not UTF-8 text`);
    }
    return { run: text, script: file };
  }
  const run = typeof r.run === 'string' ? r.run : '';
  if (!run) {
    throw new Error(`step '${r.name}': ${kind} step needs 'run'`);
  }
  return { run };
}

/** A list of non-empty words (`services`, `args`); `optionsOk` lets a word start with `-`. */
function readWords(where: string, field: string, raw: unknown, optionsOk: boolean): string[] {
  if (
    !Array.isArray(raw) ||
    raw.length === 0 ||
    raw.length > RECIPE_MAX_LIST_ITEMS ||
    raw.some(
      (item) =>
        typeof item !== 'string' ||
        item.length === 0 ||
        hasControlChar(item) ||
        (!optionsOk && item.startsWith('-')),
    )
  ) {
    throw new Error(
      `${where} needs '${field}', a list of 1 to ${RECIPE_MAX_LIST_ITEMS} non-empty words${optionsOk ? '' : ', none starting with -'}`,
    );
  }
  return raw as string[];
}

function readWord(where: string, field: string, raw: unknown): string {
  if (typeof raw !== 'string' || raw.length === 0 || raw.startsWith('-') || hasControlChar(raw)) {
    throw new Error(`${where} needs '${field}', a non-empty word not starting with -`);
  }
  return raw;
}

/** A destination path under the workdir: no `.`/`..`/`.git` segment, and an absolute one inside
 *  the workdir. Checked on the written path at load and again on the filled one at bind. */
function destProblem(dest: string, workdir: string): string | null {
  const segments = dest.split('/');
  if (segments.some((part) => part === '..' || part === '.')) {
    return 'must not contain a . or .. segment';
  }
  if (segments.some((part) => part.toLowerCase() === '.git')) {
    return 'must not be inside a .git directory';
  }
  const root = workdir.replace(/\/+$/, '');
  if (dest.startsWith('/') && !dest.startsWith(`${root}/`)) {
    return `must be under the workdir ${workdir}`;
  }
  if (dest.endsWith('/')) {
    return 'must name a file, not a directory';
  }
  return null;
}

function wholeSeconds(where: string, field: string, raw: unknown, fallback: number): number {
  if (raw === undefined) {
    return fallback;
  }
  if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < 1 || raw > DEPLOY_TIMEOUT_SEC) {
    throw new Error(
      `${where} ${field} must be a whole number of seconds from 1 to ${DEPLOY_TIMEOUT_SEC} (the whole run's budget)`,
    );
  }
  return raw;
}

const ENV_KEY_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const HEADER_FIELD_NAME = /^[A-Za-z0-9-]{1,64}$/;
const ENV_HEADER_VALUE = /^(Bearer )?\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}$/;
const EXTRACT_PATH = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){0,15}$/;

/** `headers = { Name = "${env:KEY}" }` (or `Authorization = "Bearer ${env:KEY}"`): one header,
 *  its value read on the host from the workdir `.env`, the way `http get --auth` reads one. */
function readHttpHeader(where: string, raw: unknown): HttpStepHeader | null {
  if (raw === undefined) {
    return null;
  }
  const entries = isTable(raw) ? Object.entries(raw) : [];
  const [entry] = entries;
  const match = typeof entry?.[1] === 'string' ? ENV_HEADER_VALUE.exec(entry[1]) : null;
  if (entries.length !== 1 || entry === undefined || match === null) {
    throw new Error(
      `${where} headers must be one header whose value is \${env:KEY} or "Bearer \${env:KEY}", e.g. headers = { X-Api-Key = "\${env:API_KEY}" }`,
    );
  }
  const [name] = entry;
  if (!HEADER_FIELD_NAME.test(name)) {
    throw new Error(`${where} header '${name}' is not a header name (letters, digits and -)`);
  }
  const bearer = match[1] !== undefined;
  if (bearer && name.toLowerCase() !== 'authorization') {
    throw new Error(`${where} "Bearer \${env:KEY}" goes in the Authorization header only`);
  }
  return { name, prefix: bearer ? 'Bearer ' : '', key: match[2] as string };
}

/** The four kinds that run one of sshepherd's own on-host executors; see `HostExecutorStep`. */
function readHostStep(
  kind: string,
  name: string,
  r: RawStep,
  dependsOn: string | undefined,
  ctx: StepReadContext,
): HostStep {
  const where = `step '${name}'`;
  switch (kind) {
    case 'sql': {
      const target = readWord(where, 'target', r.target);
      if (r.mode !== 'read' && r.mode !== 'write') {
        throw new Error(`${where} needs mode = "read" or mode = "write"`);
      }
      if ((r.query === undefined) === (r.file === undefined)) {
        throw new Error(`${where} needs exactly one of 'query' or 'file'`);
      }
      let query: string;
      let file: LocalFile | undefined;
      if (r.file !== undefined) {
        const read = readLocalFile(
          where,
          'file',
          r.file,
          r.sha256,
          ctx.recipeDir,
          DB_EXEC_MAX_SQL_BYTES,
        );
        file = read.file;
        query = read.bytes.toString('utf8');
      } else if (typeof r.query === 'string' && r.query.trim().length > 0) {
        query = r.query;
      } else {
        throw new Error(`${where} query must be non-empty SQL text`);
      }
      if (query.includes('${')) {
        throw new Error(
          `${where} SQL holds \${...}: a param is never spliced into SQL text, and the db executor has no bind variables to carry one; put the value in the SQL file itself`,
        );
      }
      const maxRows = r.max_rows ?? RECIPE_SQL_MAX_ROWS;
      if (
        typeof maxRows !== 'number' ||
        !Number.isInteger(maxRows) ||
        maxRows < 1 ||
        maxRows > DB_QUERY_MAX_ROWS
      ) {
        throw new Error(`${where} max_rows must be a whole number from 1 to ${DB_QUERY_MAX_ROWS}`);
      }
      return {
        kind: 'sql',
        name,
        target,
        query,
        ...(file === undefined ? {} : { file }),
        mode: r.mode,
        max_rows: maxRows,
        timeout: wholeSeconds(where, 'timeout', r.timeout, RECIPE_SQL_TIMEOUT_SEC),
        depends_on: dependsOn,
      };
    }
    case 'http': {
      if (typeof r.url !== 'string' || r.url.length === 0 || hasControlChar(r.url)) {
        throw new Error(`${where} needs 'url', a URL on the host`);
      }
      if (r.url.includes('${env:')) {
        throw new Error(`${where} url holds \${env:...}; an env value goes in headers only`);
      }
      const method = r.method ?? 'GET';
      if (method !== 'GET' && method !== 'HEAD' && method !== 'POST') {
        throw new Error(`${where} method must be GET, HEAD or POST`);
      }
      const expect = r.expect ?? 200;
      if (typeof expect !== 'number' || !Number.isInteger(expect) || expect < 100 || expect > 599) {
        throw new Error(`${where} expect must be an HTTP status from 100 to 599`);
      }
      if (
        r.extract !== undefined &&
        (typeof r.extract !== 'string' || !EXTRACT_PATH.test(r.extract))
      ) {
        throw new Error(
          `${where} extract must be a dot path into the JSON body, such as data.items.0.id`,
        );
      }
      if (r.json !== undefined && (method !== 'POST' || typeof r.json !== 'string')) {
        throw new Error(`${where} json is a POST body: JSON text, with method = "POST"`);
      }
      if (typeof r.json === 'string') {
        try {
          JSON.parse(r.json);
        } catch {
          throw new Error(`${where} json is not valid JSON`);
        }
      }
      return {
        kind: 'http',
        name,
        url: r.url,
        method,
        expect,
        extract: typeof r.extract === 'string' ? r.extract : null,
        header: readHttpHeader(where, r.headers),
        json: typeof r.json === 'string' ? r.json : null,
        depends_on: dependsOn,
      };
    }
    case 'wait-until': {
      if (typeof r.until !== 'string' || !/^(url|port-open|file|build):./.test(r.until)) {
        throw new Error(
          `${where} needs 'until': url:<localhost-url>[:status=<code>], port-open:<port>, file:<path under the workdir> or build:<build step name>`,
        );
      }
      if (r.until.startsWith('file:')) {
        const problem = destProblem(r.until.slice('file:'.length), '/');
        if (problem !== null || hasControlChar(r.until)) {
          throw new Error(`${where} until file path ${problem ?? 'holds a control character'}`);
        }
      }
      const timeout = wholeSeconds(where, 'timeout', r.timeout, RECIPE_WAIT_UNTIL_TIMEOUT_SEC);
      const interval = wholeSeconds(where, 'interval', r.interval, WAIT_POLL_INTERVAL_SEC);
      if (interval > timeout) {
        throw new Error(`${where} interval is longer than its timeout`);
      }
      return { kind: 'wait-until', name, until: r.until, timeout, interval, depends_on: dependsOn };
    }
    default: {
      const required = r.required;
      if (
        !Array.isArray(required) ||
        required.length === 0 ||
        required.length > RECIPE_MAX_LIST_ITEMS ||
        required.some((key) => typeof key !== 'string' || !ENV_KEY_NAME.test(key))
      ) {
        throw new Error(
          `${where} needs 'required', a list of 1 to ${RECIPE_MAX_LIST_ITEMS} env key names`,
        );
      }
      const file = r.file ?? '.env';
      if (
        typeof file !== 'string' ||
        file.startsWith('/') ||
        destProblem(file, '/') !== null ||
        hasControlChar(file)
      ) {
        throw new Error(`${where} file must be a path relative to the workdir, such as .env`);
      }
      return {
        kind: 'env-check',
        name,
        required: required as string[],
        file,
        depends_on: dependsOn,
      };
    }
  }
}

function readNewKind(
  kind: string,
  name: string,
  r: RawStep,
  dependsOn: string | undefined,
  ctx: StepReadContext,
): RecipeStep | null {
  const where = `step '${name}'`;
  if (!RUNTIME_KINDS.has(kind as RecipeStep['kind']) && kind !== 'recreate') {
    return null;
  }
  if (ctx.format !== 2) {
    throw new Error(`${where}: kind '${kind}' needs format = 2`);
  }
  switch (kind) {
    case 'upload': {
      const { file } = readLocalFile(
        where,
        'source',
        r.source,
        r.sha256,
        ctx.recipeDir,
        RECIPE_UPLOAD_MAX_BYTES,
      );
      if (typeof r.dest !== 'string' || r.dest.length === 0 || hasControlChar(r.dest)) {
        throw new Error(`${where} needs 'dest', a path under the workdir`);
      }
      if (r.mode !== undefined && (typeof r.mode !== 'string' || !/^0?[0-7]{3}$/.test(r.mode))) {
        throw new Error(`${where} mode must be octal permission bits such as "0644"`);
      }
      const mode = typeof r.mode === 'string' ? r.mode : null;
      return { kind: 'upload', name, source: file, dest: r.dest, mode, depends_on: dependsOn };
    }
    case 'image-load': {
      const { file } = readLocalFile(
        where,
        'source',
        r.source,
        r.sha256,
        ctx.recipeDir,
        RECIPE_UPLOAD_MAX_BYTES,
      );
      return { kind: 'image-load', name, source: file, depends_on: dependsOn };
    }
    case 'snapshot-tag':
      return {
        kind: 'snapshot-tag',
        name,
        image: readWord(where, 'image', r.image),
        depends_on: dependsOn,
      };
    case 'recreate':
      return {
        kind: 'recreate',
        name,
        services: readWords(where, 'services', r.services, false),
        depends_on: dependsOn,
      };
    case 'sql':
    case 'http':
    case 'wait-until':
    case 'env-check':
      return readHostStep(kind, name, r, dependsOn, ctx);
    default:
      return {
        kind: 'build',
        name,
        services: readWords(where, 'services', r.services, false),
        depends_on: dependsOn,
      };
  }
}

/** Any step may set `idempotent = true`: `--from-step` may then skip it without a record that it
 *  succeeded. */
function readStep(raw: unknown, ctx: StepReadContext): RecipeStep {
  const step = readStepKind(raw, ctx);
  const { idempotent } = raw as { idempotent?: unknown };
  if (idempotent === undefined) {
    return step;
  }
  if (typeof idempotent !== 'boolean') {
    throw new Error(`step '${step.name}': 'idempotent' must be true or false`);
  }
  return { ...step, idempotent };
}

function readStepKind(raw: unknown, ctx: StepReadContext): RecipeStep {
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
  const newKind = readNewKind(kind, name, r, dependsOn, ctx);
  if (newKind !== null) {
    return newKind;
  }

  switch (kind) {
    case 'shell': {
      const { run, script } = readRunOrScript(r, `step '${name}'`, 'shell', ctx);
      const mutates = typeof r.mutates === 'boolean' ? r.mutates : true;
      return {
        kind: 'shell',
        name,
        run,
        mutates,
        depends_on: dependsOn,
        ...(script === undefined ? {} : { script }),
      };
    }
    case 'compose': {
      const run = typeof r.run === 'string' ? r.run : '';
      if (!run) {
        throw new Error(`step '${name}': compose step needs 'run'`);
      }
      return { kind: 'compose', name, run, depends_on: dependsOn };
    }
    case 'migrate': {
      const where = `step '${name}'`;
      if (ctx.format === 2 && r.service !== undefined) {
        if (r.run !== undefined || r.script !== undefined) {
          throw new Error(`${where} sets 'service' beside 'run' or 'script'; use one form`);
        }
        return {
          kind: 'migrate',
          name,
          run: '',
          depends_on: dependsOn,
          service: readWord(where, 'service', r.service),
          args: r.args === undefined ? [] : readWords(where, 'args', r.args, true),
        };
      }
      if (ctx.format === 2 && r.args !== undefined) {
        throw new Error(`${where} sets 'args' without 'service'`);
      }
      const { run, script } = readRunOrScript(r, where, 'migrate', ctx);
      return {
        kind: 'migrate',
        name,
        run,
        depends_on: dependsOn,
        ...(script === undefined ? {} : { script }),
      };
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

/** What a runtime step's script needs from the run it is part of: its id (the remote lock's and
 *  the audit row's) and the host directory its files were staged into. */
export interface RunInfo {
  runId: string;
  stage: string;
}

export function deployStageDir(runId: string): string {
  return `/tmp/sshepherd-deploy-${runId}`;
}

/** The run a `--dry-run` plan shows: the id is only known once the run starts. */
export const PLAN_RUN: RunInfo = { runId: '<run_id>', stage: deployStageDir('<run_id>') };

/** Prefix of the line a runtime step prints on success with what it produced
 *  (`<marker> <index> key=value ...`), read back into the step's result. */
export const STEP_RESULT_MARKER = '__SSHEPHERD_STEP_RESULT__';
/** The last line of a detached `build` step's log: the build's exit status. */
export const BUILD_EXIT_MARKER = '__SSHEPHERD_BUILD_EXIT__';

/** Where a run keeps its files on the host: what `deploy run` writes and `deploy gc` prunes. */
export const HOST_RUNS_DIR = '$HOME/.local/state/sshepherd/runs';

/** Shell text naming this run's directory on the host, where a `build` step writes its log and an
 *  `http` step keeps its cookie jar. */
export function runStateDir(runId: string): string {
  return `"${HOST_RUNS_DIR}/"${shq(runId)}`;
}

/** Prefix of the line the path checks print when a `path-under-workdir` value is refused. */
export const PATH_REFUSED_MARKER = '__SSHEPHERD_PATH_REFUSED__';

/** Every `path-under-workdir` value checked on the host before any step: resolved by `realpath`
 *  through the sentinel read, refused on a newline in the result, outside the resolved workdir, or
 *  behind a component a user other than root or the login user can write (`pathUnderRoot`, the
 *  rules `exec` holds a path param to). A refusal prints `PATH_REFUSED_MARKER <param> <reason>`. */
function pathCheckScript(workdir: string, checks: PathCheck[]): string {
  const refuse = (name: string, reason: string): string =>
    `{ echo ${shq(`${PATH_REFUSED_MARKER} ${name} ${reason}`)}; exit 1; }`;
  const lines = [
    "nl='\n'",
    'set -f',
    'me=$(id -un) || exit 1',
    ...ownerWalkHelpers(
      '',
      '',
      '"$me"',
      refuse(checks[0]?.name ?? '', 'the login user has no uid'),
    ),
  ];
  const root = workdir.replace(/\/+$/, '') || '/';
  checks.forEach((check, index) => {
    const value = check.value.startsWith('/') ? check.value : `${root}/${check.value}`;
    lines.push(
      ...pathUnderRoot(root, value, `w${index}`, `p${index}`, '', {
        missing: refuse(check.name, 'does not exist on the host (or the workdir does not)'),
        newline: refuse(check.name, 'resolves to a path holding a line break'),
        escape: refuse(check.name, `resolves outside the workdir ${workdir}`),
        writable: (component) =>
          `{ printf '%s %s %s %s\\n' ${PATH_REFUSED_MARKER} ${shq(check.name)} 'passes a directory another user can write:' ${component}; exit 1; }`,
      }),
    );
  });
  return `(\n${lines.join('\n')}\n) || exit 1`;
}

/** Checks the staged copy of a step's source against its pinned sha256, leaving its path in `$f`. */
function stagedFileLines(step: UploadStep | ImageLoadStep, index: number, run: RunInfo): string[] {
  return [
    `f=${shq(`${run.stage}/${index}`)}`,
    `[ -f "$f" ] || { echo ${step.kind}-stage-missing >&2; exit 1; }`,
    `set -- $(sha256sum < "$f"); [ "$1" = ${step.source.sha256} ] || { echo ${step.kind}-sha256-mismatch >&2; exit 1; }`,
  ];
}

/** The repository of an image reference (`host:5000/app:v1@sha256:...` -> `host:5000/app`), from `$i` into `$r`. */
const IMAGE_REPO_LINE = `r=\${i%%@*}; case \${r##*/} in *:*) r=\${r%:*} ;; esac`;

/** The runtime kinds, each in a subshell so its own `exit 1` fails only the step (the wrapper
 *  then prints the failure marker). */
function runtimeStepScript(
  step: UploadStep | ImageLoadStep | SnapshotTagStep | BuildStep,
  workdir: string,
  index: number,
  run: RunInfo,
): string {
  const result = `${STEP_RESULT_MARKER} ${index}`;
  let lines: string[];
  switch (step.kind) {
    case 'upload':
      lines = [
        ...stagedFileLines(step, index, run),
        `${cdPrefix(workdir)} || exit 1`,
        'w=$(pwd -P)',
        `d=${shq(step.dest)}`,
        'mkdir -p -- "$(dirname -- "$d")" || exit 1',
        'p=$(cd -P -- "$(dirname -- "$d")" && pwd) || exit 1',
        'case "$p/" in "$w"/*) ;; *) echo upload-dest-outside-workdir >&2; exit 1 ;; esac',
        `t="$p/\${d##*/}"`,
        'if [ -L "$t" ] || [ -d "$t" ]; then echo upload-dest-not-a-file >&2; exit 1; fi',
        step.mode === null
          ? 'if [ -e "$t" ]; then m=$(stat -c %a -- "$t") || exit 1; else m=644; fi'
          : `m=${step.mode}`,
        'n=$(mktemp "$p/.sshepherd-XXXXXXXX") || exit 1',
        'if cat -- "$f" > "$n" && chmod -- "$m" "$n" && mv -f -- "$n" "$t"; then :; else rm -f -- "$n"; exit 1; fi',
        `set -- $(sha256sum < "$t"); [ "$1" = ${step.source.sha256} ] || { echo upload-verify-failed >&2; exit 1; }`,
        `echo "${result} sha256=$1 dest=$t"`,
      ];
      break;
    case 'image-load':
      lines = [
        ...stagedFileLines(step, index, run),
        'docker load -i "$f" || exit 1',
        `echo "${result} sha256=${step.source.sha256}"`,
      ];
      break;
    case 'snapshot-tag': {
      const isReference = step.image.includes(':') || step.image.includes('/');
      lines = isReference
        ? [
            `i=${shq(step.image)}`,
            `if ! id=$(docker image inspect --format '{{.Id}}' "$i"); then exit 1; fi`,
          ]
        : [
            `${cdPrefix(workdir)} || exit 1`,
            `c=$(docker compose ps -q ${shq(step.image)}) || exit 1`,
            'set -- $c; [ -n "$1" ] || { echo snapshot-tag-no-container >&2; exit 1; }',
            `if ! id=$(docker inspect --format '{{.Image}}' "$1") || ! i=$(docker inspect --format '{{.Config.Image}}' "$1"); then exit 1; fi`,
          ];
      lines.push(
        `${IMAGE_REPO_LINE}; t="$r:"${shq(`pre-${run.runId}`)}`,
        'docker tag "$id" "$t" || exit 1',
        `echo "${result} image_id=$id tag=$t ref=$i"`,
      );
      break;
    }
    case 'build':
      lines = [
        `${cdPrefix(workdir)} || exit 1`,
        `L=${runStateDir(run.runId)}`,
        'mkdir -p -- "$L" || exit 1',
        `l="$L/step-${index}.build.log"`,
        'if command -v setsid >/dev/null 2>&1; then s=setsid; else s=; fi',
        `$s nohup sh -c '${cappedBuild()}' sshepherd-build ${step.services.map(shq).join(' ')} > "$l" 2>&1 < /dev/null &`,
        `echo "${result} pid=$! log=$l"`,
      ];
      break;
    default: {
      const exhaustiveCheck: never = step;
      throw new Error(`unhandled step kind: ${JSON.stringify(exhaustiveCheck)}`);
    }
  }
  return `(\n${lines.join('\n')}\n)`;
}

/** The detached build with its log capped: the head, then the tail, of everything compose prints,
 *  and the exit marker with compose's own status (carried on fd 4 past the pipe). */
function cappedBuild(): string {
  const keep = `{ head -c ${DEPLOY_BUILD_LOG_HEAD_BYTES}; tail -c ${DEPLOY_BUILD_LOG_TAIL_BYTES}; }`;
  return `exec 3>&1; c=$( { { docker compose build "$@" 2>&1 3>&- 4>&-; echo $? >&4; } | ${keep} >&3 4>&-; } 4>&1 ); echo "${BUILD_EXIT_MARKER} $c"`;
}

/** The unwrapped shell fragment for one step — combined with `&&` for a multi-step script. */
function buildStepInnerScript(
  step: RecipeStep,
  workdir: string,
  index = 0,
  run: RunInfo = PLAN_RUN,
): string {
  switch (step.kind) {
    case 'shell':
    case 'migrate':
      if (step.kind === 'migrate' && step.service !== undefined) {
        return `${cdPrefix(workdir)} && docker compose run --rm ${shellJoin([step.service, ...(step.args ?? [])])}`;
      }
      if (step.script !== undefined) {
        return `${cdPrefix(workdir)} && sh -c ${shq(step.run)} ${shq(`sshepherd-script-${index}`)}`;
      }
      return `${cdPrefix(workdir)} && ${step.run}`;
    case 'compose':
      return `${cdPrefix(workdir)} && docker compose ${step.run}`;
    case 'healthcheck':
      return healthcheckScript(step.target, parseDurationSeconds(step.timeout));
    case 'http-probe':
      return httpProbeScript(step.url, step.expect_status, step.retries, step.interval);
    case 'wait':
      return `sleep ${step.seconds}`;
    case 'recreate':
      return `${cdPrefix(workdir)} && docker compose up -d --no-deps --force-recreate ${shellJoin(step.services)}`;
    case 'upload':
    case 'image-load':
    case 'snapshot-tag':
    case 'build':
      return runtimeStepScript(step, workdir, index, run);
    case 'sql':
    case 'http':
    case 'wait-until':
    case 'env-check':
      if (step.remote === undefined) {
        throw new Error(
          `step '${step.name}': a ${step.kind} step is planned only after resolveHostSteps`,
        );
      }
      return `(\n${step.remote}\n)`;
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
    case 'upload':
    case 'image-load':
    case 'snapshot-tag':
    case 'recreate':
    case 'build':
      return true;
    case 'sql':
      return step.mode === 'write';
    case 'http':
      return step.method === 'POST';
    case 'healthcheck':
    case 'http-probe':
    case 'wait':
    case 'wait-until':
    case 'env-check':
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

/** A `run` whose last line cannot take ` ; }` after it: a trailing newline, a heredoc (its
 *  terminator must stand alone), a comment, or a trailing `;` or `&`. */
const NEEDS_OWN_LINE = /<<|\n\s*$|#[^\n]*$|[;&]\s*$/;

/**
 * Wraps one step's inner script so a non-zero exit echoes a parseable failure marker
 * before aborting the `&&` chain (`exit 1` keeps the stop-on-first-failure semantics).
 * The marker text is built entirely from author-controlled recipe data (the step's own
 * declared index/kind/name) and passed to `echo` as a single `shq`-quoted argument, so
 * a step name containing shell metacharacters cannot break out of the wrapper.
 */
function wrapStepScript(
  inner: string,
  index: number,
  kind: string,
  name: string,
  track: boolean,
): string {
  const marker = `${STEP_FAILURE_MARKER} ${index} ${kind} ${name}`;
  // these two poll in a loop that ends in `exit 0`, which would end the whole run there
  const body = kind === 'healthcheck' || kind === 'http-probe' ? `( ${inner} )` : inner;
  const close = NEEDS_OWN_LINE.test(body) ? '\n}' : ' ; }';
  if (!track) {
    return `{ ${body}${close} || { echo ${shq(marker)}; exit 1; }`;
  }
  return `{ _sshf=${shq(marker)}; _sshm ${index} begin; { ${body}${close} && _sshm ${index} ok; } || { _sshm ${index} fail; echo ${shq(marker)}; exit 1; }`;
}

/** `_sshm <index> <event>`: one status marker on a line of its own, with the host's clock in ms.
 *  `_sshx` runs on exit: a step that ended the shell itself (`exit`, `set -e`) skipped its wrapper,
 *  so it is marked here, as failed with the usual failure marker unless it exited 0. */
const STEP_STATUS_FUNCTION = [
  `_sshm() { case $2 in begin) _sshi=$1 ;; *) _sshi= ;; esac; printf '\\n%s %s %s %s\\n' ${STEP_STATUS_MARKER} "$1" "$2" "$(awk '{printf "%d",$1*1000}' /proc/uptime 2>/dev/null || echo $(($(date +%s)*1000)))"; }`,
  '_sshx() { _c=$?; [ -n "$_sshi" ] || return 0; if [ "$_c" = 0 ]; then _sshm "$_sshi" ok; else _sshm "$_sshi" fail; echo "$_sshf"; fi; }',
  '_sshi=',
  '',
].join('; ');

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

export interface RunScriptOptions {
  skip?: ReadonlySet<number>;
  track?: boolean;
}

/** One ssh round trip for the whole recipe: every step wrapped + joined with `&&` so the
 *  first failure stops the rest and echoes a `STEP_FAILURE_MARKER` line identifying itself.
 *  Steps in `skip` are left out; the others keep their index in the recipe. With `track`, each
 *  step also prints its status markers. */
export function buildRunScript(
  steps: RecipeStep[],
  workdir: string,
  run: RunInfo = PLAN_RUN,
  pathChecks: PathCheck[] = [],
  { skip = new Set<number>(), track = false }: RunScriptOptions = {},
): string {
  const combined = steps
    .flatMap((step, index) =>
      skip.has(index)
        ? []
        : [
            wrapStepScript(
              buildStepInnerScript(step, workdir, index, run),
              index,
              step.kind,
              step.name,
              track,
            ),
          ],
    )
    .join(' && ');
  const staged = steps.some(
    (step, index) => !skip.has(index) && (step.kind === 'upload' || step.kind === 'image-load'),
  );
  const onExit = [
    ...(track ? ['_sshx'] : []),
    ...(staged ? [`rm -rf -- ${shq(run.stage)}`] : []),
  ].join('; ');
  const cleanup = onExit === '' ? '' : `trap ${shq(onExit)} EXIT; `;
  const checks =
    pathChecks.length === 0
      ? ''
      : `${pathCheckScript(workdir, pathChecks)}
`;
  return shellJoin([
    'sh',
    '-c',
    `${track ? STEP_STATUS_FUNCTION : ''}${cleanup}${checks}${combined}`,
  ]);
}

/** One `--dry-run` plan step's file fields: what is sent, by sha256 and size. */
function planFiles(step: RecipeStep): Pick<PlanStep, 'source' | 'script'> {
  if (step.kind === 'upload' || step.kind === 'image-load') {
    const { path, sha256, size_bytes } = step.source;
    return { source: { path, sha256, size_bytes } };
  }
  if ((step.kind === 'shell' || step.kind === 'migrate') && step.script !== undefined) {
    return { script: { path: step.script.path, sha256: step.script.sha256 } };
  }
  if (step.kind === 'sql' && step.file !== undefined) {
    return { script: { path: step.file.path, sha256: step.file.sha256 } };
  }
  return {};
}

/** Every file a recipe sends (`script`, `source`), read again just before the run: one changed
 *  since the recipe was loaded and planned is refused, never sent. */
export function assertPinnedFiles(recipe: Recipe): void {
  for (const step of recipe.steps) {
    const file =
      step.kind === 'upload' || step.kind === 'image-load'
        ? step.source
        : step.kind === 'shell' || step.kind === 'migrate'
          ? step.script
          : step.kind === 'sql'
            ? step.file
            : undefined;
    if (file === undefined) {
      continue;
    }
    let now = '';
    try {
      now = sha256Hex(readFileSync(file.abs));
    } catch {
      // an unreadable file is a changed one
    }
    if (now !== file.sha256) {
      throw new OpError(
        'VALIDATION_ERROR',
        `recipe '${recipe.name}' step '${step.name}': '${file.path}' changed since the recipe was planned (sha256 ${file.sha256}); nothing was sent`,
        { hint: 'Run deploy run --dry-run again to see the new sha256, then run it.' },
      );
    }
  }
}

/** Runs only the `migrate`-kind steps, in their already-resolved order (LMS: after `up`, never a bare `artisan migrate`). */
export function buildMigrateScript(
  steps: RecipeStep[],
  workdir: string,
  pathChecks: PathCheck[] = [],
  options: RunScriptOptions = {},
): string {
  const migrateSteps = steps.filter((step): step is MigrateStep => step.kind === 'migrate');
  if (migrateSteps.length === 0) {
    throw new OpError('VALIDATION_ERROR', 'recipe has no migrate steps', {
      hint: 'Add a step with kind = "migrate" to the recipe, or run deploy run instead.',
    });
  }
  return buildRunScript(migrateSteps, workdir, PLAN_RUN, pathChecks, options);
}

/** Refuses when the recipe declares no `[rollback]` block — never infers a rollback. */
export function buildRollbackCommand(recipe: Recipe): string {
  if (!recipe.rollback) {
    throw new OpError(
      'VALIDATION_ERROR',
      `recipe '${recipe.name}' declares no [rollback] block — refusing to guess a rollback; no snapshot is recorded for it on this alias either`,
      {
        hint: 'Add a snapshot-tag step before the step that replaces the image, or a [rollback] block.',
      },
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
    steps: recipe.steps.map((step, index) => ({
      name: step.name,
      kind: step.kind,
      mutates: stepMutates(step),
      depends_on: step.depends_on ?? null,
      remote_command: shellJoin(['sh', '-c', buildStepInnerScript(step, recipe.workdir, index)]),
      ...planFiles(step),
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
/** `shell`: a `run`, scanned for where each `${name}` stands; `word`: a field quoted whole, so a
 *  scalar lands inside it; `item`: one word of a list field (`services`, `args`), where a list
 *  param may stand only as the whole item and fills one word per value. */
type TemplateMode = 'shell' | 'word' | 'item';

function templateFields(
  step: RecipeStep,
): Array<{ field: string; text: string; mode: TemplateMode }> {
  const items = (field: string, list: string[]) =>
    list.map((text, at) => ({ field: `${field}[${at}]`, text, mode: 'item' as const }));
  const runField = (script: LocalFile | undefined) =>
    script === undefined ? 'run' : `script '${script.path}'`;
  switch (step.kind) {
    case 'shell':
      return [{ field: runField(step.script), text: step.run, mode: 'shell' }];
    case 'compose':
      return [{ field: 'run', text: step.run, mode: 'shell' }];
    case 'migrate':
      return step.service === undefined
        ? [{ field: runField(step.script), text: step.run, mode: 'shell' }]
        : [
            { field: 'service', text: step.service, mode: 'word' },
            ...items('args', step.args ?? []),
          ];
    case 'healthcheck':
      return [{ field: 'target', text: step.target, mode: 'word' }];
    case 'http-probe':
    case 'http':
      return [{ field: 'url', text: step.url, mode: 'word' }];
    case 'upload':
      return [{ field: 'dest', text: step.dest, mode: 'word' }];
    case 'snapshot-tag':
      return [{ field: 'image', text: step.image, mode: 'word' }];
    case 'recreate':
    case 'build':
      return items('services', step.services);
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

const REPARSING_COMMANDS = new Set(['eval', 'ssh', 'xargs', 'watch']);
const RUNS_COMMAND_FLAG = /^-[A-Za-z]*c[A-Za-z]*$/;
const SUDO_SHELL_FLAG = /^-[A-Za-z]*[si][A-Za-z]*$/;
const PARAM_MARK = '\u0000';
const PARAM_MARK_END = '\u0001';
const PARAM_IN_WORD = new RegExp(`${PARAM_MARK}([^${PARAM_MARK_END}]*)${PARAM_MARK_END}`);
/** Words that come before a simple command's name without being it. */
const COMMAND_LEAD_WORDS = new Set([
  '!',
  '{',
  'if',
  'then',
  'else',
  'elif',
  'do',
  'while',
  'until',
  'time',
]);
/** Commands whose next word names a program or file the shell runs, after their options: the
 *  options that take a separate value (`nice -n 5`) and the plain words before the program
 *  (`timeout`'s duration). An option written with its value attached (`-n5`, `--signal=KILL`) is
 *  one word and needs no entry. */
interface CommandRunner {
  valueOptions: string[];
  leadingWords: number;
  programOptions?: string[];
  dropsLeadingWords?: string[];
}

const NO_OPTION_VALUES: CommandRunner = { valueOptions: [], leadingWords: 0 };
const SU_VALUE_OPTIONS = ['-g', '--group', '-G', '--supp-group', '-w', '--whitelist-environment'];
const COMMAND_RUNNERS = new Map<string, CommandRunner>(
  Object.entries({
    '.': NO_OPTION_VALUES,
    source: NO_OPTION_VALUES,
    exec: NO_OPTION_VALUES,
    command: NO_OPTION_VALUES,
    nohup: NO_OPTION_VALUES,
    setsid: NO_OPTION_VALUES,
    nice: { valueOptions: ['-n', '--adjustment'], leadingWords: 0 },
    timeout: { valueOptions: ['-s', '--signal', '-k', '--kill-after'], leadingWords: 1 },
    sudo: {
      valueOptions: [
        '-u',
        '--user',
        '-g',
        '--group',
        '-h',
        '--host',
        '-p',
        '--prompt',
        '-C',
        '-D',
        '-r',
        '-t',
        '-T',
      ],
      leadingWords: 0,
    },
    stdbuf: { valueOptions: ['-i', '--input', '-o', '--output', '-e', '--error'], leadingWords: 0 },
    env: {
      valueOptions: ['-u', '--unset', '-C', '--chdir'],
      leadingWords: 0,
      programOptions: ['-S', '--split-string'],
    },
    flock: {
      valueOptions: ['-w', '--wait', '--timeout', '-E', '--conflict-exit-code'],
      leadingWords: 1,
    },
    chroot: { valueOptions: ['--userspec', '--groups'], leadingWords: 1 },
    doas: { valueOptions: ['-a', '-C', '-u'], leadingWords: 0 },
    ionice: {
      valueOptions: [
        '-c',
        '--class',
        '-n',
        '--classdata',
        '-p',
        '--pid',
        '-P',
        '--pgid',
        '-u',
        '--uid',
      ],
      leadingWords: 0,
    },
    unshare: {
      valueOptions: [
        '-S',
        '--setuid',
        '-G',
        '--setgid',
        '-R',
        '--root',
        '-w',
        '--wd',
        '--map-user',
        '--map-group',
        '--map-users',
        '--map-groups',
        '--propagation',
        '--setgroups',
        '--monotonic',
        '--boottime',
      ],
      leadingWords: 0,
    },
    nsenter: {
      valueOptions: ['-t', '--target', '-S', '--setuid', '-G', '--setgid'],
      leadingWords: 0,
    },
    taskset: { valueOptions: [], leadingWords: 1 },
    chrt: {
      valueOptions: ['-T', '--sched-runtime', '-P', '--sched-period', '-D', '--sched-deadline'],
      leadingWords: 1,
    },
    su: { valueOptions: SU_VALUE_OPTIONS, leadingWords: 1, programOptions: ['-s', '--shell'] },
    runuser: {
      valueOptions: [...SU_VALUE_OPTIONS, '-u', '--user'],
      leadingWords: 1,
      programOptions: ['-s', '--shell'],
      dropsLeadingWords: ['-u', '--user'],
    },
    setpriv: {
      valueOptions: [
        '--reuid',
        '--regid',
        '--ruid',
        '--rgid',
        '--euid',
        '--egid',
        '--groups',
        '--inh-caps',
        '--ambient-caps',
        '--bounding-set',
        '--securebits',
        '--pdeathsig',
        '--selinux-label',
        '--apparmor-profile',
        '--landlock-access',
        '--landlock-rule',
        '--seccomp-filter',
      ],
      leadingWords: 0,
    },
  }),
);
/** `docker exec|run` and `docker compose exec|run`: the word after the container, image or
 *  service is the program. Option lists are the value-taking options of docker 29's `--help`. */
const DOCKER_GLOBAL_VALUE_OPTIONS = [
  '--config',
  '-c',
  '--context',
  '-H',
  '--host',
  '-l',
  '--log-level',
  '--tlscacert',
  '--tlscert',
  '--tlskey',
];
const COMPOSE_GLOBAL_VALUE_OPTIONS = [
  '--ansi',
  '--env-file',
  '-f',
  '--file',
  '--parallel',
  '--profile',
  '--progress',
  '--project-directory',
  '-p',
  '--project-name',
];
const CONTAINER_RUNNERS = new Map<string, CommandRunner>(
  Object.entries({
    'docker exec': {
      valueOptions: [
        '--detach-keys',
        '-e',
        '--env',
        '--env-file',
        '-u',
        '--user',
        '-w',
        '--workdir',
      ],
      leadingWords: 1,
    },
    'docker run': {
      valueOptions: [
        '--add-host',
        '--annotation',
        '-a',
        '--attach',
        '--blkio-weight',
        '--blkio-weight-device',
        '--cap-add',
        '--cap-drop',
        '--cgroup-parent',
        '--cgroupns',
        '--cidfile',
        '--cpu-period',
        '--cpu-quota',
        '--cpu-rt-period',
        '--cpu-rt-runtime',
        '-c',
        '--cpu-shares',
        '--cpus',
        '--cpuset-cpus',
        '--cpuset-mems',
        '--detach-keys',
        '--device',
        '--device-cgroup-rule',
        '--device-read-bps',
        '--device-read-iops',
        '--device-write-bps',
        '--device-write-iops',
        '--dns',
        '--dns-option',
        '--dns-search',
        '--domainname',
        '-e',
        '--env',
        '--env-file',
        '--expose',
        '--group-add',
        '--health-cmd',
        '--health-interval',
        '--health-retries',
        '--health-start-interval',
        '--health-start-period',
        '--health-timeout',
        '-h',
        '--hostname',
        '--ip',
        '--ip6',
        '--ipc',
        '--isolation',
        '-l',
        '--label',
        '--label-file',
        '--link',
        '--link-local-ip',
        '--log-driver',
        '--log-opt',
        '--mac-address',
        '-m',
        '--memory',
        '--memory-reservation',
        '--memory-swap',
        '--memory-swappiness',
        '--mount',
        '--name',
        '--network',
        '--network-alias',
        '--oom-score-adj',
        '--pid',
        '--pids-limit',
        '--platform',
        '-p',
        '--publish',
        '--pull',
        '--restart',
        '--runtime',
        '--security-opt',
        '--shm-size',
        '--stop-signal',
        '--stop-timeout',
        '--storage-opt',
        '--sysctl',
        '--tmpfs',
        '--ulimit',
        '-u',
        '--user',
        '--userns',
        '--uts',
        '-v',
        '--volume',
        '--volume-driver',
        '--volumes-from',
        '-w',
        '--workdir',
      ],
      leadingWords: 1,
      programOptions: ['--entrypoint'],
    },
    'compose exec': {
      valueOptions: ['-e', '--env', '--index', '-u', '--user', '-w', '--workdir'],
      leadingWords: 1,
    },
    'compose run': {
      valueOptions: [
        '--cap-add',
        '--cap-drop',
        '-e',
        '--env',
        '--env-from-file',
        '-l',
        '--label',
        '--name',
        '-p',
        '--publish',
        '--pull',
        '-u',
        '--user',
        '-v',
        '--volume',
        '-w',
        '--workdir',
      ],
      leadingWords: 1,
      programOptions: ['--entrypoint'],
    },
  }),
);
const FIND_EXEC_ACTIONS = new Set(['-exec', '-execdir', '-ok', '-okdir']);
const ASSIGNMENT_WORD = /^[A-Za-z_][A-Za-z0-9_]*=/;

/** The `exec`/`run` runner a `docker` or `docker-compose` command reaches past its global
 *  options and `compose`/`container` words, and the index of the word after it. */
function containerRunner(
  name: string,
  words: string[],
  start: number,
): { runner: CommandRunner; next: number } | null {
  let compose = name === 'docker-compose';
  let grouped = false;
  for (let at = start; at < words.length; at += 1) {
    const word = words[at] as string;
    if (word.startsWith('-')) {
      const globals = compose ? COMPOSE_GLOBAL_VALUE_OPTIONS : DOCKER_GLOBAL_VALUE_OPTIONS;
      at += globals.includes(word) ? 1 : 0;
      continue;
    }
    if (!compose && !grouped && (word === 'compose' || word === 'container')) {
      compose = word === 'compose';
      grouped = true;
      continue;
    }
    const runner = CONTAINER_RUNNERS.get(`${compose ? 'compose' : 'docker'} ${word}`);
    return runner === undefined ? null : { runner, next: at + 1 };
  }
  return null;
}

/** The param standing where a command runs a program it names in its own words: after
 *  `find -exec|-execdir|-ok|-okdir`, or after `kubectl exec ... --`. */
function nestedProgramParam(name: string, rest: string[]): string | null {
  if (name === 'find') {
    for (let at = 0; at < rest.length; at += 1) {
      if (FIND_EXEC_ACTIONS.has(rest[at] as string)) {
        const param = commandPositionParam(rest.slice(at + 1));
        if (param !== null) {
          return param;
        }
      }
    }
  }
  if (name === 'kubectl' && rest.includes('exec')) {
    const dashes = rest.indexOf('--', rest.indexOf('exec'));
    return dashes === -1 ? null : commandPositionParam(rest.slice(dashes + 1));
  }
  return null;
}

/** The param standing where a simple command's program name is read (its first word, the one
 *  after a `COMMAND_RUNNERS` or `CONTAINER_RUNNERS` command and its options, the value of a
 *  program option such as `su -s`, or a `nestedProgramParam` position), or null. */
function commandPositionParam(words: string[]): string | null {
  let runner: CommandRunner | null = null;
  let leadingLeft = 0;
  let pending: 'value' | 'program' | null = null;
  for (let at = 0; at < words.length; at += 1) {
    const word = words[at] as string;
    const param = PARAM_IN_WORD.exec(word)?.[1];
    if (pending !== null) {
      const programValue = pending === 'program';
      pending = null;
      if (programValue && param !== undefined) {
        return param;
      }
      continue;
    }
    if (ASSIGNMENT_WORD.test(word) || (runner === null && COMMAND_LEAD_WORDS.has(word))) {
      continue;
    }
    if (runner !== null) {
      if (word.startsWith('-')) {
        const programOption = runner.programOptions?.find(
          (option) =>
            word === option || word.startsWith(option.startsWith('--') ? `${option}=` : option),
        );
        if (programOption === word) {
          pending = 'program';
        } else if (programOption !== undefined && param !== undefined) {
          return param;
        } else if (runner.valueOptions.includes(word)) {
          pending = 'value';
        }
        if (runner.dropsLeadingWords?.includes(word)) {
          leadingLeft = 0;
        }
        continue;
      }
      if (leadingLeft > 0) {
        leadingLeft -= 1;
        continue;
      }
    }
    if (param !== undefined) {
      return param;
    }
    const name = word.slice(word.lastIndexOf('/') + 1);
    const container =
      name === 'docker' || name === 'docker-compose' ? containerRunner(name, words, at + 1) : null;
    if (container !== null) {
      at = container.next - 1;
    }
    runner = container?.runner ?? COMMAND_RUNNERS.get(name) ?? null;
    if (runner === null) {
      return nestedProgramParam(name, words.slice(at + 1));
    }
    leadingLeft = runner.leadingWords;
    pending = null;
  }
  return null;
}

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
    if (SHELL_PROGRAMS.has(name)) {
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
      (name === 'su' || name === 'runuser' || name === 'flock' || name === 'script') &&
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
function checkShellPlacement(parts: TemplatePart[], where: string, leadWords: string[]): void {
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
  const commands: string[][] = [[...leadWords]];
  const savedWords: string[] = [];
  let word = '';
  let inWord = false;
  const endWord = (): void => {
    if (word !== '') {
      (commands[commands.length - 1] as string[]).push(word);
    }
    word = '';
    inWord = false;
  };
  const endCommand = (): void => {
    endWord();
    commands.push([]);
  };
  const enterCommand = (kind: 'cmdsub' | 'backtick'): void => {
    savedWords.push(`${word}$`);
    word = '';
    inWord = false;
    commands.push([]);
    frames.push({ kind, depth: 0 });
  };
  const leaveCommand = (): void => {
    endCommand();
    frames.pop();
    word = savedWords.pop() ?? '';
    inWord = true;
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
      word += `${PARAM_MARK}${cell.param}${PARAM_MARK_END}`;
      inWord = true;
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
      inWord ||= next !== '\n';
      i += 1;
      continue;
    }
    if (cell === '$') {
      inWord = true;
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
        inWord = true;
      }
      continue;
    }
    if (frame?.kind === 'dq') {
      word += cell;
      continue;
    }
    if (cell === "'") {
      frames.push({ kind: 'sq', depth: 0 });
      inWord = true;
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
    if (cell === '#' && !inWord) {
      while (
        i + 1 < cells.length &&
        cells[i + 1] !== '\n' &&
        !(frame?.kind === 'backtick' && cells[i + 1] === '`')
      ) {
        i += 1;
        const skipped = cells[i] as string | { param: string };
        if (typeof skipped !== 'string') {
          refuse(`has \${${skipped.param}} inside a # comment, where the shell never reads it`);
        }
      }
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
      inWord = true;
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
  for (const command of commands) {
    const param = commandPositionParam(command);
    if (param !== null) {
      refuse(
        `has \${${param}} in command position, where its value would name the program or file the shell runs`,
      );
    }
  }
}

/** Load-time check: every `${name}` names a declared param, and a list fills only a `run`. */
function checkTemplates(recipeName: string, steps: RecipeStep[], params: RecipeParam[]): void {
  const byName = new Map(params.map((param) => [param.name, param]));
  for (const step of steps) {
    for (const { field, text, mode } of templateFields(step)) {
      const where = `recipe '${recipeName}' step '${step.name}' ${field}`;
      const parts = parseTemplate(text, where);
      const wholeItem = mode === 'item' && soleParam(parts) !== null;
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
        if (mode !== 'shell' && !wholeItem && param.spec.type === 'list') {
          throw new Error(
            `${where} uses list param \${${part.param}}; a list fills only a run command or a whole list item`,
          );
        }
      }
      if (mode === 'shell' && parts.some((part) => 'param' in part)) {
        checkShellPlacement(parts, where, step.kind === 'compose' ? ['docker', 'compose'] : []);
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

/** The param a template is made of alone (`${name}` with no text around it), or null. */
function soleParam(parts: TemplatePart[]): string | null {
  const filled = parts.filter((part) => !('text' in part) || part.text !== '');
  const only = filled[0];
  return filled.length === 1 && only !== undefined && 'param' in only ? only.param : null;
}

/** A list field's words: an item that is one whole param fills one word per value, any other
 *  item is one word with its scalars placed inside. Each word is quoted later, by `shellJoin`. */
function renderItems(items: string[], words: Map<string, string[]>): string[] {
  return items.flatMap((item) => {
    const sole = soleParam(parseTemplate(item, item));
    return sole === null ? [renderTemplate(item, words, false)] : (words.get(sole) ?? []);
  });
}

function renderStep(step: RecipeStep, words: Map<string, string[]>, workdir: string): RecipeStep {
  switch (step.kind) {
    case 'shell':
    case 'compose':
      return { ...step, run: renderTemplate(step.run, words, true) };
    case 'migrate':
      return step.service === undefined
        ? { ...step, run: renderTemplate(step.run, words, true) }
        : {
            ...step,
            service: renderTemplate(step.service, words, false),
            args: renderItems(step.args ?? [], words),
          };
    case 'healthcheck':
      return { ...step, target: renderTemplate(step.target, words, false) };
    case 'http-probe':
    case 'http':
      return { ...step, url: renderTemplate(step.url, words, false) };
    case 'upload': {
      const dest = renderTemplate(step.dest, words, false);
      const problem = destProblem(dest, workdir);
      if (problem !== null) {
        throw new OpError('INVALID_ARGS', `step '${step.name}': upload dest '${dest}' ${problem}`, {
          hint: 'Pass param values that keep the destination a file path under the workdir.',
        });
      }
      return { ...step, dest };
    }
    case 'snapshot-tag':
      return { ...step, image: renderTemplate(step.image, words, false) };
    case 'recreate':
    case 'build':
      return { ...step, services: renderItems(step.services, words) };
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
 * format-2 one has every `${name}` filled, each value through `shq` in a `run`, and carries its
 * `path-under-workdir` values in `pathChecks` for the host-side check `buildRunScript` runs first.
 */
export function bindRecipe(
  recipe: Recipe,
  alias: string,
  paramArg: string | null,
  _forRun: boolean,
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
  const pathChecks = recipe.params
    .filter((param) => param.spec.type === 'path-under-workdir')
    .map((param) => ({ name: param.name, value: (words.get(param.name) ?? [])[0] ?? '' }));
  return {
    ...recipe,
    alias,
    steps: recipe.steps.map((step) => renderStep(step, words, recipe.workdir)),
    pathChecks,
  };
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
  const stepContext: StepReadContext = { format, recipeDir: dirname(resolvedPath) };
  const steps = rawSteps.map((raw) => readStep(raw, stepContext));
  for (const step of steps) {
    const problem = step.kind === 'upload' ? destProblem(step.dest, workdir) : null;
    if (problem !== null) {
      throw new Error(`recipe '${name}' step '${step.name}': upload dest ${problem}`);
    }
  }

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
