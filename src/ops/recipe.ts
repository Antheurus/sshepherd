import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { configDir } from '../config-dir.ts';
import { describeError } from '../errors.ts';
import {
  MIN_SECRET_CHARS,
  RECIPE_LINT_MAX_FILES,
  RECIPE_LINT_MAX_STEP_CHARS,
  RECIPE_LINT_TIMEOUT_SEC,
  RECIPE_MIGRATE_MAX_DIFF_LINES,
  RECIPE_MIGRATE_TIMEOUT_SEC,
} from '../limits.ts';
import { arg, optBool, optStrOrNull, reqStr } from '../op-args.ts';
import { type MigrateReport, migrateConfig } from '../recipe-migrate.ts';
import {
  buildRunScript,
  clashMessage,
  loadRecipe,
  type Recipe,
  type RecipeStep,
  recipeFileEntries,
  recipeNameClashes,
  recipeSources,
  resolveRecipePath,
} from '../recipes.ts';
import { scrub } from '../scrub.ts';
import { didYouMean } from '../suggest.ts';
import { parseTomlFile } from '../toml-parse.ts';
import { type ErrorInfo, type OpContext, OpError, type OpSpec } from '../types.ts';
import { loadConfigAllowlist, loadFilesAllowlist } from './config.ts';
import { checkReadOnly, guardStep, probePath, rawStepTables } from './probe.ts';

export type LintSeverity = 'error' | 'warning';

export interface LintFinding {
  recipe: string;
  severity: LintSeverity;
  rule: string;
  step?: string;
  message: string;
}

export interface LintReport {
  checked: number;
  recipes_with_findings: number;
  errors: number;
  warnings: number;
  /** A list, not a map keyed by rule: the scrubber masks any value under a key like
   *  `literal-secret`. */
  by_rule: Array<{ rule: string; count: number }>;
  findings: LintFinding[];
}

interface RecipeFile {
  name: string;
  path: string;
}

/** `recipe lint` reads `SSHEPHERD_RECIPES_DIR` when set (a copy under review); otherwise the same
 *  two places `deploy` resolves a name from. */
function recipeFiles(): RecipeFile[] {
  const override = process.env.SSHEPHERD_RECIPES_DIR;
  if (override && !existsSync(override)) {
    throw new OpError('VALIDATION_ERROR', 'SSHEPHERD_RECIPES_DIR does not exist', {
      hint: 'Point SSHEPHERD_RECIPES_DIR at a directory of recipe .toml files, or unset it.',
    });
  }
  const files = new Map<string, string>();
  for (const { dir, file, stem } of recipeFileEntries(recipeSources(override))) {
    if (!files.has(stem)) {
      files.set(stem, join(dir, file));
    }
  }
  return [...files].map(([name, path]) => ({ name, path }));
}

/** `duplicate-name`: files that would share one run history. A single-recipe lint reports only the
 *  clash its file is part of. */
function nameClashes(files: RecipeFile[], all: boolean): LintFinding[] {
  const sources = recipeSources(process.env.SSHEPHERD_RECIPES_DIR);
  const linted = new Set(files.map((file) => realpathSync(file.path)));
  return [...recipeNameClashes(sources)]
    .filter(([, paths]) => all || paths.some((path) => linted.has(realpathSync(path))))
    .map(([name, paths]) => ({
      recipe: name,
      severity: 'error' as const,
      rule: 'duplicate-name',
      message: clashMessage(name, paths),
    }));
}

function selectFiles(name: string | null, all: boolean): RecipeFile[] {
  if ((name === null) === !all) {
    throw new OpError('INVALID_ARGS', 'recipe lint takes one recipe name or --all', {
      next: 'sshepherd recipe lint --all',
    });
  }
  const override = process.env.SSHEPHERD_RECIPES_DIR;
  if (name !== null && !override && existsSync(resolveRecipePath(name))) {
    return [{ name, path: resolveRecipePath(name) }];
  }
  const files = recipeFiles();
  const chosen = name === null ? files : files.filter((file) => file.name === name);
  if (name !== null && chosen.length === 0) {
    throw new OpError('VALIDATION_ERROR', `recipe '${name}' not found`, {
      hint: 'Use a recipe name that exists, or lint them all with --all.',
      did_you_mean: didYouMean(
        name,
        files.map((file) => file.name),
      ),
    });
  }
  if (chosen.length > RECIPE_LINT_MAX_FILES) {
    throw new OpError(
      'VALIDATION_ERROR',
      `${chosen.length} recipe files; recipe lint reads at most ${RECIPE_LINT_MAX_FILES}`,
      { hint: 'Lint one recipe by name, or point SSHEPHERD_RECIPES_DIR at fewer files.' },
    );
  }
  return chosen;
}

/** Shell text a step runs as written; the other kinds are built by sshepherd. */
function stepText(step: RecipeStep): string | null {
  switch (step.kind) {
    case 'shell':
    case 'compose':
      return step.run;
    case 'migrate':
      return step.service === undefined ? step.run : null;
    default:
      return null;
  }
}

const SQL_WRITE_VERB =
  /\b(?:INSERT\s+INTO|UPDATE\s+[\w."`]+\s+SET|DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW)|TRUNCATE\s+|ALTER\s+TABLE)\b/i;

/** A commit-sized hex string written into the recipe: a full 40 or 64 digit hash, or a short one
 *  used as an image tag or ref. */
const PINNED_SHA =
  /(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40})(?![0-9a-f])|[:@](?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,12}(?![\w.-])/;

/** The scrubber's verdict on one line, kept only where what it masked is written into the recipe.
 *  The scrubber masks output, so it also masks `PASSWORD="$X"`, `KEY=$(...)` and the empty
 *  `KEY=` of a grep pattern; none of those puts a secret in the file. */
export function holdsLiteralSecret(source: string): boolean {
  const line = source
    .replace(/=(["'])(?=[\s)\]|;&,$]|$)/g, '$1')
    .replace(/(\bin\s*)[([{](?:\s*(["'])[A-Za-z_]+\2\s*,?)+\s*[)\]}]/g, '$1()');
  const { value, count } = scrub({ run: line }, { maskAddresses: false });
  if (count === 0) {
    return false;
  }
  const kept = (value as { run: string }).run.split('***');
  const pattern = kept.map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('(.*?)');
  const masked = new RegExp(`^${pattern}$`).exec(line)?.slice(1);
  if (masked === undefined) {
    return true;
  }
  return masked.some((span) => {
    const bare = span.replace(/^[\s"'\\=]+/, '');
    if (/^(?:\$|<|%\{|\/|https?:\/\/|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+\()/.test(bare)) {
      return false;
    }
    const literal = bare.replace(/\$\{[^}]*\}?|\$\([^)]*\)?|\$\w+/g, '');
    return (literal.match(/[A-Za-z0-9]/g)?.length ?? 0) >= MIN_SECRET_CHARS;
  });
}

type Add = (severity: LintSeverity, rule: string, message: string, step?: string) => void;

function lintStep(step: RecipeStep, declared: Record<string, unknown>, add: Add): boolean {
  const report = guardStep(step);
  const mutates = declared.mutates;
  const text = stepText(step);
  if (step.kind === 'shell') {
    if (typeof mutates !== 'boolean') {
      add('error', 'mutates-unset', 'a shell step must say mutates = true or false', step.name);
    }
    if (mutates === false && report.writes.length > 0) {
      add(
        'error',
        'mutates-false-writes',
        `declared mutates = false, but it ${report.writes.join('; ')}`,
        step.name,
      );
    }
    if (mutates !== true && SQL_WRITE_VERB.test(step.run)) {
      add(
        'error',
        'sql-write-unflagged',
        'holds SQL that writes and does not say mutates = true',
        step.name,
      );
    }
  }
  if (text !== null) {
    const script = (step.kind === 'shell' || step.kind === 'migrate') && step.script !== undefined;
    if (!script && text.length > RECIPE_LINT_MAX_STEP_CHARS) {
      add(
        'error',
        'step-too-long',
        `${text.length} characters inline; over ${RECIPE_LINT_MAX_STEP_CHARS} it belongs in a script file`,
        step.name,
      );
    }
    if (text.split('\n').some(holdsLiteralSecret)) {
      add(
        'error',
        'literal-secret',
        'holds something shaped like a literal secret; read it from the server env instead',
        step.name,
      );
    }
    if (PINNED_SHA.test(text)) {
      add(
        'warning',
        'hardcoded-sha',
        'holds a commit or image hash; make it a [params] value',
        step.name,
      );
    }
  }
  if (step.kind === 'shell') {
    return mutates === true || report.writes.length > 0;
  }
  return step.kind === 'compose' || step.kind === 'migrate' || report.writes.length > 0;
}

/** `rollback = "none: <reason>"` states there is nothing to roll back to, and why. */
const NO_ROLLBACK = /^none\s*[:,-]\s*\S/;

function lintWorkdir(recipe: Recipe, allowed: Record<string, string[]>[], add: Add): void {
  if (recipe.hosts === '*') {
    return;
  }
  const workdir = recipe.workdir.replace(/(?<=.)\/+$/, '');
  const under = (entry: string): boolean =>
    entry === workdir || entry.startsWith(`${workdir}/`) || workdir.startsWith(`${entry}/`);
  const missing = recipe.hosts.filter(
    (alias) => !allowed.some((list) => (list[alias] ?? []).some(under)),
  );
  if (missing.length > 0) {
    add(
      'warning',
      'workdir-not-allowlisted',
      `workdir is in neither files-allowlist.toml nor config-allowlist.toml for: ${missing.join(', ')}`,
    );
  }
}

export function lintFile(file: RecipeFile, allowed: Record<string, string[]>[]): LintFinding[] {
  const findings: LintFinding[] = [];
  const add: Add = (severity, rule, message, step) => {
    findings.push({
      recipe: file.name,
      severity,
      rule,
      ...(step === undefined ? {} : { step }),
      message,
    });
  };
  let recipe: Recipe;
  let parsed: Record<string, unknown>;
  try {
    parsed = parseTomlFile(readFileSync(file.path, 'utf8'), `recipe '${file.name}'`, '');
    recipe = loadRecipe(file.name, file.path);
  } catch (err) {
    if (!(err instanceof Error)) {
      throw err;
    }
    add('error', 'load-error', err.message);
    return findings;
  }
  const declared = rawStepTables(parsed);
  let mutating = false;
  for (const step of recipe.steps) {
    mutating = lintStep(step, declared.get(step.name) ?? {}, add) || mutating;
  }
  if (recipe.description.trim() === '') {
    add('warning', 'missing-description', 'has no description');
  }
  const noRollback = typeof parsed.rollback === 'string' && NO_ROLLBACK.test(parsed.rollback);
  if (mutating && recipe.rollback === null && !noRollback) {
    add(
      'warning',
      'no-rollback',
      'changes the host with no [rollback] block; add one, or rollback = "none: <reason>" above the first table',
    );
  }
  lintWorkdir(recipe, allowed, add);
  return findings;
}

export function lintRecipes(name: string | null, all: boolean): LintReport {
  const files = selectFiles(name, all);
  const allowed = [loadFilesAllowlist(), loadConfigAllowlist()];
  const findings = [
    ...files.flatMap((file) => lintFile(file, allowed)),
    ...nameClashes(files, all),
  ];
  findings.sort((a, b) => Number(a.severity === 'warning') - Number(b.severity === 'warning'));
  const byRule = new Map<string, number>();
  for (const finding of findings) {
    byRule.set(finding.rule, (byRule.get(finding.rule) ?? 0) + 1);
  }
  const errors = findings.filter((finding) => finding.severity === 'error').length;
  return {
    checked: files.length,
    recipes_with_findings: new Set(findings.map((finding) => finding.recipe)).size,
    errors,
    warnings: findings.length - errors,
    by_rule: [...byRule].map(([rule, count]) => ({ rule, count })),
    findings,
  };
}

function lintVerdict(data: unknown): ErrorInfo | undefined {
  const { errors, checked } = data as LintReport;
  return errors > 0
    ? describeError(
        'LINT_FINDINGS',
        `recipe lint found ${errors} error(s) in ${checked} recipe(s); data.findings lists them`,
      )
    : undefined;
}

const recipeLint: OpSpec<LintReport> = {
  group: 'recipe',
  name: 'lint',
  summary: 'Check recipe files and report findings as JSON; exit 2 on errors, nothing runs.',
  args: [
    arg('recipe', 'positional', false, 'Recipe name; omit with --all.'),
    arg(
      'all',
      'flag',
      false,
      'Check every recipe (SSHEPHERD_RECIPES_DIR names another directory).',
    ),
  ],
  mutating: false,
  exposes: 'none',
  timeoutSec: RECIPE_LINT_TIMEOUT_SEC,
  output: 'raw',
  buildRemote: () => null,
  runLocal: (ctx) => lintRecipes(optStrOrNull(ctx, 'recipe'), optBool(ctx, 'all', false)),
  shape: (parsed) => parsed as LintReport,
  resultError: lintVerdict,
};

const OLD_MARKER = '__SSHEPHERD_MIGRATE_OLD__';
const NEW_MARKER = '__SSHEPHERD_MIGRATE_NEW__';

/** Where the pre-migration file of a probe is: beside the other recipes, or archived. */
function originalRecipePath(name: string): string {
  const recipes = join(configDir(), 'recipes');
  const found = [join(recipes, `${name}.toml`), join(recipes, '.archive', `${name}.toml`)].find(
    existsSync,
  );
  if (found === undefined) {
    throw new OpError('VALIDATION_ERROR', `no recipe '${name}' to compare the probe against`, {
      hint: 'recipe migrate keeps the original in recipes/.archive/; set SSHEPHERD_CONFIG_DIR to the migrated tree.',
    });
  }
  return found;
}

/** Both sides are judged read-only before anything is built: `--verify` never takes `--yes`. */
function verifyScript(ctx: OpContext): string {
  const name = reqStr(ctx, 'probe');
  const probe = checkReadOnly(name, probePath(name), ctx.alias, null).recipe;
  const old = checkReadOnly(name, originalRecipePath(name), ctx.alias, null).recipe;
  const script = (recipe: Recipe): string => buildRunScript(recipe.steps, recipe.workdir);
  return `${script(old)}; echo "${OLD_MARKER} $?"; ${script(probe)}; echo "${NEW_MARKER} $?"`;
}

/** What differs between two reads of the same host a moment apart: clocks, ages and load. */
function normalizeOutput(text: string): string[] {
  return text
    .replace(
      /\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z| ?[+-]\d{2}:?\d{2}| UTC)?/g,
      '<time>',
    )
    .replace(/\b\d{1,2}:\d{2}(:\d{2}(\.\d+)?)?\b/g, '<clock>')
    .replace(
      /\b(about |less than )?(an?|\d+) (second|minute|hour|day|week|month|year)s?\b/gi,
      '<age>',
    )
    .replace(/load average: .*/g, 'load average: <load>')
    .split('\n')
    .map((line) => line.trimEnd())
    .filter((line) => line !== '');
}

export interface VerifyReport {
  probe: string;
  identical: boolean;
  old_exit: number;
  new_exit: number;
  old_lines: number;
  new_lines: number;
  differences: string[];
}

export function compareRuns(probe: string, stdout: string): VerifyReport {
  const parts = new RegExp(
    `^([\\s\\S]*?)^${OLD_MARKER} (\\d+)\\n([\\s\\S]*?)^${NEW_MARKER} (\\d+)`,
    'm',
  ).exec(stdout);
  if (parts === null) {
    throw new OpError('VALIDATION_ERROR', 'the output of the two runs is incomplete', {
      hint: 'Raise --max-bytes or --timeout and verify again.',
    });
  }
  const [, oldText = '', oldExit, newText = '', newExit] = parts;
  const before = normalizeOutput(oldText);
  const after = normalizeOutput(newText);
  const differences: string[] = [];
  for (let line = 0; line < Math.max(before.length, after.length); line += 1) {
    if (before[line] !== after[line] && differences.length < RECIPE_MIGRATE_MAX_DIFF_LINES) {
      differences.push(`${line + 1}: -${before[line] ?? ''} +${after[line] ?? ''}`);
    }
  }
  return {
    probe,
    identical: differences.length === 0 && oldExit === newExit,
    old_exit: Number(oldExit),
    new_exit: Number(newExit),
    old_lines: before.length,
    new_lines: after.length,
    differences,
  };
}

const previewing = (ctx: OpContext): boolean => optBool(ctx, 'dry-run', false);

function runMigrate(ctx: OpContext): MigrateReport {
  if (verifying(ctx)) {
    // reached only under --dry-run: without it --verify has a remote command
    throw new OpError('DRY_RUN_UNSUPPORTED', '--verify runs on the host and has no preview');
  }
  const out = optStrOrNull(ctx, 'out');
  if ((out === null) === !optBool(ctx, 'dry-run', false)) {
    throw new OpError('INVALID_ARGS', 'recipe migrate takes --dry-run, --out <dir> or --verify', {
      next: 'sshepherd recipe migrate --dry-run',
    });
  }
  const allowed = [loadFilesAllowlist(), loadConfigAllowlist()];
  return migrateConfig(configDir(), out, (name, path) => lintFile({ name, path }, allowed));
}

const verifying = (ctx: OpContext): boolean => optStrOrNull(ctx, 'verify') !== null;

const recipeMigrate: OpSpec<MigrateReport | VerifyReport> = {
  group: 'recipe',
  name: 'migrate',
  summary:
    'Migrate a copy of the config tree (--dry-run or --out), or --verify a probe against its old recipe.',
  args: [
    arg('probe', 'positional', false, 'With --verify: the probe to compare with its old recipe.'),
    arg('out', 'flag', false, 'Write the migrated copy into this new or empty directory.'),
    arg('verify', 'flag', false, 'An ssh alias: run old and new read-only steps there and diff.'),
    arg('dry-run', 'flag', false, 'Report what would change; nothing is kept.'),
  ],
  mutating: false,
  exposes: 'content',
  maskEnvBlocks: true,
  timeoutSec: RECIPE_MIGRATE_TIMEOUT_SEC,
  truncateKeeps: 'head',
  output: 'raw',
  buildRemote: (ctx) => (verifying(ctx) && !previewing(ctx) ? verifyScript(ctx) : null),
  runLocal: (ctx) => runMigrate(ctx),
  // its --dry-run is its own report, read from local files only
  ownDryRun: true,
  plan: () => ({
    remote_command: null,
    local_action: 'report what migrating a copy of the config tree would change',
    undo: 'Nothing to undo: the source tree is only read.',
  }),
  shape: (parsed, ctx) =>
    verifying(ctx) ? compareRuns(reqStr(ctx, 'probe'), String(parsed)) : (parsed as MigrateReport),
  resultError: (data) =>
    (data as Partial<VerifyReport>).identical === false
      ? describeError('MIGRATE_MISMATCH', 'the probe and its old recipe read differently; see data')
      : undefined,
};

export const recipeOps: OpSpec[] = [recipeLint as OpSpec, recipeMigrate as OpSpec];
