import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { RECIPE_LINT_MAX_FILES, RECIPE_MIGRATE_STALE_DAYS } from './limits.ts';
import { guardStep, rawStepTables } from './ops/probe.ts';
import { bindRecipe, loadRecipe, planRecipe, type Recipe } from './recipes.ts';
import { loadTargets } from './targets.ts';
import { applyTomlEdits, type TomlEdit, type TomlEntry, tomlEntries } from './toml-locate.ts';
import { parseTomlFile } from './toml-parse.ts';
import { tomlQuote } from './toml-quote.ts';
import { OpError } from './types.ts';

export interface MigrateFinding {
  rule: string;
  severity: string;
  step?: string;
}

export type LintFile = (name: string, path: string) => MigrateFinding[];

export type MigrateAction = 'probe' | 'merged' | 'rewritten' | 'unchanged' | 'archived';

export interface MigratedRecipe {
  recipe: string;
  action: MigrateAction;
  reason: string;
  into?: string;
  fixes?: string[];
}

export interface MigrateReport {
  dry_run: boolean;
  source: string;
  out: string | null;
  total: number;
  counts: {
    probe: number;
    merged: number;
    merged_into: number;
    rewritten: number;
    format2: number;
    mutates_set: number;
    scripts_extracted: number;
    unchanged: number;
    archived_originals: number;
    archived_broken: number;
  };
  now_runs_after_probe: Array<{ recipe: string; after_step: string; steps: string[] }>;
  /** A list under a neutral key: the scrubber masks values under secret-looking names. */
  lint_held_back: Array<{ recipe: string; step: string }>;
  merge_candidates: string[][];
  stale_by_mtime: string[];
  targets_capped: string[];
  recipes: MigratedRecipe[];
}

/** Written last into a migrated tree; the swap script refuses a live tree changed after it. */
const MIGRATED_MARKER = '.migrated-at';
const DAY_MS = 86_400_000;
const PROBE_KINDS = new Set(['shell', 'compose', 'healthcheck', 'http-probe', 'wait']);
const HOST_PROBE_KINDS = new Set(['healthcheck', 'http-probe']);
const PROBE_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const PROD_NAME = /(^|[-_.])prod(uction)?($|[-_.0-9])/i;

interface Source {
  name: string;
  path: string;
  text: string;
  parsed: Record<string, unknown>;
  recipe: Recipe;
  findings: MigrateFinding[];
  atime: Date;
  mtime: Date;
  mode: number;
}

const parseText = (name: string, text: string): Record<string, unknown> =>
  parseTomlFile(text, `recipe '${name}'`, '');

/** What a recipe does on the host, as `deploy run --dry-run` renders it. A script step is rendered
 *  inline so a moved body compares equal to the one it replaces; `mutates` is left out because lint
 *  fixes change it on purpose. */
export function planKey(recipe: Recipe): string {
  const plan = planRecipe({
    ...recipe,
    steps: recipe.steps.map((step) =>
      step.kind === 'shell' || step.kind === 'migrate' ? { ...step, script: undefined } : step,
    ),
  });
  return JSON.stringify([
    plan.workdir,
    plan.steps.map((step) => [step.name, step.kind, step.depends_on, step.remote_command]),
    recipe.rollback,
  ]);
}

function sameFor(original: Recipe, migratedName: string, path: string): boolean {
  try {
    const bound = bindRecipe(loadRecipe(migratedName, path), original.alias, null, false);
    return planKey(bound) === planKey(original);
  } catch (err) {
    if (!(err instanceof Error)) {
      throw err;
    }
    return false;
  }
}

function writeLike(path: string, text: string, like: Source): void {
  writeFileSync(path, text);
  chmodSync(path, like.mode);
  utimesSync(path, like.atime, like.mtime);
}

function archive(recipesDir: string, source: Source): void {
  const dir = join(recipesDir, '.archive');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  let target = join(dir, `${source.name}.toml`);
  for (let copy = 1; existsSync(target); copy += 1) {
    target = join(dir, `${source.name}.${copy}.toml`);
  }
  writeLike(target, source.text, source);
  rmSync(join(recipesDir, `${source.name}.toml`));
}

function probeBlocker(source: Source): string | null {
  const { recipe, parsed, findings, name } = source;
  if (recipe.format !== 1) {
    return 'already format 2';
  }
  if (recipe.rollback !== null || !PROBE_NAME.test(name)) {
    return 'has a rollback block or a name a probe cannot take';
  }
  if (findings.some((finding) => finding.severity === 'error')) {
    return 'has lint errors';
  }
  const declared = rawStepTables(parsed);
  for (const step of recipe.steps) {
    if (!PROBE_KINDS.has(step.kind)) {
      return `has a ${step.kind} step`;
    }
    if (step.kind === 'shell' && declared.get(step.name)?.mutates !== false) {
      return 'a shell step does not declare mutates = false';
    }
    if (guardStep(step).writes.length > 0) {
      return `step '${step.name}' writes`;
    }
  }
  return null;
}

function insertAfterEntry(text: string, entry: TomlEntry, line: string): TomlEdit {
  const newline = text.indexOf('\n', entry.valueEnd);
  const at = newline < 0 ? text.length : newline;
  return { start: at, end: at, text: `\n${line}` };
}

const stepEntries = (entries: TomlEntry[], index: number): Map<string, TomlEntry> =>
  new Map(
    entries
      .filter((entry) => entry.table === 'step' && entry.index === index)
      .map((entry) => [entry.key, entry]),
  );

function parsedSteps(parsed: Record<string, unknown>): Array<Record<string, unknown>> {
  return Array.isArray(parsed.step) ? (parsed.step as Array<Record<string, unknown>>) : [];
}

const TEMPLATED_KEYS = ['run', 'target', 'url'];

/** Lint-driven fixes as edits of the recipe text: say `mutates`, and move an over-long inline step
 *  into a pinned script file (which needs format 2, where `${` is written `$${`). */
function rewrite(
  source: Source,
  recipesDir: string,
): { text: string; fixes: string[]; scripts: string[] } {
  const entries = tomlEntries(source.text);
  const edits: TomlEdit[] = [];
  const fixes: string[] = [];
  const scripts: string[] = [];
  const mutatesRules = new Set(['mutates-unset', 'mutates-false-writes', 'sql-write-unflagged']);
  const long = new Set(
    source.findings.filter((finding) => finding.rule === 'step-too-long').map((f) => f.step),
  );
  const toFormat2 = long.size > 0 && source.recipe.format === 1;
  parsedSteps(source.parsed).forEach((step, index) => {
    const keys = stepEntries(entries, index);
    const name = String(step.name ?? '');
    const kind = keys.get('kind');
    const isMutatesFix = source.findings.some(
      (finding) => finding.step === name && mutatesRules.has(finding.rule),
    );
    if (isMutatesFix && step.kind === 'shell' && kind !== undefined) {
      const declared = keys.get('mutates');
      if (declared === undefined) {
        edits.push(insertAfterEntry(source.text, kind, 'mutates = true'));
      } else {
        edits.push({ start: declared.valueStart, end: declared.valueEnd, text: 'true' });
      }
      fixes.push(`mutates = true on step '${name}'`);
    }
    const run = keys.get('run');
    const extract = long.has(name) && run !== undefined && typeof step.run === 'string';
    if (extract) {
      const slug = `${source.name}-${name}`.replace(/[^A-Za-z0-9_.-]/g, '_');
      const relative = `scripts/${slug}.sh`;
      const body = (step.run as string).replaceAll('${', '$$${');
      const path = join(recipesDir, relative);
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      writeFileSync(path, body, { mode: 0o600 });
      scripts.push(path);
      const sha = new Bun.CryptoHasher('sha256').update(body).digest('hex');
      edits.push({
        start: run.keyStart,
        end: run.valueEnd,
        text: `script = "${relative}"\nsha256 = "${sha}"`,
      });
      fixes.push(`step '${name}' moved to ${relative}`);
    }
    if (!toFormat2) {
      return;
    }
    for (const key of TEMPLATED_KEYS) {
      const entry = keys.get(key);
      if (entry === undefined || (extract && key === 'run')) {
        continue;
      }
      const value = source.text.slice(entry.valueStart, entry.valueEnd);
      if (value.includes('${')) {
        edits.push({
          start: entry.valueStart,
          end: entry.valueEnd,
          text: value.replaceAll('${', '$$${'),
        });
      }
    }
  });
  const first = entries[0];
  if (toFormat2 && first !== undefined) {
    edits.push({ start: first.keyStart, end: first.keyStart, text: 'format = 2\n' });
    fixes.push('format = 2');
  }
  return { text: applyTomlEdits(source.text, edits), fixes, scripts };
}

const stable = (value: unknown): string =>
  JSON.stringify(value, (_key, item) =>
    typeof item === 'object' && item !== null && !Array.isArray(item)
      ? Object.fromEntries(Object.entries(item).sort(([a], [b]) => a.localeCompare(b)))
      : item,
  );

/** Recipes that differ only in `name` and `alias`: one `hosts = [...]` recipe says the same. */
function duplicateGroups(sources: Source[], recipesDir: string): Source[][] {
  const groups = new Map<string, Source[]>();
  for (const source of sources) {
    const path = join(recipesDir, `${source.name}.toml`);
    const parsed = parseText(source.name, readFileSync(path, 'utf8'));
    if (source.recipe.format !== 1) {
      continue;
    }
    const { name: _name, alias: _alias, ...rest } = parsed;
    const key = stable(rest);
    groups.set(key, [...(groups.get(key) ?? []), source]);
  }
  return [...groups.values()].filter((group) => group.length > 1);
}

/** `<stem>-<alias>` names give the merged recipe its name; any other naming is left to a human. */
function sharedStem(group: Source[]): string | null {
  const stems = new Set(
    group.map(({ name, recipe }) =>
      name.endsWith(`-${recipe.alias}`) ? name.slice(0, -recipe.alias.length - 1) : null,
    ),
  );
  const [stem] = stems;
  return stems.size === 1 && typeof stem === 'string' && stem.length > 0 ? stem : null;
}

function mergedText(group: Source[], stem: string, recipesDir: string): string | null {
  const base = group[0] as Source;
  const text = readFileSync(join(recipesDir, `${base.name}.toml`), 'utf8');
  const entries = tomlEntries(text);
  const top = new Map(entries.filter((e) => e.table === '').map((e) => [e.key, e]));
  const alias = top.get('alias');
  const first = entries[0];
  if (alias === undefined || first === undefined) {
    return null;
  }
  const hosts = group.map((member) => tomlQuote(member.recipe.alias)).join(', ');
  const edits: TomlEdit[] = [
    { start: alias.keyStart, end: alias.valueEnd, text: `hosts = [${hosts}]` },
    { start: first.keyStart, end: first.keyStart, text: 'format = 2\n' },
  ];
  const name = top.get('name');
  if (name !== undefined) {
    edits.push({ start: name.valueStart, end: name.valueEnd, text: tomlQuote(stem) });
  }
  parsedSteps(base.parsed).forEach((_step, index) => {
    for (const key of TEMPLATED_KEYS) {
      const entry = stepEntries(entries, index).get(key);
      const value = entry === undefined ? '' : text.slice(entry.valueStart, entry.valueEnd);
      if (entry !== undefined && value.includes('${')) {
        edits.push({
          start: entry.valueStart,
          end: entry.valueEnd,
          text: value.replaceAll('${', '$$${'),
        });
      }
    }
  });
  return applyTomlEdits(text, edits);
}

function stepsAfterProbe(source: Source): MigrateReport['now_runs_after_probe'][number] | null {
  const { steps } = source.recipe;
  const at = steps.findIndex((step) => HOST_PROBE_KINDS.has(step.kind));
  if (at < 0 || at === steps.length - 1) {
    return null;
  }
  return {
    recipe: source.name,
    after_step: (steps[at] as Recipe['steps'][number]).name,
    steps: steps.slice(at + 1).map((step) => step.name),
  };
}

/** `max_profile = "read"` on every database target named, or aliased, as production. */
function capProdTargets(path: string): string[] {
  if (!existsSync(path)) {
    return [];
  }
  const text = readFileSync(path, 'utf8');
  const entries = tomlEntries(text);
  const edits: TomlEdit[] = [];
  const capped: string[] = [];
  for (const table of new Set(entries.map((entry) => entry.table).filter(Boolean))) {
    const own = entries.filter((entry) => entry.table === table);
    const keys = new Map(own.map((entry) => [entry.key, entry]));
    const alias = keys.get('alias');
    const aliasText =
      alias === undefined ? '' : text.slice(alias.valueStart + 1, alias.valueEnd - 1);
    const isProd = PROD_NAME.test(table) || PROD_NAME.test(aliasText);
    const last = own[own.length - 1];
    if (!isProd || !keys.has('database') || keys.has('max_profile') || last === undefined) {
      continue;
    }
    edits.push(insertAfterEntry(text, last, 'max_profile = "read"'));
    capped.push(table);
  }
  if (edits.length > 0) {
    writeFileSync(path, applyTomlEdits(text, edits));
    loadTargets(path);
  }
  return capped;
}

function readSource(recipesDir: string, name: string, lint: LintFile): Source {
  const path = join(recipesDir, `${name}.toml`);
  const stat = statSync(path);
  const text = readFileSync(path, 'utf8');
  const base = { name, path, text, atime: stat.atime, mtime: stat.mtime, mode: stat.mode & 0o777 };
  return {
    ...base,
    parsed: parseText(name, text),
    recipe: loadRecipe(name, path),
    findings: lint(name, path),
  };
}

function migrateRecipes(work: string, lint: LintFile, report: MigrateReport): void {
  const recipesDir = join(work, 'recipes');
  const probesDir = join(work, 'probes');
  if (!existsSync(recipesDir)) {
    return;
  }
  const names = readdirSync(recipesDir)
    .filter((file) => file.endsWith('.toml'))
    .map((file) => basename(file, '.toml'))
    .sort();
  if (names.length > RECIPE_LINT_MAX_FILES) {
    throw new OpError(
      'VALIDATION_ERROR',
      `${names.length} recipe files; recipe migrate reads at most ${RECIPE_LINT_MAX_FILES}`,
      { hint: 'Point SSHEPHERD_CONFIG_DIR at a config tree with fewer recipes.' },
    );
  }
  report.total = names.length;
  const kept: Source[] = [];
  const rows = new Map<string, MigratedRecipe>();
  const row = (entry: MigratedRecipe): void => {
    rows.set(entry.recipe, entry);
  };
  for (const name of names) {
    let source: Source;
    try {
      source = readSource(recipesDir, name, lint);
    } catch (err) {
      if (!(err instanceof Error)) {
        throw err;
      }
      const dir = join(recipesDir, '.archive');
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      cpSync(join(recipesDir, `${name}.toml`), join(dir, `${name}.toml`), {
        preserveTimestamps: true,
      });
      rmSync(join(recipesDir, `${name}.toml`));
      report.counts.archived_broken += 1;
      row({ recipe: name, action: 'archived', reason: 'does not load' });
      continue;
    }
    if ((Date.now() - source.mtime.getTime()) / DAY_MS > RECIPE_MIGRATE_STALE_DAYS) {
      report.stale_by_mtime.push(name);
    }
    const after = stepsAfterProbe(source);
    if (after !== null) {
      report.now_runs_after_probe.push(after);
    }
    const held = source.findings.filter((finding) => finding.rule === 'literal-secret');
    if (held.length > 0) {
      report.lint_held_back.push(...held.map((f) => ({ recipe: name, step: f.step ?? '' })));
      row({
        recipe: name,
        action: 'unchanged',
        reason: 'lint reports a literal value; fix by hand',
      });
      continue;
    }
    const blocker = probeBlocker(source);
    const probePath = join(probesDir, `${name}.toml`);
    if (blocker === null && !existsSync(probePath)) {
      mkdirSync(probesDir, { recursive: true, mode: 0o700 });
      writeLike(probePath, source.text, source);
      archive(recipesDir, source);
      row({ recipe: name, action: 'probe', reason: 'every step only reads' });
      continue;
    }
    kept.push(source);
    const { text, fixes, scripts } = rewrite(source, recipesDir);
    if (fixes.length === 0) {
      row({
        recipe: name,
        action: 'unchanged',
        reason: `no exact pattern to rewrite; not a probe: ${blocker ?? 'a probe has this name'}`,
      });
      continue;
    }
    writeLike(source.path, text, source);
    if (!sameFor(source.recipe, name, source.path)) {
      writeLike(source.path, source.text, source);
      for (const script of scripts) {
        rmSync(script);
      }
      row({ recipe: name, action: 'unchanged', reason: 'the rewritten plan differed; kept as is' });
      continue;
    }
    report.counts.mutates_set += fixes.filter((fix) => fix.startsWith('mutates')).length;
    report.counts.scripts_extracted += scripts.length;
    report.counts.format2 += fixes.includes('format = 2') ? 1 : 0;
    row({ recipe: name, action: 'rewritten', reason: 'lint fixes; same plan', fixes });
  }
  mergeDuplicates(kept, recipesDir, report, row);
  report.recipes = [...rows.values()].sort((a, b) => a.recipe.localeCompare(b.recipe));
}

function mergeDuplicates(
  kept: Source[],
  recipesDir: string,
  report: MigrateReport,
  row: (entry: MigratedRecipe) => void,
): void {
  for (const group of duplicateGroups(kept, recipesDir)) {
    const stem = sharedStem(group);
    const target = join(recipesDir, `${stem}.toml`);
    const text = stem === null || existsSync(target) ? null : mergedText(group, stem, recipesDir);
    if (stem === null || text === null) {
      report.merge_candidates.push(group.map((source) => source.name));
      continue;
    }
    writeFileSync(target, text, { mode: (group[0] as Source).mode });
    if (!group.every((member) => sameFor(member.recipe, stem, target))) {
      rmSync(target);
      report.merge_candidates.push(group.map((source) => source.name));
      continue;
    }
    const newest = group.reduce((a, b) => (a.mtime > b.mtime ? a : b));
    utimesSync(target, newest.atime, newest.mtime);
    for (const member of group) {
      archive(recipesDir, member);
      row({
        recipe: member.name,
        action: 'merged',
        reason: 'differs from the others only in name and alias',
        into: stem,
      });
    }
    report.counts.format2 += 1;
    report.counts.merged_into += 1;
  }
}

const inside = (child: string, parent: string): boolean =>
  child === parent || child.startsWith(`${parent}${sep}`);

/** Copies the config tree at `source` and migrates the copy: into `out`, or into a temporary
 *  directory that is removed when `out` is null. `source` is only read. */
export function migrateConfig(source: string, out: string | null, lint: LintFile): MigrateReport {
  const from = resolve(source);
  if (!existsSync(from)) {
    throw new OpError('VALIDATION_ERROR', `config directory '${from}' does not exist`, {
      hint: 'Point SSHEPHERD_CONFIG_DIR at the config tree to migrate.',
    });
  }
  const to = out === null ? null : resolve(out);
  if (to !== null) {
    if (inside(to, from) || inside(from, to)) {
      throw new OpError('INVALID_ARGS', '--out must be outside the config directory it copies', {
        hint: 'Name a new directory beside it.',
      });
    }
    if (existsSync(to) && readdirSync(to).length > 0) {
      throw new OpError('VALIDATION_ERROR', `--out '${to}' is not empty; nothing was written`, {
        hint: 'Name a new directory, or move the old one aside first.',
      });
    }
  }
  const scratch = to === null ? mkdtempSync(join(tmpdir(), 'sshepherd-migrate-')) : null;
  const work = to ?? join(scratch as string, 'config');
  try {
    cpSync(from, work, { recursive: true, preserveTimestamps: true });
    chmodSync(work, 0o700);
    const report: MigrateReport = {
      dry_run: to === null,
      source: from,
      out: to,
      total: 0,
      counts: {
        probe: 0,
        merged: 0,
        merged_into: 0,
        rewritten: 0,
        format2: 0,
        mutates_set: 0,
        scripts_extracted: 0,
        unchanged: 0,
        archived_originals: 0,
        archived_broken: 0,
      },
      now_runs_after_probe: [],
      lint_held_back: [],
      merge_candidates: [],
      stale_by_mtime: [],
      targets_capped: [],
      recipes: [],
    };
    migrateRecipes(work, lint, report);
    report.targets_capped = capProdTargets(join(work, 'targets.toml'));
    for (const entry of report.recipes) {
      if (entry.action !== 'archived') {
        report.counts[entry.action] += 1;
      }
    }
    report.counts.archived_originals = report.counts.probe + report.counts.merged;
    if (to !== null) {
      writeFileSync(join(to, MIGRATED_MARKER), '', { mode: 0o600 });
    }
    return report;
  } finally {
    if (scratch !== null) {
      rmSync(scratch, { recursive: true, force: true });
    }
  }
}
