import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { holdsLiteralSecret, type LintReport, lintRecipes } from '../ops/recipe.ts';
import { executeOp, getOp } from '../registry.ts';
import type { OpSpec } from '../types.ts';

const KEYS = [
  'SSHEPHERD_RECIPES_DIR',
  'SSHEPHERD_FILES_ALLOWLIST_PATH',
  'SSHEPHERD_CONFIG_ALLOWLIST_PATH',
] as const;
const saved: Record<string, string | undefined> = {};
let scratch = '';
let recipes = '';

beforeAll(() => {
  for (const key of KEYS) {
    saved[key] = process.env[key];
  }
  scratch = mkdtempSync(join(tmpdir(), 'sshepherd-lint-'));
  recipes = join(scratch, 'recipes');
  mkdirSync(recipes);
  writeFileSync(join(scratch, 'allow.toml'), '[web-01]\npaths = ["/opt/myapp/.env"]\n');
  process.env.SSHEPHERD_RECIPES_DIR = recipes;
  process.env.SSHEPHERD_FILES_ALLOWLIST_PATH = join(scratch, 'allow.toml');
  process.env.SSHEPHERD_CONFIG_ALLOWLIST_PATH = join(scratch, 'allow.toml');

  const recipe = (name: string, body: string): void =>
    writeFileSync(join(recipes, `${name}.toml`), body);
  const header = (extra = 'description = "Deploy myapp"\n', workdir = '/opt/myapp'): string =>
    `alias = "web-01"\nworkdir = "${workdir}"\n${extra}`;
  const step = (name: string, run: string, extra = 'mutates = false\n'): string =>
    `[[step]]\nname = "${name}"\nkind = "shell"\nrun = '''${run}'''\n${extra}`;

  recipe('myapp-clean', `${header()}${step('look', 'df -h')}`);
  recipe(
    'myapp-deploy',
    `${header('', '/srv/other')}` +
      step('unset', 'df -h', '') +
      step('lies', 'rm -rf build') +
      step('sql', 'psql -c "DELETE FROM jobs"', '') +
      step('long', `echo ${'a'.repeat(1_600)}`) +
      step('secret', 'API_TOKEN=abc123def456ghi789 ./run', 'mutates = true\n') +
      step('sha', 'git checkout 0123456789abcdef0123456789abcdef01234567', 'mutates = true\n'),
  );
  recipe(
    'myapp-two',
    `format = 2\n${header('description = "d"\nrollback = "none: restart only"\n')}${step('go', 'docker compose restart', 'mutates = true\n')}`,
  );
  recipe('myapp-broken', 'alias = "web-01"\n[[step]\n');
});

afterAll(() => {
  for (const key of KEYS) {
    if (saved[key] === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = saved[key];
    }
  }
  rmSync(scratch, { recursive: true, force: true });
});

const rulesOf = (report: LintReport): string[] =>
  report.findings.map((f) => `${f.severity} ${f.rule}${f.step ? ` ${f.step}` : ''}`).sort();

describe('literal secret', () => {
  test.each([
    'API_TOKEN=abc123def456ghi789 ./run',
    'docker run -e POSTGRES_PASSWORD="hunter2hunter2" postgres',
    "psql postgres://app:s3cretpassw0rd@127.0.0.1/app -c 'SELECT 1'",
    'curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9abcdef" http://127.0.0.1/',
  ])('written into the recipe: %s', (line) => {
    expect(holdsLiteralSecret(line)).toBe(true);
  });

  test.each([
    'echo "JWT_SECRET=$JWT" >> .env',
    'echo "S3_SECRET_KEY=${S3_SECRET}" >> .env',
    'POSTGRES_PASSWORD=$(openssl rand -hex 24)',
    'grep -q "MAIL_API_KEY=" .env',
    'DATABASE_URL=postgres://app:$PW@db/app',
    'df -h',
  ])('only referred to: %s', (line) => {
    expect(holdsLiteralSecret(line)).toBe(false);
  });
});

describe('recipe lint', () => {
  test('a clean format-1 recipe has no findings', () => {
    expect(lintRecipes('myapp-clean', false).findings).toEqual([]);
  });

  test('every rule fires on the recipe that breaks it, errors first', () => {
    const report = lintRecipes('myapp-deploy', false);
    expect(rulesOf(report)).toEqual(
      [
        'error literal-secret secret',
        'error mutates-false-writes lies',
        'error mutates-unset sql',
        'error mutates-unset unset',
        'error sql-write-unflagged sql',
        'error step-too-long long',
        'warning hardcoded-sha sha',
        'warning missing-description',
        'warning no-rollback',
        'warning workdir-not-allowlisted',
      ].sort(),
    );
    expect(report.errors).toBe(6);
    expect(report.warnings).toBe(4);
    expect(report.findings.slice(0, 6).every((f) => f.severity === 'error')).toBe(true);
    expect(JSON.stringify(report)).not.toContain('abc123def456ghi789');
  });

  test('a format-2 recipe with a stated "none" rollback is clean', () => {
    expect(lintRecipes('myapp-two', false).findings).toEqual([]);
  });

  test('--all checks every file and reports an unloadable one as a finding', () => {
    const report = lintRecipes(null, true);
    expect(report.checked).toBe(4);
    expect(report.by_rule).toContainEqual({ rule: 'load-error', count: 1 });
    expect(report.recipes_with_findings).toBe(2);
  });

  test('findings with errors are LINT_FINDINGS and keep data; a clean run is ok', async () => {
    const op = getOp('recipe', 'lint') as OpSpec;
    const bad = await executeOp(op, { alias: '', args: { all: true } });
    expect(bad.ok).toBe(false);
    expect(bad.error?.code).toBe('LINT_FINDINGS');
    expect((bad.data as LintReport).checked).toBe(4);
    expect((bad.data as LintReport).by_rule).toContainEqual({ rule: 'literal-secret', count: 1 });
    const clean = await executeOp(op, { alias: '', args: { recipe: 'myapp-clean' } });
    expect(clean.ok).toBe(true);
    expect(clean.error).toBeNull();
  });

  test('neither a name nor --all, and an unknown name, are refused', () => {
    expect(() => lintRecipes(null, false)).toThrow('one recipe name or --all');
    expect(() => lintRecipes('myapp-clean', true)).toThrow('one recipe name or --all');
    expect(() => lintRecipes('myapp-cleen', false)).toThrow('not found');
  });

  test('the CLI exits 2 on findings, 0 on a clean recipe and 1 on an internal failure', () => {
    const cli = join(import.meta.dir, '..', 'cli.ts');
    const exit = (args: string[], env: Record<string, string> = {}): number | null =>
      Bun.spawnSync(['bun', cli, 'recipe', 'lint', ...args], {
        env: { ...(process.env as Record<string, string>), ...env },
        stdout: 'pipe',
        stderr: 'pipe',
        timeout: 20_000,
      }).exitCode;
    expect(exit(['--all'])).toBe(2);
    expect(exit(['myapp-clean'])).toBe(0);
    const notADirectory = join(recipes, 'myapp-clean.toml');
    expect(exit(['--all'], { SSHEPHERD_RECIPES_DIR: notADirectory })).toBe(1);
  });
});
