import { afterAll, beforeEach, describe, expect, test } from 'bun:test';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { STDERR_TAIL_MAX_BYTES, STDERR_TAIL_MAX_LINES } from '../limits.ts';
import { deployOps } from '../ops/deploy.ts';
import { lintRecipes } from '../ops/recipe.ts';
import { executeOp } from '../registry.ts';
import { recipeRunsPath, rollbackSnapshots, runSummary, saveRun } from '../runs.ts';
import { stderrTail } from '../stderr-tail.ts';
import type { SshRunner } from '../transport.ts';
import type { OpSpec } from '../types.ts';

const root = mkdtempSync(join(tmpdir(), 'sshepherd-names-'));
const KEYS = [
  'SSHEPHERD_STATE_DIR',
  'SSHEPHERD_CONFIG_DIR',
  'SSHEPHERD_RECIPES_DIR',
  'SSHEPHERD_RECIPE_PATH',
] as const;
const saved = KEYS.map((key) => [key, process.env[key]] as const);
writeFileSync(join(root, 'ssh_config'), 'Host web-01\n  HostName 10.0.0.9\n');

let count = 0;
let dir = '';
let recipes = '';
beforeEach(() => {
  count += 1;
  dir = join(root, `case-${count}`);
  recipes = join(dir, 'config', 'recipes');
  mkdirSync(recipes, { recursive: true });
  process.env.SSHEPHERD_STATE_DIR = join(dir, 'state');
  process.env.SSHEPHERD_CONFIG_DIR = join(dir, 'config');
  delete process.env.SSHEPHERD_RECIPES_DIR;
  delete process.env.SSHEPHERD_RECIPE_PATH;
});
afterAll(() => {
  for (const [key, value] of saved) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
  rmSync(root, { recursive: true, force: true });
});

const snapshot = (runId: string, tag: string) => ({
  run_id: runId,
  alias: 'web-01',
  step: 'snap',
  image: 'app:latest',
  image_id: 'sha256:aaaa',
  tag,
  at: '2026-12-01T00:00:00.000Z',
});

function recipe(stem: string, name: string | null = stem): string {
  const path = join(recipes, `${stem}.toml`);
  writeFileSync(
    path,
    `${name === null ? '' : `name = "${name}"\n`}alias = "web-01"\nworkdir = "/opt/myapp"\ndescription = "d"\nrollback = "none: nothing"\n\n[[step]]\nkind = "shell"\nname = "go"\nrun = "true"\nmutates = false\n`,
  );
  return path;
}

describe('run state is keyed by the exact recipe name', () => {
  test('names the old sanitiser merged, or a case-insensitive disk would, get their own file', () => {
    const names = ['web@prod', 'web_prod', 'web%40prod', 'Web_prod', 'web prod', 'web/prod'];
    const files = names.map((name) => basename(recipeRunsPath(name)).toLowerCase());
    expect(new Set(files).size).toBe(names.length);
    expect(basename(recipeRunsPath('web_prod'))).toBe('web_prod.json');
    expect(basename(recipeRunsPath('web@prod'))).toBe('web%40prod.json');
  });

  test('two long names that start alike stay apart and fit a file name', () => {
    const [a, b] = [`${'@'.repeat(200)}a`, `${'@'.repeat(200)}b`];
    expect(recipeRunsPath(a)).not.toBe(recipeRunsPath(b));
    saveRun(a, null, [snapshot('run-a', 'tag-a')]);
    expect(rollbackSnapshots(a, 'web-01', null).map((r) => r.tag)).toEqual(['tag-a']);
    expect(rollbackSnapshots(b, 'web-01', null)).toEqual([]);
  });

  test('a snapshot of web@prod is never restored for web_prod on the same alias', () => {
    saveRun('web@prod', null, [snapshot('run-at', 'tag-at')]);
    expect(rollbackSnapshots('web_prod', 'web-01', null)).toEqual([]);
    expect(runSummary('web_prod').run_count).toBe(0);
    expect(rollbackSnapshots('web@prod', 'web-01', null).map((r) => r.tag)).toEqual(['tag-at']);
  });

  test('a state file naming another recipe is refused, never read as this one', () => {
    saveRun('other', null, [snapshot('run-o', 'tag-o')]);
    copyFileSync(recipeRunsPath('other'), recipeRunsPath('shop'));
    expect(() => rollbackSnapshots('shop', 'web-01', null)).toThrow(
      'it holds the runs of another recipe',
    );
  });
});

describe('a name two recipe files use', () => {
  const calls: string[] = [];
  const ssh: SshRunner = async () => {
    calls.push('ssh');
    throw new Error('ssh must not be opened');
  };

  const call = (op: string, args: Record<string, string | boolean>) =>
    executeOp(
      deployOps.find((entry) => entry.name === op) as OpSpec,
      { alias: 'web-01', args },
      {
        transport: { runner: ssh },
        sshConfigPath: join(root, 'ssh_config'),
        yes: true,
        auditLogPath: join(dir, 'audit.jsonl'),
      },
    );

  for (const [op, args] of [
    ['run', { recipe: 'shop' }],
    ['run', { recipe: 'shop', 'dry-run': true }],
    ['run', { recipe: 'shop', detach: true }],
    ['run', { recipe: 'shop-copy' }],
    ['rollback', { recipe: 'shop' }],
    ['rollback', { recipe: 'shop-copy', 'dry-run': true }],
  ] as const) {
    test(`deploy ${op} ${JSON.stringify(args)}: refused, both files named, no ssh`, async () => {
      const first = recipe('shop');
      const second = recipe('shop-copy', 'shop');
      calls.length = 0;
      const envelope = await call(op, { ...args });
      expect(envelope.error?.code).toBe('RECIPE_NAME_CONFLICT');
      expect(envelope.error?.message).toContain(basename(first));
      expect(envelope.error?.message).toContain(basename(second));
      expect(calls).toEqual([]);
    });
  }

  test('deploy wait of a run recorded under that name is refused', async () => {
    recipe('shop');
    recipe('shop-copy', 'shop');
    const runId = '01900000-0000-7000-8000-000000000001';
    saveRun(
      'shop',
      {
        run_id: runId,
        alias: 'web-01',
        at: '2026-12-01T00:00:00.000Z',
        status: 'running',
        detached: { attempt: 'a1' },
        steps: [],
      },
      [],
    );
    calls.length = 0;
    const envelope = await call('wait', { recipe: 'shop', run: runId });
    expect(envelope.error?.code).toBe('RECIPE_NAME_CONFLICT');
    expect(calls).toEqual([]);
  });

  test('a file without a name clashes with one declaring its lookup name', async () => {
    recipe('shop', null);
    recipe('other', 'shop');
    const envelope = await call('run', { recipe: 'shop', 'dry-run': true });
    expect(envelope.error?.code).toBe('RECIPE_NAME_CONFLICT');
  });

  test('one file reached through a link is one file', async () => {
    const path = recipe('shop');
    symlinkSync(path, join(recipes, 'shop-link.toml'));
    const envelope = await call('run', { recipe: 'shop', 'dry-run': true });
    expect(envelope.error).toBeNull();
  });

  test('recipe lint reports duplicate-name as an error, for --all and for one of the files', () => {
    recipe('shop');
    recipe('shop-copy', 'shop');
    recipe('blog');
    for (const report of [lintRecipes(null, true), lintRecipes('shop-copy', false)]) {
      const found = report.findings.filter((finding) => finding.rule === 'duplicate-name');
      expect(found.map((finding) => [finding.severity, finding.recipe])).toEqual([
        ['error', 'shop'],
      ]);
      expect(found[0]?.message).toContain('shop.toml');
      expect(found[0]?.message).toContain('shop-copy.toml');
      expect(report.errors).toBe(1);
    }
    expect(lintRecipes('blog', false).errors).toBe(0);
  });
});

describe('the one stderr tail', () => {
  test('keeps the last lines', () => {
    const lines = Array.from({ length: STDERR_TAIL_MAX_LINES + 5 }, (_, i) => `line ${i}`);
    expect(stderrTail(`${lines.join('\n')}\n`)).toBe(lines.slice(5).join('\n'));
  });

  test('drops whole lines before cutting one', () => {
    const long = 'x'.repeat(STDERR_TAIL_MAX_BYTES - 10);
    expect(stderrTail(`first line of words\n${long}`)).toBe(long);
  });

  for (const [label, token] of [
    ['a mask', '***MASKED***'],
    ['a bare mask', '***'],
    ['a multi-byte character', '€'],
  ] as const) {
    test(`a one-line cut never splits ${label}`, () => {
      for (let inside = 1; inside < Buffer.byteLength(token); inside++) {
        const after = 'z'.repeat(STDERR_TAIL_MAX_BYTES - Buffer.byteLength(token) + inside);
        const tail = stderrTail(`${'a'.repeat(50)}${token}${after}`);
        expect(tail).toBe(after);
      }
    });
  }

  test('a cut inside a word drops the partial word', () => {
    const rest = 'y '.repeat(STDERR_TAIL_MAX_BYTES / 2 - 2);
    expect(stderrTail(`${'w'.repeat(100)} ${rest}end`)).toBe(`${rest}end`);
  });
});
