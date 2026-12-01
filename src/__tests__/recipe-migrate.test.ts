import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { configDir } from '../config-dir.ts';
import { executeOp } from '../execute.ts';
import { compareRuns, holdsLiteralSecret, lintFile } from '../ops/recipe.ts';
import { migrateConfig, planKey } from '../recipe-migrate.ts';
import { bindRecipe, loadRecipe } from '../recipes.ts';
import { getOp } from '../registry.ts';
import { loadTargets } from '../targets.ts';
import type { OpSpec } from '../types.ts';

const scratch = mkdtempSync(join(tmpdir(), 'recipe-migrate-'));
const live = join(scratch, 'live');
const out = join(scratch, 'staged');
const lint = (name: string, path: string) => lintFile({ name, path }, [{}, {}]);

const head = (name: string, alias: string): string =>
  `name = "${name}"\nalias = "${alias}"\nworkdir = "/opt/myapp"\ndescription = "d"\n`;
const shell = (name: string, run: string, extra = ''): string =>
  `\n[[step]]\nname = "${name}"\nkind = "shell"\n${extra}run = ${run}\n`;

const longBody = `echo "\${HOME:-/}"\n${'echo padding-line-for-length\n'.repeat(60)}echo done`;

const recipes: Record<string, string> = {
  'disk-web-01': head('disk-web-01', 'web-01') + shell('bench', '"df -h"', 'mutates = true\n'),
  'disk-web-02': head('disk-web-02', 'web-02') + shell('bench', '"df -h"', 'mutates = true\n'),
  look: head('look', 'web-01') + shell('state', '"docker ps"', 'mutates = false\n'),
  'unsaid-read': head('unsaid-read', 'web-01') + shell('state', '"docker ps -a"'),
  liar: `${head('liar', 'web-01')}\n# keep this comment\n${shell('wipe', '"rm -rf /tmp/x"', 'mutates = false\n')}`,
  long:
    head('long', 'web-01') +
    shell('write', `'''\n${longBody}'''`) +
    shell('after', '"echo \\"${USER}\\""'),
  swap: `${head('swap', 'web-01')}\n[[step]]\nname = "up"\nkind = "compose"\nrun = "up -d"\n\n[[step]]\nname = "healthy"\nkind = "healthcheck"\ntarget = "app"\n\n[[step]]\nname = "show"\nkind = "shell"\nrun = "docker ps"\n`,
  broken: 'name = "broken"\nalias = "web-01"\nworkdir = "/opt/myapp"\n',
};

const targets = `[myapp-prod]
alias = "web-01"
container = "db"
user = "app"
database = "app"

[myapp-dev]
alias = "web-02"
container = "db"
user = "app"
database = "app"
`;

function tree(dir: string): Record<string, string> {
  const found: Record<string, string> = {};
  for (const entry of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (entry.isFile()) {
      const path = join(entry.parentPath, entry.name);
      found[path.slice(dir.length + 1)] = readFileSync(path, 'utf8');
    }
  }
  return found;
}

function seed(dir: string): void {
  mkdirSync(join(dir, 'recipes'), { recursive: true });
  for (const [name, text] of Object.entries(recipes)) {
    writeFileSync(join(dir, 'recipes', `${name}.toml`), text);
  }
  const old = new Date(Date.now() - 90 * 86_400_000);
  utimesSync(join(dir, 'recipes', 'liar.toml'), old, old);
  writeFileSync(join(dir, 'targets.toml'), targets);
}

let before: Record<string, string>;
let report: ReturnType<typeof migrateConfig>;

beforeAll(() => {
  seed(live);
  before = tree(live);
  report = migrateConfig(live, out, lint);
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

const staged = (...parts: string[]): string => join(out, ...parts);

describe('recipe migrate', () => {
  test('leaves the source tree byte for byte as it was', () => {
    expect(tree(live)).toEqual(before);
  });

  test('every recipe gets the one action its shape allows', () => {
    expect(Object.fromEntries(report.recipes.map((row) => [row.recipe, row.action]))).toEqual({
      broken: 'archived',
      'disk-web-01': 'merged',
      'disk-web-02': 'merged',
      liar: 'rewritten',
      long: 'rewritten',
      look: 'probe',
      swap: 'rewritten',
      'unsaid-read': 'rewritten',
    });
    expect(report.total).toBe(8);
  });

  test('a recipe that only reads becomes a byte-identical probe, the original archived', () => {
    expect(readFileSync(staged('probes', 'look.toml'), 'utf8')).toBe(recipes.look as string);
    expect(readFileSync(staged('recipes', '.archive', 'look.toml'), 'utf8')).toBe(
      recipes.look as string,
    );
    expect(existsSync(staged('recipes', 'look.toml'))).toBe(false);
  });

  test('a shell step that does not say mutates = false never becomes a probe', () => {
    expect(existsSync(staged('probes', 'unsaid-read.toml'))).toBe(false);
  });

  test('per-alias copies merge into one hosts recipe with the same plan on each', () => {
    const merged = loadRecipe('disk', staged('recipes', 'disk.toml'));
    expect(merged.hosts).toEqual(['web-01', 'web-02']);
    for (const alias of ['web-01', 'web-02']) {
      const original = loadRecipe(`disk-${alias}`, join(live, 'recipes', `disk-${alias}.toml`));
      expect(planKey(bindRecipe(merged, alias, null, false))).toBe(planKey(original));
    }
  });

  test('a mutates = false step that writes is flagged true, comments kept', () => {
    const text = readFileSync(staged('recipes', 'liar.toml'), 'utf8');
    expect(text).toBe((recipes.liar as string).replace('mutates = false', 'mutates = true'));
  });

  test('an over-long step moves to a pinned script and the shell text stays the same', () => {
    const recipe = loadRecipe('long', staged('recipes', 'long.toml'));
    expect(recipe.format).toBe(2);
    const bound = bindRecipe(recipe, 'web-01', null, false);
    const original = loadRecipe('long', join(live, 'recipes', 'long.toml'));
    expect(planKey(bound)).toBe(planKey(original));
    const script = readFileSync(staged('recipes', 'scripts', 'long-write.sh'), 'utf8');
    expect(script).toContain('$${HOME:-/}');
    const runs = (loaded: typeof bound) =>
      loaded.steps.map((step) => (step as { run: string }).run);
    expect(runs(bound)).toEqual(runs(original));
    expect(runs(bound)[0]).toContain(longBody);
  });

  test('a rewrite that would not load the same is put back, leaving no script behind', () => {
    const dir = join(scratch, 'oversize');
    mkdirSync(join(dir, 'recipes'), { recursive: true });
    const huge =
      head('huge', 'web-01') + shell('load', `'''echo start\n${'echo row\n'.repeat(4_000)}'''`);
    writeFileSync(join(dir, 'recipes', 'huge.toml'), huge);
    const target = join(scratch, 'oversize-out');
    const result = migrateConfig(dir, target, lint);
    expect(result.recipes[0]?.reason).toBe('the rewritten plan differed; kept as is');
    expect(readFileSync(join(target, 'recipes', 'huge.toml'), 'utf8')).toBe(huge);
    expect(readdirSync(join(target, 'recipes', 'scripts'))).toEqual([]);
  });

  test('the migrated tree has no lint errors', () => {
    const errors = readdirSync(staged('recipes'))
      .filter((file) => file.endsWith('.toml'))
      .flatMap((file) => lint(file.slice(0, -5), staged('recipes', file)))
      .filter((finding) => finding.severity === 'error');
    expect(errors).toEqual([]);
  });

  test('names the steps a successful healthcheck now lets run', () => {
    expect(report.now_runs_after_probe).toEqual([
      { recipe: 'swap', after_step: 'healthy', steps: ['show'] },
    ]);
  });

  test('stale files are listed, not archived, and a rewrite keeps the old mtime', () => {
    expect(report.stale_by_mtime).toEqual(['liar']);
    expect(existsSync(staged('recipes', 'liar.toml'))).toBe(true);
    const again = migrateConfig(out, null, lint);
    expect(again.stale_by_mtime).toEqual(['liar']);
  });

  test('caps only the production target at read', () => {
    const loaded = loadTargets(staged('targets.toml'));
    expect(loaded['myapp-prod']?.maxProfile).toBe('read');
    expect(loaded['myapp-dev']?.maxProfile).toBeNull();
    expect(report.targets_capped).toEqual(['myapp-prod']);
  });

  test('--dry-run reports the same counts and keeps nothing', () => {
    const dry = migrateConfig(live, null, lint);
    expect(dry.counts).toEqual(report.counts);
    expect(dry.out).toBeNull();
    expect(tree(live)).toEqual(before);
  });

  test('refuses a non-empty --out and one inside the source, writing nothing', () => {
    const stagedBefore = tree(out);
    expect(() => migrateConfig(live, out, lint)).toThrow('is not empty');
    expect(() => migrateConfig(live, join(live, 'copy'), lint)).toThrow('must be outside');
    expect(tree(out)).toEqual(stagedBefore);
    expect(tree(live)).toEqual(before);
  });

  test('the op wants exactly one of --dry-run and --out', async () => {
    const op = getOp('recipe', 'migrate') as OpSpec;
    const envelope = await executeOp(op, { alias: '', args: {} });
    expect(envelope.error?.code).toBe('INVALID_ARGS');
  });
});

describe('recipe migrate --verify', () => {
  const marked = (oldText: string, newText: string, newExit = 0): string =>
    `${oldText}\n__SSHEPHERD_MIGRATE_OLD__ 0\n${newText}\n__SSHEPHERD_MIGRATE_NEW__ ${newExit}\n`;

  test('clocks and ages do not count as a difference', () => {
    const result = compareRuns('look', marked('api Up 3 days 10:01:02', 'api Up 4 days 10:01:09'));
    expect(result.identical).toBe(true);
  });

  test('a changed line or exit status does', () => {
    expect(compareRuns('look', marked('api', 'web')).differences).toEqual(['1: -api +web']);
    expect(compareRuns('look', marked('api', 'api', 1)).identical).toBe(false);
  });

  test('a cut output is refused, never called identical', () => {
    expect(() => compareRuns('look', 'api\n__SSHEPHERD_MIGRATE_OLD__ 0\n')).toThrow('incomplete');
  });

  test('refuses before ssh when the old recipe writes', async () => {
    const dir = join(scratch, 'verify');
    mkdirSync(join(dir, 'recipes', '.archive'), { recursive: true });
    mkdirSync(join(dir, 'probes'), { recursive: true });
    writeFileSync(join(dir, 'probes', 'look.toml'), recipes.look as string);
    writeFileSync(
      join(dir, 'recipes', '.archive', 'look.toml'),
      head('look', 'web-01') + shell('state', '"rm -rf /tmp/x"'),
    );
    const previous = process.env.SSHEPHERD_CONFIG_DIR;
    process.env.SSHEPHERD_CONFIG_DIR = dir;
    let calls = 0;
    try {
      const op = getOp('recipe', 'migrate') as OpSpec;
      const envelope = await executeOp(
        op,
        { alias: 'web-01', args: { verify: 'web-01', probe: 'look' } },
        {
          transport: {
            runner: async () => {
              calls += 1;
              throw new Error('ssh must not be reached');
            },
          },
        },
      );
      expect(envelope.error?.code).toBe('PROBE_NOT_READ_ONLY');
      expect(calls).toBe(0);
    } finally {
      process.env.SSHEPHERD_CONFIG_DIR = previous;
      if (previous === undefined) {
        delete process.env.SSHEPHERD_CONFIG_DIR;
      }
    }
  });
});

describe('config directory and lint', () => {
  test('SSHEPHERD_CONFIG_DIR moves the whole tree', () => {
    const previous = process.env.SSHEPHERD_CONFIG_DIR;
    process.env.SSHEPHERD_CONFIG_DIR = out;
    try {
      expect(configDir()).toBe(out);
      expect(loadRecipe('liar').steps[0]?.name).toBe('wipe');
    } finally {
      process.env.SSHEPHERD_CONFIG_DIR = previous;
      if (previous === undefined) {
        delete process.env.SSHEPHERD_CONFIG_DIR;
      }
    }
  });

  test('a method call and a list of names are not literal secrets; a value still is', () => {
    expect(holdsLiteralSecret('secret = sys.stdin.buffer.read()')).toBe(false);
    expect(holdsLiteralSecret("if row[5] not in ('hq_token', 'hq_refresh'):")).toBe(false);
    expect(holdsLiteralSecret('PASSWORD=hunter2hunter2 ./run')).toBe(true);
    expect(holdsLiteralSecret("secret = 'hunter2hunter2'")).toBe(true);
  });
});

describe('landing-config-swap.sh', () => {
  const script = join(import.meta.dir, '..', '..', 'scripts', 'landing-config-swap.sh');
  const dir = join(scratch, 'swap');
  const paths = {
    live: join(dir, 'sshepherd'),
    staging: join(dir, 'sshepherd.v2-staging'),
    state: join(dir, 'state'),
  };
  const swap = (...args: string[]) =>
    Bun.spawnSync(['bash', script, ...args], {
      env: {
        ...process.env,
        SSHEPHERD_LANDING_LIVE: paths.live,
        SSHEPHERD_LANDING_STAGING: paths.staging,
        SSHEPHERD_STATE_DIR: paths.state,
      },
      timeout: 30_000,
    });

  beforeAll(() => {
    seed(paths.live);
    migrateConfig(paths.live, paths.staging, lint);
  });

  test('--dry-run prints the backup and both renames and touches nothing', () => {
    const snapshot = tree(dir);
    const result = swap('--dry-run');
    const text = result.stdout.toString();
    expect(result.exitCode).toBe(0);
    expect(text).toMatch(/^backup: .*config-backup-\d{8}T\d{6}Z\.tgz$/m);
    expect(text).toContain(`rename: ${paths.live} -> ${paths.live}.v1-`);
    expect(text).toContain(`rename: ${paths.staging} -> ${paths.live}`);
    expect(tree(dir)).toEqual(snapshot);
    expect(existsSync(paths.state)).toBe(false);
  });

  test('refuses when the live tree changed after the staged copy', () => {
    const late = join(paths.live, 'recipes', 'look.toml');
    const future = new Date(Date.now() + 60_000);
    utimesSync(late, future, future);
    const result = swap();
    expect(result.exitCode).toBe(2);
    expect(result.stderr.toString()).toContain('changed after the staged copy');
    expect(existsSync(paths.staging)).toBe(true);
    const past = new Date(Date.now() - 60_000);
    utimesSync(late, past, past);
  });

  test('swaps, keeping the old tree and a backup', () => {
    const old = tree(paths.live);
    const next = tree(paths.staging);
    expect(swap().exitCode).toBe(0);
    expect(tree(paths.live)).toEqual(next);
    const kept = readdirSync(dir).find((name) => name.startsWith('sshepherd.v1-')) as string;
    expect(tree(join(dir, kept))).toEqual(old);
    expect(readdirSync(paths.state).filter((name) => name.endsWith('.tgz'))).toHaveLength(1);
    expect(existsSync(paths.staging)).toBe(false);
  });
});
