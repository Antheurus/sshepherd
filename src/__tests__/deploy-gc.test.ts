import { afterAll, beforeEach, describe, expect, test } from 'bun:test';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DEPLOY_BUILD_LOG_HEAD_BYTES,
  DEPLOY_BUILD_LOG_TAIL_BYTES,
  DEPLOY_GC_REMOTE_MAX_DIRS,
  RECIPE_RUNS_KEEP,
} from '../limits.ts';
import { deployOps } from '../ops/deploy.ts';
import { BUILD_EXIT_MARKER, buildRunScript, type RecipeStep } from '../recipes.ts';
import { executeOp } from '../registry.ts';
import { pruneRunRecords, type RunEntry, recipeRunsPath, runSummary, saveRun } from '../runs.ts';
import type { SshRunner } from '../transport.ts';
import type { OpSpec } from '../types.ts';

const root = mkdtempSync(join(tmpdir(), 'sshepherd-gc-'));
const saved = {
  state: process.env.SSHEPHERD_STATE_DIR,
  recipes: process.env.SSHEPHERD_RECIPES_DIR,
};
const DAY_MS = 86_400_000;
let recipes = '';
let count = 0;
writeFileSync(join(root, 'ssh_config'), 'Host web-01\n  HostName 10.0.0.9\n');

beforeEach(() => {
  count += 1;
  recipes = join(root, `case-${count}`, 'recipes');
  mkdirSync(recipes, { recursive: true });
  process.env.SSHEPHERD_RECIPES_DIR = recipes;
  process.env.SSHEPHERD_STATE_DIR = join(root, `case-${count}`, 'state');
});
afterAll(() => {
  for (const [key, value] of [
    ['SSHEPHERD_STATE_DIR', saved.state],
    ['SSHEPHERD_RECIPES_DIR', saved.recipes],
  ] as const) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
  rmSync(root, { recursive: true, force: true });
});

const op = (name: string): OpSpec => deployOps.find((entry) => entry.name === name) as OpSpec;

function age(path: string, days: number): void {
  const when = new Date(Date.now() - days * DAY_MS);
  utimesSync(path, when, when);
}

function recipe(file: string, daysOld: number, name = file): string {
  const path = join(recipes, `${file}.toml`);
  writeFileSync(path, `name = "${name}"\nalias = "web-01"\nworkdir = "/opt/myapp"\n`);
  age(path, daysOld);
  return path;
}

function entry(runId: string, daysAgo: number): RunEntry {
  const at = new Date(Date.now() - daysAgo * DAY_MS).toISOString();
  return { run_id: runId, alias: 'web-01', at, status: 'ok', steps: [] };
}

const noSsh: SshRunner = async () => {
  throw new Error('ssh must not be opened');
};

async function call(
  name: string,
  args: Record<string, string | boolean> = {},
  alias = '',
  runner: SshRunner = noSsh,
) {
  return executeOp(
    op(name),
    { alias, args },
    {
      transport: { runner },
      sshConfigPath: join(root, 'ssh_config'),
      yes: args['dry-run'] !== true,
      auditLogPath: join(root, `case-${count}`, 'audit.jsonl'),
    },
  );
}

type Row = Record<string, unknown> & { recipe: string };
type Data = Record<string, unknown> & { recipes: Row[]; archive: Row[]; skipped: Row[] };

describe('deploy list', () => {
  test('a recipe never run says run_count 0 and last_run null, and is judged by its file age', async () => {
    recipe('old', 90);
    recipe('fresh', 1);
    const envelope = await call('list', { stale: true });
    const data = envelope.data as Data;
    expect(envelope.error).toBeNull();
    expect(data.recipes.map((row) => [row.recipe, row.run_count, row.last_run])).toEqual([
      ['old', 0, null],
    ]);
    expect([data.total, data.stale_count, data.never_run_count]).toEqual([2, 1, 2]);
  });

  test('a run inside the window keeps an old file fresh; runs are keyed by the declared name', async () => {
    recipe('file-name', 90, 'declared');
    saveRun('declared', entry('run-a', 100), []);
    saveRun('declared', entry('run-b', 5), []);
    const data = (await call('list')).data as Data;
    const row = data.recipes[0] as Row;
    expect([row.recipe, row.run_count, row.stale]).toEqual(['declared', 2, false]);
    expect(row.last_run).toBe(runSummary('declared').last_run);
    expect(Date.now() - Date.parse(row.last_run as string)).toBeLessThan(6 * DAY_MS);
    const narrow = (await call('list', { 'older-than': '2d' })).data as Data;
    expect(narrow.recipes[0]?.stale).toBe(true);
  });

  for (const bad of ['0d', '60', '2h', '-1d', '3651d']) {
    test(`--older-than ${bad} is refused and nothing moves`, async () => {
      recipe('old', 90);
      const envelope = await call('gc', { 'older-than': bad });
      expect(envelope.error?.code).toBe('INVALID_ARGS');
      expect(readdirSync(recipes)).toEqual(['old.toml']);
    });
  }

  test('a missing SSHEPHERD_RECIPES_DIR is refused, never an empty list', async () => {
    process.env.SSHEPHERD_RECIPES_DIR = join(root, 'nowhere');
    expect((await call('list')).error?.code).toBe('VALIDATION_ERROR');
  });
});

describe('deploy gc', () => {
  test('--dry-run reports the stale recipe and changes nothing', async () => {
    recipe('old', 90);
    const envelope = await call('gc', { 'dry-run': true });
    const data = envelope.data as Data;
    expect(data.dry_run).toBe(true);
    expect(data.archive.map((row) => [row.recipe, row.archived_to])).toEqual([['old', undefined]]);
    expect(readdirSync(recipes)).toEqual(['old.toml']);
  });

  test('--yes moves only stale recipes into .archive/, byte for byte, never over an earlier copy', async () => {
    const body = readFileSync(recipe('old', 90), 'utf8');
    recipe('fresh', 1);
    recipe('ran', 90);
    saveRun('ran', entry('run-a', 3), []);
    const first = (await call('gc')).data as Data;
    expect(first.archive.map((row) => row.archived_to)).toEqual(['.archive/old.toml']);
    expect(readdirSync(recipes).sort()).toEqual(['.archive', 'fresh.toml', 'ran.toml']);
    expect(readFileSync(join(recipes, '.archive', 'old.toml'), 'utf8')).toBe(body);

    recipe('old', 90, 'second');
    const again = (await call('gc')).data as Data;
    expect(again.archive[0]?.archived_to).toMatch(/^\.archive\/old\.\d{17}-1\.toml$/);
    expect(readFileSync(join(recipes, '.archive', 'old.toml'), 'utf8')).toBe(body);
    expect(readdirSync(join(recipes, '.archive')).length).toBe(2);
    expect(((await call('list')).data as Data).recipes.map((row) => row.recipe)).toEqual([
      'fresh',
      'ran',
    ]);
  });

  test('an unparsable file and a symbolic link are reported and left in place', async () => {
    const broken = join(recipes, 'broken.toml');
    writeFileSync(broken, 'name = [');
    age(broken, 90);
    const target = join(root, `case-${count}`, 'elsewhere.toml');
    writeFileSync(target, 'name = "linked"\n');
    age(target, 90);
    symlinkSync(target, join(recipes, 'linked.toml'));
    const data = (await call('gc')).data as Data;
    expect(data.archive).toEqual([]);
    expect(data.skipped.map((row) => row.recipe).sort()).toEqual(['broken', 'linked']);
    expect(readdirSync(recipes).sort()).toEqual(['broken.toml', 'linked.toml']);
  });

  test('run state over the keep limit is trimmed to the newest entries, only with --yes', async () => {
    const path = recipeRunsPath('myapp');
    mkdirSync(join(path, '..'), { recursive: true });
    const history = Array.from({ length: RECIPE_RUNS_KEEP + 3 }, (_, n) => entry(`run-${n}`, 1));
    writeFileSync(path, JSON.stringify({ recipe: 'myapp', runs: [], history }));
    const dry = (await call('gc', { 'dry-run': true })).data as Data;
    expect(dry.run_records).toEqual([
      { recipe: 'myapp', history_dropped: 3, snapshots_dropped: 0 },
    ]);
    expect(runSummary('myapp').run_count).toBe(RECIPE_RUNS_KEEP + 3);
    await call('gc');
    const kept = JSON.parse(readFileSync(path, 'utf8')) as { history: RunEntry[] };
    expect(kept.history.map((run) => run.run_id)).toEqual(
      history.slice(3).map((run) => run.run_id),
    );
    expect(pruneRunRecords(false)).toEqual([]);
  });

  test('a host that cannot be reached leaves every recipe in place', async () => {
    recipe('old', 90);
    const down: SshRunner = async () => ({ code: 255, stdout: '', stderr: '', timedOut: false });
    const envelope = await call('gc', {}, 'web-01', down);
    expect(envelope.error).not.toBeNull();
    expect(readdirSync(recipes)).toEqual(['old.toml']);
  });
});

describe('deploy gc --yes that fails part-way', () => {
  test('reports what already moved, names the recipe that did not, and tries no later one', async () => {
    // its time-stamped archive name passes the 255-byte file name limit, so only this move fails
    const long = 'b'.repeat(240);
    recipe('a-first', 90);
    recipe(long, 90, 'second');
    recipe('c-last', 90);
    mkdirSync(join(recipes, '.archive'));
    writeFileSync(join(recipes, '.archive', `${long}.toml`), 'taken\n');
    const envelope = await call('gc');
    const data = envelope.data as Data & { failed: Record<string, string> };
    expect(envelope.error?.code).toBe('VALIDATION_ERROR');
    expect(envelope.error?.message).toBe(
      `recipe 'second' (${long}.toml) could not be moved to .archive/ in the recipes directory ${recipes} (ENAMETOOLONG); 1 moved before it`,
    );
    expect(data.archive.map((row) => [row.recipe, row.archived_to])).toEqual([
      ['a-first', '.archive/a-first.toml'],
    ]);
    expect(data.failed).toEqual({ recipe: 'second', file: `${long}.toml`, errno: 'ENAMETOOLONG' });
    expect(readdirSync(recipes).sort()).toEqual(['.archive', `${long}.toml`, 'c-last.toml']);
  });

  test('a run record that cannot be trimmed still reports the recipe that moved', async () => {
    recipe('old', 90);
    const path = recipeRunsPath('myapp');
    const runs = join(path, '..');
    mkdirSync(runs, { recursive: true });
    const history = Array.from({ length: RECIPE_RUNS_KEEP + 1 }, (_, n) => entry(`run-${n}`, 1));
    writeFileSync(path, JSON.stringify({ recipe: 'myapp', runs: [], history }));
    chmodSync(runs, 0o555);
    try {
      const envelope = await call('gc');
      const data = envelope.data as Data;
      expect(envelope.error?.code).toBe('VALIDATION_ERROR');
      expect(envelope.error?.message).toBe(
        'run records could not be trimmed in the sshepherd state directory (EACCES); 1 recipe(s) moved',
      );
      expect(data.archive.map((row) => row.archived_to)).toEqual(['.archive/old.toml']);
    } finally {
      chmodSync(runs, 0o755);
    }
  }, 30_000);

  test('the CLI exits 2 on a recipes directory it cannot write', () => {
    recipe('old', 90);
    chmodSync(recipes, 0o555);
    try {
      const result = Bun.spawnSync(
        [process.execPath, join(import.meta.dir, '..', 'cli.ts'), 'deploy', 'gc', '--yes'],
        { env: { ...process.env }, timeout: 30_000 },
      );
      const envelope = JSON.parse(result.stdout.toString()) as {
        data: Data;
        error: { code: string; message: string };
      };
      expect([result.exitCode, envelope.error.code]).toEqual([2, 'VALIDATION_ERROR']);
      expect(envelope.error.message).toContain(`${recipes} (EACCES); 0 moved before it`);
      expect(envelope.data.archive).toEqual([]);
    } finally {
      chmodSync(recipes, 0o755);
    }
  }, 60_000);
});

/** An ssh runner that resolves `web-01` and hands the one remote command to `remote`. */
function sshStub(remote: (command: string) => { code: number; stdout: string }): SshRunner {
  return async (args) => {
    if (args[0] === '-G') {
      return { code: 0, stdout: 'hostname 10.0.0.9\n', stderr: '', timedOut: false };
    }
    const reply = args.includes('timeout')
      ? remote(args[args.length - 1] ?? '')
      : { code: 0, stdout: '' };
    return { ...reply, stderr: '', timedOut: false };
  };
}

/** The lock wrapper and the prune script, run for real against a throwaway `$HOME`. */
function shOnHost(home: string, command: string): { code: number; stdout: string } {
  const result = Bun.spawnSync(['sh', '-c', command], {
    env: { ...process.env, HOME: home },
    timeout: 60_000,
  });
  return { code: result.exitCode, stdout: result.stdout.toString() };
}

/** The prune script as sent for a dry run: no lock, so it runs on this machine as it is. */
function localHost(home: string, seen: string[]): SshRunner {
  return sshStub((command) => {
    seen.push(command);
    return shOnHost(home, command);
  });
}

const runId = (n: number): string => `0190a0a0-0000-7000-8000-${String(n).padStart(12, '0')}`;

function hostRun(home: string, name: string, daysOld: number, innerDaysOld = daysOld): string {
  const dir = join(home, '.local', 'state', 'sshepherd', 'runs', name);
  mkdirSync(dir, { recursive: true });
  const log = join(dir, 'detach.log');
  writeFileSync(log, 'line\n');
  age(log, innerDaysOld);
  age(dir, daysOld);
  return dir;
}

describe('deploy gc --alias: host run directories', () => {
  test('a dry run lists only old run-id directories; nothing written within the age is listed', async () => {
    const home = join(root, `case-${count}`, 'home');
    const old = hostRun(home, runId(1), 90);
    hostRun(home, runId(2), 1);
    hostRun(home, runId(3), 90, 1);
    hostRun(home, 'not-a-run', 90);
    const seen: string[] = [];
    const envelope = await call(
      'gc',
      { 'dry-run': true, 'read-host': true },
      'web-01',
      localHost(home, seen),
    );
    const data = envelope.data as { host_runs: { runs: Array<Record<string, unknown>> } };
    expect(envelope.error).toBeNull();
    expect(data.host_runs.runs.map((run) => [run.run_id, run.status])).toEqual([[runId(1), 'old']]);
    expect(existsSync(old)).toBe(true);
    expect(seen.join('\n')).not.toContain('rm -rf');
  });

  test('with --yes the removal runs under the alias lock', async () => {
    let command = '';
    const envelope = await call(
      'gc',
      {},
      'web-01',
      sshStub((sent) => {
        command = sent;
        return { code: 0, stdout: '' };
      }),
    );
    expect(envelope.error).toBeNull();
    expect(command).toStartWith("sh -c 'L=/tmp/sshepherd-lock-");
    expect(command).toContain('rm -rf');
  });

  test('--yes removes old run directories, keeps the rest, and stops at the cap', async () => {
    const home = join(root, `case-${count}`, 'home');
    const old = Array.from({ length: DEPLOY_GC_REMOTE_MAX_DIRS + 1 }, (_, n) =>
      hostRun(home, runId(n + 10), 90),
    );
    const fresh = hostRun(home, runId(1), 1);
    const other = hostRun(home, 'not-a-run', 90);
    const outside = join(root, `case-${count}`, 'outside');
    mkdirSync(outside);
    symlinkSync(outside, join(home, '.local', 'state', 'sshepherd', 'runs', runId(2)));
    // the lock wrapper needs a Linux host: the script inside it is run here, `"$@"` unwrapped
    const unlocked = (sent: string): string => {
      const marker = ' sshepherd-lock ';
      return sent.slice(sent.lastIndexOf(marker) + marker.length);
    };
    const envelope = await call(
      'gc',
      {},
      'web-01',
      sshStub((sent) => shOnHost(home, unlocked(sent))),
    );
    const data = envelope.data as {
      host_runs: { runs: Array<{ status: string }>; more: boolean };
    };
    expect(envelope.error).toBeNull();
    expect(data.host_runs.more).toBe(true);
    expect(data.host_runs.runs.map((run) => run.status)).toEqual(
      Array.from({ length: DEPLOY_GC_REMOTE_MAX_DIRS }, () => 'removed'),
    );
    expect(old.filter((dir) => existsSync(dir)).length).toBe(1);
    expect([existsSync(fresh), existsSync(other), existsSync(outside)]).toEqual([true, true, true]);
  }, 90_000);
});

describe('the CLI', () => {
  function cli(...argv: string[]) {
    const result = Bun.spawnSync(
      [process.execPath, join(import.meta.dir, '..', 'cli.ts'), 'deploy', ...argv],
      { env: { ...process.env }, timeout: 30_000 },
    );
    return {
      code: result.exitCode,
      envelope: JSON.parse(result.stdout.toString()) as { data: Data },
    };
  }

  test('gc is a dry run until --yes; list --stale takes no recipe', () => {
    recipe('old', 90);
    recipe('fresh', 1);
    const listed = cli('list', '--stale');
    expect(listed.code).toBe(0);
    expect(listed.envelope.data.recipes.map((row) => row.recipe)).toEqual(['old']);
    const dry = cli('gc', '--older-than', '60d');
    expect([dry.code, dry.envelope.data.dry_run]).toEqual([0, true]);
    expect(readdirSync(recipes).sort()).toEqual(['fresh.toml', 'old.toml']);
    const both = cli('gc', '--yes', '--dry-run');
    expect(both.envelope.data.dry_run).toBe(true);
    const done = cli('gc', '--yes');
    expect([done.code, done.envelope.data.dry_run]).toEqual([0, false]);
    expect(readdirSync(recipes).sort()).toEqual(['.archive', 'fresh.toml']);
  }, 60_000);
});

describe('build step log cap', () => {
  function build(docker: string): { log: Buffer; text: string } {
    const dir = join(root, `case-${count}`);
    mkdirSync(join(dir, 'bin'), { recursive: true });
    writeFileSync(join(dir, 'bin', 'docker'), `#!/bin/sh\n${docker}\n`);
    chmodSync(join(dir, 'bin', 'docker'), 0o755);
    const step = { kind: 'build', name: 'bake', services: ['api'], mutates: true } as RecipeStep;
    const script = buildRunScript([step], dir, {
      runId: runId(1),
      stage: join(dir, 'stage'),
    });
    const env = { ...process.env, HOME: dir, PATH: `${join(dir, 'bin')}:${process.env.PATH}` };
    Bun.spawnSync(['sh', '-c', script], { env, timeout: 20_000 });
    const path = join(dir, '.local', 'state', 'sshepherd', 'runs', runId(1), 'step-0.build.log');
    const deadline = Date.now() + 20_000;
    let log = Buffer.alloc(0);
    while (Date.now() < deadline) {
      log = existsSync(path) ? readFileSync(path) : log;
      if (log.includes(BUILD_EXIT_MARKER)) {
        break;
      }
      Bun.sleepSync(50);
    }
    return { log, text: log.toString() };
  }

  test("a short build keeps every line, stderr included, and compose's own exit status", () => {
    const { text } = build('echo one; echo two >&2; exit 17');
    expect(text).toBe(`one\ntwo\n${BUILD_EXIT_MARKER} 17\n`);
  });

  test('a noisy build keeps the head and the end, within the cap', () => {
    const total = DEPLOY_BUILD_LOG_HEAD_BYTES + DEPLOY_BUILD_LOG_TAIL_BYTES + 3_000_000;
    const { log, text } = build(
      `echo FIRST; head -c ${total} /dev/zero | tr '\\0' x; echo; echo LAST; exit 3`,
    );
    const trailer = `${BUILD_EXIT_MARKER} 3\n`;
    expect(log.length).toBe(
      DEPLOY_BUILD_LOG_HEAD_BYTES + DEPLOY_BUILD_LOG_TAIL_BYTES + trailer.length,
    );
    expect(text.startsWith('FIRST\n')).toBe(true);
    expect(text.endsWith(`\nLAST\n${trailer}`)).toBe(true);
  }, 30_000);
});
