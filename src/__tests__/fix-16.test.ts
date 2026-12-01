import { afterAll, beforeEach, describe, expect, test } from 'bun:test';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DEPLOY_DETACH_LOG_HEAD_BYTES,
  DEPLOY_DETACH_LOG_TAIL_BYTES,
  DEPLOY_DETACH_LOG_TAIL_SLOTS,
} from '../limits.ts';
import { deployOps, detachScript } from '../ops/deploy.ts';
import { executeOp } from '../registry.ts';
import {
  findRun,
  planResume,
  pruneRunRecords,
  type RunEntry,
  recipeRunsPath,
  rollbackSnapshots,
  runSummary,
  STEP_STATUS_MARKER,
  saveRun,
} from '../runs.ts';
import type { SshRunner } from '../transport.ts';
import type { OpError, OpSpec } from '../types.ts';

const root = mkdtempSync(join(tmpdir(), 'sshepherd-fix16-'));
const saved = {
  state: process.env.SSHEPHERD_STATE_DIR,
  recipes: process.env.SSHEPHERD_RECIPES_DIR,
  recipe: process.env.SSHEPHERD_RECIPE_PATH,
};
let count = 0;
let dir = '';
writeFileSync(join(root, 'ssh_config'), 'Host web-01\n  HostName 10.0.0.9\n');

beforeEach(() => {
  count += 1;
  dir = join(root, `case-${count}`);
  mkdirSync(join(dir, 'recipes'), { recursive: true });
  process.env.SSHEPHERD_RECIPES_DIR = join(dir, 'recipes');
  process.env.SSHEPHERD_STATE_DIR = join(dir, 'state');
  delete process.env.SSHEPHERD_RECIPE_PATH;
});
afterAll(() => {
  for (const [key, value] of [
    ['SSHEPHERD_STATE_DIR', saved.state],
    ['SSHEPHERD_RECIPES_DIR', saved.recipes],
    ['SSHEPHERD_RECIPE_PATH', saved.recipe],
  ] as const) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
  rmSync(root, { recursive: true, force: true });
});

const run = (runId: string): RunEntry => ({
  run_id: runId,
  alias: 'web-01',
  at: '2026-12-01T00:00:00.000Z',
  status: 'ok',
  steps: [],
});

const BAD = '{"recipe":"shop","history":[{"run_id":"SECRETISH';

function corrupt(recipe: string, content = BAD): string {
  saveRun(recipe, run('seed'), []);
  writeFileSync(recipeRunsPath(recipe), content);
  return recipeRunsPath(recipe);
}

function thrown(work: () => unknown): OpError {
  try {
    work();
  } catch (err) {
    return err as OpError;
  }
  throw new Error('nothing was thrown');
}

describe('an unreadable run state is a named error', () => {
  const readers: Array<[string, () => unknown]> = [
    ['runSummary', () => runSummary('shop')],
    ['rollbackSnapshots', () => rollbackSnapshots('shop', 'web-01', null)],
    ['planResume', () => planResume('shop', 'web-01', [{ name: 'a', kind: 'shell' }], 'a', 'x')],
    ['findRun', () => findRun('seed')],
    ['pruneRunRecords', () => pruneRunRecords(false)],
    ['saveRun', () => saveRun('shop', run('next'), [])],
  ];
  for (const [name, read] of readers) {
    test(`${name}: RUN_STATE_CORRUPT naming the recipe and the way out, never the contents`, () => {
      const path = corrupt('shop');
      const err = thrown(read);
      expect(err.code).toBe('RUN_STATE_CORRUPT');
      expect(err.message).toContain("recipe 'shop'");
      expect(err.extras.hint).toContain(path);
      expect(`${err.message} ${err.extras.hint}`).not.toContain('SECRETISH');
      expect(readFileSync(path, 'utf8')).toBe(BAD);
    });
  }

  for (const [label, content] of [
    ['null', 'null'],
    ['a list', '[]'],
    ['history that is not a list', '{"history":{},"runs":[]}'],
    ['an empty object', '{}'],
    ['an empty file', ''],
  ] as const) {
    test(`valid-looking wrong shape (${label}) is unreadable too`, () => {
      corrupt('shop', content);
      expect(thrown(() => runSummary('shop')).code).toBe('RUN_STATE_CORRUPT');
    });
  }

  test('no file is still an empty history', () => {
    expect(runSummary('never')).toEqual({ run_count: 0, last_run: null });
  });

  test('a run recorded in a readable file is found beside a corrupt one', () => {
    corrupt('shop');
    saveRun('other', run('run-o'), []);
    expect(findRun('run-o').recipe).toBe('other');
  });

  const noSsh: SshRunner = async () => {
    throw new Error('ssh must not be opened');
  };

  async function call(name: string, args: Record<string, string | boolean>, alias = '') {
    return executeOp(
      deployOps.find((entry) => entry.name === name) as OpSpec,
      { alias, args },
      {
        transport: { runner: noSsh },
        sshConfigPath: join(root, 'ssh_config'),
        yes: true,
        auditLogPath: join(dir, 'audit.jsonl'),
      },
    );
  }

  function recipe(name: string): void {
    const path = join(dir, 'recipes', `${name}.toml`);
    process.env.SSHEPHERD_RECIPE_PATH = path;
    writeFileSync(
      path,
      `name = "${name}"\nalias = "web-01"\nworkdir = "/opt/myapp"\n\n[[step]]\nkind = "shell"\nname = "go"\nrun = "true"\n`,
    );
  }

  for (const [name, args, alias] of [
    ['list', {}, ''],
    ['gc', {}, ''],
    ['run', { recipe: 'shop' }, 'web-01'],
    ['run', { recipe: 'shop', detach: true }, 'web-01'],
    ['rollback', { recipe: 'shop' }, 'web-01'],
  ] as const) {
    test(`deploy ${name} ${JSON.stringify(args)}: RUN_STATE_CORRUPT, no ssh, file untouched`, async () => {
      recipe('shop');
      const path = corrupt('shop');
      const envelope = await call(name, { ...args }, alias);
      expect(envelope.error?.code).toBe('RUN_STATE_CORRUPT');
      expect(readFileSync(path, 'utf8')).toBe(BAD);
    });
  }

  test('deploy gc changes nothing when the corrupt file belongs to no listed recipe', async () => {
    recipe('old');
    const path = join(dir, 'recipes', 'old.toml');
    Bun.spawnSync(['touch', '-t', '202001010000', path], { timeout: 5_000 });
    corrupt('orphan');
    const envelope = await call('gc', {});
    expect(envelope.error?.code).toBe('RUN_STATE_CORRUPT');
    expect(existsSync(path)).toBe(true);
  });
});

describe('the detached run log is capped', () => {
  const EXIT = '__SSHEPHERD_RUN_EXIT__';
  const CAP = DEPLOY_DETACH_LOG_HEAD_BYTES + DEPLOY_DETACH_LOG_TAIL_BYTES;

  function start(command: string) {
    const bin = join(dir, 'bin');
    mkdirSync(bin, { recursive: true });
    // `timeout -k <s> <s> cmd`: macOS ships none
    writeFileSync(join(bin, 'timeout'), '#!/bin/sh\nshift 3\nexec "$@"\n');
    chmodSync(join(bin, 'timeout'), 0o755);
    const file = join(dir, 'detach-a1');
    writeFileSync(`${file}.sh`, detachScript('a1', `sh -c '${command}'`));
    const child = Bun.spawn(['sh', '-c', `sh "${file}.sh" > "${file}.log" 2> "${file}.err"`], {
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}` },
      timeout: 40_000,
    });
    const read = (ext: 'log' | 'err') =>
      existsSync(`${file}.${ext}`) ? readFileSync(`${file}.${ext}`, 'utf8') : '';
    return { child, read };
  }

  async function finish(command: string) {
    const started = start(command);
    await started.child.exited;
    return { log: started.read('log'), err: started.read('err') };
  }

  test('a short run keeps every line and its own exit status', async () => {
    const { log, err } = await finish('echo one; echo two >&2; exit 17');
    expect(log).toBe(`one\n\n${EXIT} 17\n`);
    expect(err).toBe('two\n');
  });

  test('stderr without a final newline keeps its text', async () => {
    const { err } = await finish('printf partial >&2');
    expect(err).toBe('partial\n');
  });

  test('a noisy run keeps first and last lines, every status marker, and the cap', async () => {
    const noise = `awk "BEGIN { for (i = 0; i < ${Math.ceil((CAP + 2_000_000) / 100)}; i++) printf \\"%099d\\\\n\\", i }"`;
    const marker = `${STEP_STATUS_MARKER} 1 begin 5`;
    const command = `echo FIRST; echo EFIRST >&2; ${noise}; echo "${marker}"; ${noise}; ${noise} >&2; echo LAST; echo ELAST >&2; exit 3`;
    const { log, err } = await finish(command);
    expect(log.startsWith('FIRST\n')).toBe(true);
    expect(log.endsWith(`\nLAST\n\n${EXIT} 3\n`)).toBe(true);
    expect(log.split(marker).length).toBe(2);
    expect(log).toMatch(/\n\[sshepherd: \d+ bytes cut from the middle of this log\]\n/);
    expect(err.startsWith('EFIRST\n')).toBe(true);
    expect(err.endsWith('\nELAST\n')).toBe(true);
    expect(err).toContain('bytes cut from the middle');
    for (const text of [log, err]) {
      expect(text.length).toBeLessThan(CAP + 4_096);
      expect(text.length).toBeGreaterThan(CAP - 4_096);
    }
  }, 40_000);

  test('short lines keep the last slots of them, in order', async () => {
    const count = DEPLOY_DETACH_LOG_HEAD_BYTES / 2 + DEPLOY_DETACH_LOG_TAIL_SLOTS + 5_000;
    const { log } = await finish(
      `awk "BEGIN { for (i = 0; i < ${count}; i++) print i % 10 }"; echo LAST`,
    );
    const tail = log.split(' of this log]\n')[1]?.split('\n') ?? [];
    expect(tail.slice(-4)).toEqual(['LAST', '', `${EXIT} 0`, '']);
    // the ring holds one line fewer than it has slots; the exit marker and final newline follow
    expect(tail.slice(0, -2).length).toBe(DEPLOY_DETACH_LOG_TAIL_SLOTS - 1);
  }, 40_000);

  test('one endless line is cut to the cap', async () => {
    const { log } = await finish(`head -c ${CAP * 2} /dev/zero | tr "\\0" x; echo; echo LAST`);
    expect(log.length).toBeLessThan(CAP + 4_096);
    expect(log).toContain('\nLAST\n');
  }, 40_000);

  test('a step status is readable while the run is still going', async () => {
    const marker = `${STEP_STATUS_MARKER} 0 begin 1`;
    const { child, read } = start(`echo "${marker}"; echo note >&2; sleep 3`);
    const deadline = Date.now() + 2_000;
    while (
      Date.now() < deadline &&
      !(read('log').includes(marker) && read('err').includes('note'))
    ) {
      await Bun.sleep(50);
    }
    expect([read('log').includes(marker), read('err').includes('note')]).toEqual([true, true]);
    expect(read('log')).not.toContain(EXIT);
    await child.exited;
  });

  test('a process left holding the output does not keep the run open', async () => {
    const began = Date.now();
    const { log } = await finish('sleep 8 & echo done-here');
    expect(Date.now() - began).toBeLessThan(5_000);
    expect(log).toBe(`done-here\n\n${EXIT} 0\n`);
  }, 20_000);
});
