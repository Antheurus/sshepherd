import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { findRun, recipeRunsPath, rollbackSnapshots, saveRun } from '../runs.ts';

const dir = mkdtempSync(join(tmpdir(), 'sshepherd-audit16-corrupt-'));
const saved = process.env.SSHEPHERD_STATE_DIR;

beforeAll(() => {
  process.env.SSHEPHERD_STATE_DIR = join(dir, 'state');
});
afterAll(() => {
  if (saved === undefined) {
    delete process.env.SSHEPHERD_STATE_DIR;
  } else {
    process.env.SSHEPHERD_STATE_DIR = saved;
  }
  rmSync(dir, { recursive: true, force: true });
});

const RECIPE = 'shop';
const ALIAS = 'staging-box';

/** A runs file with one finished run and its snapshot, then cut in half (a crash mid-write by an
 *  older version, a disk-full, a hand edit). */
function corruptRunsFile(): string {
  // an unreadable file refuses writes, so the one an earlier test left is removed first
  rmSync(recipeRunsPath(RECIPE), { force: true });
  saveRun(
    RECIPE,
    {
      run_id: 'run-a',
      alias: ALIAS,
      at: '2026-12-01T00:00:00.000Z',
      status: 'ok',
      steps: [{ name: 'snap', kind: 'snapshot-tag', status: 'ok', def: 'x', image: 'api' }],
    },
    [
      {
        run_id: 'run-a',
        alias: ALIAS,
        step: 'snap',
        image: 'api',
        ref: 'shop-api:cur',
        image_id: 'sha256:1111',
        tag: 'shop-api:pre-run-a',
        at: '2026-12-01T00:00:00.000Z',
      },
    ],
  );
  const path = recipeRunsPath(RECIPE);
  const whole = readFileSync(path, 'utf8');
  writeFileSync(path, whole.slice(0, Math.floor(whole.length / 2)));
  return whole.slice(0, Math.floor(whole.length / 2));
}

describe('audit-16: an unreadable runs/<recipe>.json fails visibly', () => {
  test('rollback selection refuses instead of reporting "no snapshot" (which falls back to [rollback])', () => {
    corruptRunsFile();
    expect(() => rollbackSnapshots(RECIPE, ALIAS, null)).toThrow(
      /corrupt|unreadable|cannot be read|not valid JSON/i,
    );
  });

  test('a known run id is not reported as unknown', () => {
    corruptRunsFile();
    expect(() => findRun('run-a')).toThrow(/corrupt|unreadable|cannot be read|not valid JSON/i);
  });

  test('the next write does not silently discard the unreadable history', () => {
    const bad = corruptRunsFile();
    let threw = false;
    try {
      saveRun(RECIPE, null, [
        {
          run_id: 'run-b',
          alias: ALIAS,
          step: 'snap',
          image: 'api',
          image_id: 'sha256:2222',
          tag: 'shop-api:pre-run-b',
          at: '2026-12-01T01:00:00.000Z',
        },
      ]);
    } catch {
      threw = true;
    }
    const runsDir = dirname(recipeRunsPath(RECIPE));
    mkdirSync(runsDir, { recursive: true });
    const preserved = readdirSync(runsDir).some((name) => {
      try {
        return readFileSync(join(runsDir, name), 'utf8') === bad;
      } catch {
        return false;
      }
    });
    expect(threw || preserved).toBe(true);
  });
});
