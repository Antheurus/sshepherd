import { afterAll, beforeEach, describe, expect, test } from 'bun:test';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deployOps } from '../ops/deploy.ts';
import { executeOp } from '../registry.ts';
import type { OpSpec } from '../types.ts';

const root = mkdtempSync(join(tmpdir(), 'sshepherd-gc-audit-'));
const saved = {
  state: process.env.SSHEPHERD_STATE_DIR,
  recipes: process.env.SSHEPHERD_RECIPES_DIR,
};
let recipes = '';
let count = 0;

beforeEach(() => {
  count += 1;
  recipes = join(root, `case-${count}`, 'recipes');
  mkdirSync(recipes, { recursive: true });
  process.env.SSHEPHERD_RECIPES_DIR = recipes;
  process.env.SSHEPHERD_STATE_DIR = join(root, `case-${count}`, 'state');
});
afterAll(() => {
  chmodSync(recipes, 0o755);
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

describe('deploy gc on a recipes directory it cannot write', () => {
  test('answers with an error that names the directory, not INTERNAL_ERROR, and moves nothing', async () => {
    const path = join(recipes, 'old.toml');
    writeFileSync(path, 'name = "old"\n');
    const when = new Date(Date.now() - 90 * 86_400_000);
    utimesSync(path, when, when);
    chmodSync(recipes, 0o555);
    const op = deployOps.find((entry) => entry.name === 'gc') as OpSpec;
    const envelope = await executeOp(
      op,
      { alias: '', args: {} },
      { yes: true, auditLogPath: join(root, `case-${count}`, 'audit.jsonl') },
    );
    expect(existsSync(path)).toBe(true);
    expect(envelope.error?.code).not.toBe('INTERNAL_ERROR');
    expect(envelope.error?.message).toContain(recipes);
  });
});
