import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { executeOp, getOp } from '../registry.ts';
import type { SpawnOutcome, SshRunner } from '../transport.ts';

const SSH_G = 'hostname srv-01.example.net\nuser opsuser\nport 2222\n';
const ok = (stdout: string): SpawnOutcome => ({ code: 0, stdout, stderr: '', timedOut: false });
const sha = (text: string) => new Bun.CryptoHasher('sha256').update(text).digest('hex');

const SCRIPT_TEXT = 'set -e\necho warming-up-marker\n';
const SOURCE_TEXT = 'listen 8080 # conf-marker\n';

let scratch = '';
let recipePath = '';
beforeAll(() => {
  scratch = mkdtempSync(join(tmpdir(), 'audit-15d-'));
  mkdirSync(join(scratch, 'scripts'));
  mkdirSync(join(scratch, 'files'));
  writeFileSync(join(scratch, 'scripts', 'warm.sh'), SCRIPT_TEXT);
  writeFileSync(join(scratch, 'files', 'app.conf'), SOURCE_TEXT);
  recipePath = join(scratch, 'r.toml');
  writeFileSync(
    recipePath,
    [
      'format = 2',
      'name = "r"',
      'alias = "box"',
      'workdir = "/srv/app"',
      '[[step]]',
      'name = "conf"',
      'kind = "upload"',
      'source = "files/app.conf"',
      'dest = "config/app.conf"',
      'mode = "0640"',
      '[[step]]',
      'name = "warm"',
      'kind = "shell"',
      'script = "scripts/warm.sh"',
      '[[step]]',
      'name = "plain"',
      'kind = "shell"',
      'run = "echo hi"',
      '',
    ].join('\n'),
  );
});
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

const runner: SshRunner = async (args) => {
  if (args[0] === '-G') {
    return ok(SSH_G);
  }
  return ok('');
};

async function deployRun(dryRun: boolean, auditLogPath: string) {
  const op = getOp('deploy', 'run');
  if (!op) {
    throw new Error('deploy run missing');
  }
  process.env.SSHEPHERD_RECIPE_PATH = recipePath;
  try {
    return await executeOp(
      op,
      { alias: 'box', args: { recipe: 'r', ...(dryRun ? { 'dry-run': true } : {}) } },
      { transport: { runner }, yes: true, auditLogPath },
    );
  } finally {
    delete process.env.SSHEPHERD_RECIPE_PATH;
  }
}

function lastRow(path: string): Record<string, unknown> {
  const lines = readFileSync(path, 'utf8').trim().split('\n');
  return JSON.parse(lines[lines.length - 1] as string) as Record<string, unknown>;
}

describe('phase 15 part c follow-up: the audit row carries each file step sha256', () => {
  test.each([
    ['--dry-run', true],
    ['a real run', false],
  ])('deploy run %s: step_sha256 by step name, never file contents', async (_label, dryRun) => {
    const log = join(scratch, `audit-${dryRun ? 'dry' : 'real'}.jsonl`);
    const { error } = await deployRun(dryRun, log);
    expect(error).toBeNull();
    expect(existsSync(log)).toBe(true);
    const row = lastRow(log);
    expect(row.step_sha256).toEqual({ conf: sha(SOURCE_TEXT), warm: sha(SCRIPT_TEXT) });
    expect(row.dry_run).toBe(dryRun ? true : undefined);
    const text = readFileSync(log, 'utf8');
    expect(text).not.toContain('warming-up-marker');
    expect(text).not.toContain('conf-marker');
  });

  test('a recipe with no file step writes no step_sha256', async () => {
    const plain = join(scratch, 'plain.toml');
    writeFileSync(
      plain,
      'format = 2\nname = "p"\nalias = "box"\nworkdir = "/srv/app"\n[[step]]\nname = "s"\nkind = "shell"\nrun = "echo hi"\n',
    );
    const op = getOp('deploy', 'run');
    if (!op) {
      throw new Error('deploy run missing');
    }
    const log = join(scratch, 'audit-plain.jsonl');
    process.env.SSHEPHERD_RECIPE_PATH = plain;
    try {
      await executeOp(
        op,
        { alias: 'box', args: { recipe: 'p', 'dry-run': true } },
        { transport: { runner }, yes: true, auditLogPath: log },
      );
    } finally {
      delete process.env.SSHEPHERD_RECIPE_PATH;
    }
    expect('step_sha256' in lastRow(log)).toBe(false);
  });
});
