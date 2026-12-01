import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { applyBlock, renderBlock } from '../../scripts/gen-skill.ts';
import { getOp, listOps } from '../registry.ts';
import { SETUP_SUB_GROUPS } from '../setup.ts';

const REPO = join(import.meta.dir, '..', '..');
const SKILL_MD_MAX_LINES = 170;
const skillMd = readFileSync(join(REPO, 'SKILL.md'), 'utf8');

/** `<group> <action>` of every `sshepherd ...` line at column 0: the lines `doctor` reads too.
 *  `setup` lines are checked apart, against `SETUP_SUB_GROUPS`. */
const documentedOps = [...skillMd.matchAll(/^sshepherd (?!setup )(\S+) (\S+)/gm)].map(
  (match) => `${match[1]} ${match[2]}`,
);
const documentedSetup = [...skillMd.matchAll(/^sshepherd setup (\S+) (\S+)/gm)].map(
  (match) => `${match[1]} ${match[2]}`,
);
const setupActions = SETUP_SUB_GROUPS.flatMap((sub) =>
  sub.actions.map((action) => `${sub.name} ${action}`),
);

describe('SKILL.md — the command table has no drift against the registry', () => {
  test('every documented op is a real registry op', () => {
    const missing = documentedOps.filter((command) => {
      const [group = '', action = ''] = command.split(' ');
      return !getOp(group, action);
    });
    expect(missing).toEqual([]);
  });

  test('every registry op is documented exactly once', () => {
    expect([...documentedOps].sort()).toEqual(
      listOps()
        .map((op) => `${op.group} ${op.name}`)
        .sort(),
    );
  });

  test('every setup action is documented exactly once, and nothing else is', () => {
    expect([...documentedSetup].sort()).toEqual([...setupActions].sort());
  });

  test('the generated block is what `bun run gen-skill` writes today', () => {
    expect(skillMd).toContain(renderBlock());
    expect(applyBlock(skillMd)).toBe(skillMd);
  });

  test('a mutating op line carries --yes and a read-only one does not', () => {
    const wrong = listOps().filter((op) => {
      const prefix = `sshepherd ${op.group} ${op.name} `;
      const line = skillMd.split('\n').find((l) => l.startsWith(prefix)) ?? '';
      return / --yes\b/.test(line.split('#')[0] ?? '') !== op.mutating;
    });
    expect(wrong.map((op) => `${op.group} ${op.name}`)).toEqual([]);
  });

  test('the heading counts match listOps() and SETUP_SUB_GROUPS', () => {
    const heading = skillMd.match(
      /## Quick reference — (\d+) registry-driven groups \((\d+) ops\) \+ 1 `setup` group \((\d+) sub-groups, (\d+) actions\)/,
    );
    expect(heading?.slice(1).map(Number)).toEqual([
      new Set(listOps().map((op) => op.group)).size,
      listOps().length,
      SETUP_SUB_GROUPS.length,
      setupActions.length,
    ]);
  });
});

describe('SKILL.md — size and references', () => {
  test(`stays within ${SKILL_MD_MAX_LINES} lines`, () => {
    expect(skillMd.split('\n').length - 1).toBeLessThanOrEqual(SKILL_MD_MAX_LINES);
  });

  test('every references/*.md it names exists', () => {
    const named = [...new Set(skillMd.match(/references\/[a-z0-9-]+\.md/g) ?? [])];
    expect(named).toContain('references/incidents.md');
    expect(named.filter((path) => !existsSync(join(REPO, path)))).toEqual([]);
  });
});
