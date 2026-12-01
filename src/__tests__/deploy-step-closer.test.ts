import { describe, expect, test } from 'bun:test';
import { tmpdir } from 'node:os';
import { buildRunScript, type RecipeStep, STEP_FAILURE_MARKER } from '../recipes.ts';

const SHELL_TIMEOUT_MS = 10_000;

const step = (name: string, run: string): RecipeStep => ({
  kind: 'shell',
  name,
  run,
  mutates: true,
});

function sh(steps: RecipeStep[], track: boolean): { code: number; out: string; err: string } {
  const script = buildRunScript(steps, tmpdir(), undefined, [], { track });
  const done = Bun.spawnSync(['sh', '-c', script], { timeout: SHELL_TIMEOUT_MS });
  return { code: done.exitCode, out: done.stdout.toString(), err: done.stderr.toString() };
}

const endings: Array<[string, string]> = [
  ['a trailing newline', 'echo first\n'],
  ['trailing blank lines', 'echo first\n\n  '],
  ['a heredoc terminator as the last line', 'cat <<EOF\nfirst\nEOF'],
  ['a quoted heredoc terminator and a newline', "cat <<'EOF'\nfirst\nEOF\n"],
  ['a trailing comment', 'echo first # why'],
  ['a trailing semicolon', 'echo first;'],
];

describe('a step whose run does not end in a plain command', () => {
  for (const track of [false, true]) {
    test.each(endings)(`${track ? 'tracked' : 'plain'}: %s runs, then the next step`, (_, run) => {
      const result = sh([step('one', run), step('two', 'echo second')], track);
      expect(result.err).toBe('');
      expect(result.code).toBe(0);
      expect(result.out.split('\n')).toContain('first');
      expect(result.out.split('\n')).toContain('second');
    });
  }

  test('a failing step ending in a newline is named and stops the run', () => {
    const result = sh([step('one', 'false\n'), step('two', 'echo second')], false);
    expect(result.code).toBe(1);
    expect(result.out).toBe(`${STEP_FAILURE_MARKER} 0 shell one\n`);
  });

  test('an ordinary one-line step is wrapped on one line, as before', () => {
    expect(buildRunScript([step('one', 'echo first')], '/opt/myapp')).toContain('echo first ; }');
  });
});
