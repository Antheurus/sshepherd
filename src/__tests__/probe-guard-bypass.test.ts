import { describe, expect, test } from 'bun:test';
import { guardShell } from '../probe-guard.ts';

describe('probe guard: known writers hidden in shell shapes the scanner skips', () => {
  const HIDDEN_WRITERS = [
    'cat <<EOF\n$(rm -rf /tmp/x)\nEOF\necho done',
    'cat <<EOF\n`rm -rf /tmp/x`\nEOF\necho done',
    '(( $(rm -rf /tmp/x) )) || true',
    '(( `rm -rf /tmp/x` )) || true',
    '[[ `rm -rf /tmp/x` ]] || true',
    'function f { rm -rf /tmp/x; }; f',
    'git log -1 --output=/tmp/x',
    'git diff --output=/tmp/x',
  ];

  for (const source of HIDDEN_WRITERS) {
    test(`refuses ${JSON.stringify(source)}`, () => {
      expect(guardShell(source).writes.length).toBeGreaterThan(0);
    });
  }

  test('a quoted heredoc is text, not a command: nothing is refused', () => {
    expect(guardShell("cat <<'EOF'\n$(rm -rf /tmp/x)\nEOF\necho done").writes).toEqual([]);
  });
});

describe('probe guard: readers that are not known writers are never refused', () => {
  const READERS = ['uniq -f 1 /etc/hostname', 'uniq -s 3 /etc/hostname', 'uniq -c /etc/hostname'];

  for (const source of READERS) {
    test(`does not refuse ${JSON.stringify(source)}`, () => {
      expect(guardShell(source).writes).toEqual([]);
    });
  }

  test('uniq with an output operand stays refused', () => {
    expect(guardShell('uniq in.txt out.txt').writes.length).toBeGreaterThan(0);
  });
});
