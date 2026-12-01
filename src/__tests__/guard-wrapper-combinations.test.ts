import { describe, expect, test } from 'bun:test';
import { SHELL_PROGRAMS } from '../known-writes.ts';
import { guardShell } from '../probe-guard.ts';
import { shq } from '../quote.ts';

/** A known write stays refused however it is wrapped: every write form, inside every wrapper, and
 *  inside every pair of wrappers. */

const WRITES = [
  'rm -rf /tmp/x',
  'echo a > /tmp/x',
  'tee /tmp/x',
  'kill 1',
  'wget http://web-01/f',
  'curl -T /tmp/f http://web-01/',
  'docker rm -f myapp',
  'find /tmp/x -delete',
  'iptables -F',
  'git push',
];

type Wrap = (script: string, level: number) => string;

const heredoc = (head: string, script: string, level: number, quoted: boolean): string => {
  const end = `EOF${level}`;
  const body = quoted ? script : script.replace(/[\\$`]/g, '\\$&');
  return `${head} <<${quoted ? `'${end}'` : end}\n${body}\n${end}\n`;
};

/** Constructs bash, dash and busybox ash read differently, and ordinary compound commands. */
const CONSTRUCTS: Record<string, Wrap> = {
  'double paren': (s) => `(( ${s} ))`,
  'double paren with a tail': (s) => `((${s}\n); true)`,
  'dollar double paren': (s) => `echo $((${s}\n) )`,
  'double bracket': (s) => `[[ x ]] || true; [[ -n x; ${s}\ntrue ]]`,
  'ansi-c quoting': (s) => `echo $'\\'' ; ${s}\necho '\\'`,
  function: (s) => `function f { ${s}\n}; f`,
  'amp redirect': (s) => `true &>/dev/null ${s}`,
  subshell: (s) => `( ${s}\n)`,
  group: (s) => `{ ${s}\n}`,
  substitution: (s) => `echo "$(${s}\n)"`,
  'process substitution': (s) => `cat <(${s}\n)`,
  'case pattern': (s) => `case x in $(${s}\n)) true ;; esac`,
};

const shells: Record<string, Wrap> = Object.fromEntries(
  [...SHELL_PROGRAMS, 'busybox sh', 'busybox ash'].flatMap(
    (shell): Array<[string, Wrap]> => [
      [`${shell} -c`, (s) => `${shell} -c ${shq(s)}`],
      [`${shell} -c --`, (s) => `${shell} -c -- ${shq(s)}`],
      [`${shell} -c -e`, (s) => `${shell} -c -e ${shq(s)}`],
      [`${shell} -s heredoc`, (s, n) => heredoc(`${shell} -s`, s, n, true)],
      [`${shell} heredoc`, (s, n) => heredoc(shell, s, n, true)],
      [`${shell} expanding heredoc`, (s, n) => heredoc(shell, s, n, false)],
      [`${shell} herestring`, (s) => `${shell} <<< ${shq(s)}`],
      [`echo piped to ${shell}`, (s) => `printf '%s\\n' ${shq(s)} | ${shell}`],
      [
        `cat piped to ${shell}`,
        (s, n) => `${heredoc('cat', s, n, true).replace('\n', ` | ${shell}\n`)}`,
      ],
      [`${shell} process substitution`, (s) => `${shell} <(printf '%s\\n' ${shq(s)})`],
    ],
  ),
);

/** Programs that hand a string, or their arguments, on to a shell. */
const LAUNCHERS: Record<string, Wrap> = {
  'env -S': (s) => `env -S ${shq(s)}`,
  'env --split-string': (s) => `env --split-string=${shq(s)}`,
  'ip netns exec': (s) => `ip netns exec ns sh -c ${shq(s)}`,
  'su -c': (s) => `su -c ${shq(s)}`,
  'sudo -s': (s) => `sudo -s ${shq(s)}`,
  'runuser -c': (s) => `runuser -u nobody -c ${shq(s)}`,
  'script -qc': (s) => `script -qc ${shq(s)} /dev/null`,
  watch: (s) => `watch -n1 ${shq(s)}`,
  ssh: (s) => `ssh web-01 ${shq(s)}`,
  'flock -c': (s) => `flock /tmp/l -c ${shq(s)}`,
  eval: (s) => `eval ${shq(s)}`,
  'builtin eval': (s) => `builtin eval ${shq(s)}`,
  trap: (s) => `trap ${shq(s)} EXIT`,
  'trap --': (s) => `trap -- ${shq(s)} EXIT`,
  alias: (s) => `alias x=${shq(s)}\nx`,
  nsenter: (s) => `nsenter -t 1 -m sh -c ${shq(s)}`,
  'kubectl exec': (s) => `kubectl exec pod -- sh -c ${shq(s)}`,
  'docker exec': (s) => `docker exec myapp sh -c ${shq(s)}`,
  'docker exec stdin': (s, n) => heredoc('docker exec -i myapp bash -s', s, n, true),
  xargs: (s) => `echo x | xargs sh -c ${shq(s)}`,
  'find -exec': (s) => `find /tmp -exec sh -c ${shq(s)} \\;`,
  'tar --to-command': (s) => `tar -xOf a.tar ${shq(`--to-command=${s}`)}`,
  'tar --checkpoint-action': (s) => `tar -tf a.tar ${shq(`--checkpoint-action=exec=${s}`)}`,
  'tar --use-compress-program': (s) => `tar -tf a.tar ${shq(`--use-compress-program=${s}`)}`,
  'git diff.external': (s) => `git -c ${shq(`diff.external=${s}`)} diff`,
  'git core.pager': (s) => `git -c ${shq(`core.pager=${s}`)} -p log`,
  GIT_EXTERNAL_DIFF: (s) => `GIT_EXTERNAL_DIFF=${shq(s)} git diff`,
};

/** Escapes that end at the line's end, so they can hold a one-line command only. */
const LINE_ESCAPES: Record<string, Wrap> = {
  'psql \\!': (s) => `psql -c ${shq(`\\! ${s}`)}`,
  'sqlite3 .shell': (s) => `sqlite3 /tmp/db ${shq(`.shell ${s}`)}`,
  'sqlite3 .system': (s) => `sqlite3 /tmp/db ${shq(`.system ${s}`)}`,
  'mysql system': (s) => `mysql -e ${shq(`system ${s}`)}`,
};

const WRAPS: Record<string, Wrap> = { ...CONSTRUCTS, ...shells, ...LAUNCHERS };

const misses = (script: string, label: string, found: string[]): void => {
  if (guardShell(script).writes.length === 0) {
    found.push(`${label}: ${JSON.stringify(script)}`);
  }
};

describe('a known write is refused in every wrapper', () => {
  test.each(Object.entries({ ...WRAPS, ...LINE_ESCAPES }))('%s', (name, wrap) => {
    const found: string[] = [];
    for (const write of WRITES) {
      misses(wrap(write, 1), name, found);
    }
    expect(found).toEqual([]);
  });

  /** One shell per grammar stands for the rest in pairs; each shell is covered alone above. */
  const PAIRED = Object.entries(WRAPS).filter(
    ([name]) => !(name in shells) || /(?:^| )bash(?: |$)/.test(name),
  );

  test.each(PAIRED)(
    'every wrapper around %s',
    (innerName, inner) => {
      const found: string[] = [];
      for (const [outerName, outer] of [...PAIRED, ...Object.entries(LINE_ESCAPES)]) {
        for (const write of ['rm -rf /tmp/x', 'tee /tmp/x']) {
          const wrapped = inner(write, 1);
          if (outerName in LINE_ESCAPES && wrapped.includes('\n')) {
            continue;
          }
          misses(outer(wrapped, 2), `${outerName} > ${innerName}`, found);
        }
      }
      expect(found).toEqual([]);
    },
    30_000,
  );
});
