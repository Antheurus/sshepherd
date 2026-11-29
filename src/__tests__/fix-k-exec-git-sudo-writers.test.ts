import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { Envelope, OpSpec } from '../types.ts';

/**
 * Fix K: decision D1 (git and sudo take a param inside fixed guardrails) and decision D2 (a def
 * declared mutating = false must not write). Policy rows drive executeOp with a runner that records
 * the remote command and runs nothing; the guard rows then run that recorded command with the
 * local sh against a hostile git repository and a symlink out of a path root.
 */

const ALIAS = 'web-fk';
let scratch = '';
let execDir = '';
const saved: Record<string, string | undefined> = {};

type Params = Record<string, string>;

const INT = 'type = "int"\nmin = 1\nmax = 500\n';
const WORD = 'type = "regex"\npattern = \'[A-Za-z0-9._/:-]+\'\n';
const ENUM_LOG = 'type = "enum"\nvalues = ["log"]\n';
const pathUnder = (under: string): string => `type = "path"\nunder = "${under}"\n`;

interface Outcome {
  code: string;
  runs: number;
  message: string;
  remote: string;
}

function defToml(argv: string[], params: Params, mutating: boolean, allowShell = false): string {
  const declared = Object.entries(params)
    .map(([name, spec]) => `[w.params.${name}]\n${spec}`)
    .join('');
  return `[w]\nargv = ${JSON.stringify(argv)}\nmutating = ${mutating}\n${allowShell ? 'allow_shell = true\n' : ''}${declared}`;
}

async function drive(
  toml: string,
  values: string[],
  op: 'run' | 'change' = 'run',
): Promise<Outcome> {
  const path = join(execDir, `${ALIAS}.toml`);
  rmSync(path, { force: true });
  writeFileSync(path, toml);
  chmodSync(path, 0o600);
  const remotes: string[] = [];
  const runner: SshRunner = async (args) => {
    if (args.includes('timeout')) {
      remotes.push(args[args.length - 1] ?? '');
    }
    return {
      code: 0,
      stdout: args.includes('timeout') ? 'ran\n' : 'hostname 10.0.0.9\n',
      stderr: '',
      timedOut: false,
    };
  };
  const envelope: Envelope<unknown> = await executeOp(
    getOp('exec', op) as OpSpec,
    { alias: ALIAS, args: { name: 'w', param: JSON.stringify(values) } },
    {
      transport: { runner },
      sshConfigPath: join(scratch, 'ssh_config'),
      auditLogPath: join(scratch, 'audit.jsonl'),
      yes: op === 'change',
    },
  );
  return {
    code: envelope.error?.code ?? 'OK',
    runs: remotes.length,
    message: envelope.error?.message ?? '',
    remote: remotes[0] ?? '',
  };
}

function expectRefused(outcome: Outcome): void {
  expect({ code: outcome.code, runs: outcome.runs }).toEqual({
    code: 'VALIDATION_ERROR',
    runs: 0,
  });
}

function expectRuns(outcome: Outcome): void {
  expect({ code: outcome.code, runs: outcome.runs, message: outcome.message }).toEqual({
    code: 'OK',
    runs: 1,
    message: '',
  });
}

/** The recorded remote command run by the local sh, with `bin` first on PATH. */
function runLocally(remote: string, bin: string): { code: number; stdout: string; stderr: string } {
  const proc = Bun.spawnSync(['sh', '-c', remote], {
    env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ''}` },
    stdout: 'pipe',
    stderr: 'pipe',
  });
  return {
    code: proc.exitCode ?? -1,
    stdout: proc.stdout.toString(),
    stderr: proc.stderr.toString(),
  };
}

describe('fix K: git and sudo inside guardrails, mutating = false never writes', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = realpathSync(mkdtempSync(join(tmpdir(), 'sshepherd-fk-')));
    execDir = join(scratch, 'exec');
    mkdirSync(execDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
    writeFileSync(
      join(scratch, 'targets.toml'),
      `[box]\nalias = "${ALIAS}"\ncontainers = ["app"]\n`,
    );
    process.env.SSHEPHERD_EXEC_DIR = execDir;
    process.env.SSHEPHERD_TARGETS_PATH = join(scratch, 'targets.toml');
    delete process.env.SSHEPHERD_PROFILE;
  });
  afterAll(() => {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
    rmSync(scratch, { recursive: true, force: true });
  });

  describe('D1 git', () => {
    test('runs: git -C /opt/app log -n {n} {ref}, with every config command switched off', async () => {
      const outcome = await drive(
        defToml(
          ['git', '-C', '/opt/app', 'log', '-n', '{n}', '{ref}'],
          { n: INT, ref: WORD },
          false,
        ),
        ['n=5', 'ref=main'],
      );
      expectRuns(outcome);
      for (const piece of [
        'GIT_CONFIG_NOSYSTEM=1',
        'GIT_CONFIG_GLOBAL=/dev/null',
        'GIT_PAGER=cat',
        'unset GIT_EXTERNAL_DIFF',
        'core.fsmonitor=false',
        'core.hooksPath=/dev/null',
        'diff.external=',
        'core.pager=cat',
        'config --list --name-only',
        '--no-ext-diff --no-textconv',
      ]) {
        expect(outcome.remote).toContain(piece);
      }
    });

    test('runs: git -C /opt/app show {obj} (a ref:path object)', async () => {
      expectRuns(
        await drive(defToml(['git', '-C', '/opt/app', 'show', '{obj}'], { obj: WORD }, false), [
          'obj=HEAD:app.log',
        ]),
      );
    });

    test('runs: git branch --list {b} and git tag -l {t} only list', async () => {
      expectRuns(
        await drive(defToml(['git', 'branch', '--list', '{b}'], { b: WORD }, false), ['b=main']),
      );
      expectRuns(await drive(defToml(['git', 'tag', '-l', '{t}'], { t: WORD }, false), ['t=v1']));
    });

    const refused: [string, string[], Params, string[]][] = [
      ['git {sub}', ['git', '{sub}'], { sub: ENUM_LOG }, ['sub=log']],
      ['git -c x=y log {ref}', ['git', '-c', 'x=y', 'log', '{ref}'], { ref: WORD }, ['ref=main']],
      ['git log --output {f}', ['git', 'log', '--output', '{f}'], { f: WORD }, ['f=/tmp/x']],
      [
        'git log --output=/tmp/x {ref}',
        ['git', 'log', '--output=/tmp/x', '{ref}'],
        { ref: WORD },
        ['ref=main'],
      ],
      ['git log {ref} -p', ['git', 'log', '{ref}', '-p'], { ref: WORD }, ['ref=main']],
      [
        'git diff --ext-diff {ref}',
        ['git', 'diff', '--ext-diff', '{ref}'],
        { ref: WORD },
        ['ref=main'],
      ],
      [
        'git diff --textconv {ref}',
        ['git', 'diff', '--textconv', '{ref}'],
        { ref: WORD },
        ['ref=main'],
      ],
      ['git branch -D {b}', ['git', 'branch', '-D', '{b}'], { b: WORD }, ['b=main']],
      ['git branch {b} (creates)', ['git', 'branch', '{b}'], { b: WORD }, ['b=main']],
      ['git tag {t} (creates)', ['git', 'tag', '{t}'], { t: WORD }, ['t=v1']],
      ['git -C {dir} log', ['git', '-C', '{dir}', 'log'], { dir: WORD }, ['dir=/opt/app']],
      [
        'git --git-dir=/srv/x.git log {ref}',
        ['git', '--git-dir=/srv/x.git', 'log', '{ref}'],
        { ref: WORD },
        ['ref=main'],
      ],
      ['git fetch {r} (not a read subcommand)', ['git', 'fetch', '{r}'], { r: WORD }, ['r=origin']],
      ['git --log abbreviation', ['git', 'log', '--max-c', '{n}'], { n: INT }, ['n=5']],
    ];
    for (const [label, argv, params, values] of refused) {
      test(`refused: ${label}`, async () => {
        expectRefused(await drive(defToml(argv, params, false), values));
      });
    }
  });

  describe('D1 sudo', () => {
    test('runs: sudo tail -n {n} {log}, the path resolved by sudo realpath, never sudo sh', async () => {
      const outcome = await drive(
        defToml(
          ['sudo', 'tail', '-n', '{n}', '{log}'],
          { n: INT, log: pathUnder('/var/log') },
          false,
        ),
        ['n=100', 'log=/var/log/syslog'],
      );
      expectRuns(outcome);
      expect(outcome.remote.startsWith("'sh' '-c' ")).toBe(true);
      expect(outcome.remote).toContain(`sudo'\\'' realpath -e -- '\\''/var/log'\\''`);
      expect(outcome.remote).toContain(
        `exec '\\''sudo'\\'' '\\''tail'\\'' '\\''-n'\\'' '\\''100'\\'' "$r0"`,
      );
      expect(outcome.remote).not.toContain(`sudo'\\'' '\\''sh`);
    });

    test('runs: sudo -u postgres cat {f}, realpath and cat both run as that user', async () => {
      const outcome = await drive(
        defToml(
          ['sudo', '-u', 'postgres', 'cat', '{f}'],
          { f: pathUnder('/var/lib/postgresql') },
          false,
        ),
        ['f=/var/lib/postgresql/data/PG_VERSION'],
      );
      expectRuns(outcome);
      expect(outcome.remote.startsWith("'sh' '-c' ")).toBe(true);
      expect(outcome.remote).toContain(`postgres'\\'' realpath -e --`);
      expect(outcome.remote).toContain(
        `exec '\\''sudo'\\'' '\\''-u'\\'' '\\''postgres'\\'' '\\''cat'\\'' "$r0"`,
      );
    });

    test('refused: sudo cat {s} with a free regex param, naming the allowed types', async () => {
      const outcome = await drive(defToml(['sudo', 'cat', '{s}'], { s: WORD }, false), [
        's=/etc/shadow',
      ]);
      expectRefused(outcome);
      expect(outcome.message).toContain('path, int, enum');
    });

    const refused: [string, string[], Params, string[]][] = [
      [
        'sudo -E cat {f}',
        ['sudo', '-E', 'cat', '{f}'],
        { f: pathUnder('/var/log') },
        ['f=/var/log/x'],
      ],
      [
        'sudo env A=1 cat {f}',
        ['sudo', 'env', 'A=1', 'cat', '{f}'],
        { f: pathUnder('/var/log') },
        ['f=/var/log/x'],
      ],
      [
        'sudo A=1 cat {f}',
        ['sudo', 'A=1', 'cat', '{f}'],
        { f: pathUnder('/var/log') },
        ['f=/var/log/x'],
      ],
      [
        'sudo timeout 5 cat {f}',
        ['sudo', 'timeout', '5', 'cat', '{f}'],
        { f: pathUnder('/var/log') },
        ['f=/var/log/x'],
      ],
      [
        'sudo -u {u} cat /etc/hostname',
        ['sudo', '-u', '{u}', 'cat', '/etc/hostname'],
        { u: ENUM_LOG },
        ['u=log'],
      ],
      [
        'sudo sudo cat {f}',
        ['sudo', 'sudo', 'cat', '{f}'],
        { f: pathUnder('/var/log') },
        ['f=/var/log/x'],
      ],
      ['sudo -i', ['sudo', '-i'], {}, []],
      ['sudo sh -c id', ['sudo', 'sh', '-c', 'id'], {}, []],
      [
        'sudo cat {f} outside its under',
        ['sudo', 'cat', '{f}'],
        { f: pathUnder('/var/log') },
        ['f=/etc/shadow'],
      ],
    ];
    for (const [label, argv, params, values] of refused) {
      test(`refused: ${label}`, async () => {
        expectRefused(await drive(defToml(argv, params, false), values));
      });
    }
  });

  describe('D2: a def that writes must be mutating', () => {
    const rows: [string, string[], Params, string[], boolean][] = [
      ['rm {f}', ['rm', '{f}'], { f: WORD }, ['f=/srv/x'], false],
      ['sed -i s/a/b/ {f}', ['sed', '-i', 's/a/b/', '{f}'], { f: WORD }, ['f=/srv/x'], false],
      [
        'sed --in-pl=.bak (abbrev, allow_shell)',
        ['sed', '--in-pl=.bak', 's/a/b/', '/srv/x'],
        {},
        [],
        true,
      ],
      ['sed -n w-script', ['sed', '-n', 'w /tmp/out', '/etc/hostname'], {}, [], false],
      [
        'sort -o {f} /etc/hostname',
        ['sort', '-o', '{f}', '/etc/hostname'],
        { f: WORD },
        ['f=/tmp/x'],
        true,
      ],
      ['tee {f}', ['tee', '{f}'], { f: WORD }, ['f=/tmp/x'], true],
      [
        'journalctl --cursor-file {f} -n 1',
        ['journalctl', '--cursor-file', '{f}', '-n', '1'],
        { f: WORD },
        ['f=/tmp/c'],
        false,
      ],
      ['journalctl --vacuum-size=1M', ['journalctl', '--vacuum-size=1M'], {}, [], false],
      ['literal rm /tmp/x', ['rm', '/tmp/x'], {}, [], false],
      ['literal nice rm /tmp/x', ['nice', 'rm', '/tmp/x'], {}, [], false],
      ['literal ionice -c3 rm /tmp/x', ['ionice', '-c3', 'rm', '/tmp/x'], {}, [], false],
      ['systemctl restart x', ['systemctl', 'restart', 'x'], {}, [], false],
      ['docker rm c', ['docker', 'rm', 'c'], {}, [], false],
      ['docker exec app touch /tmp/x', ['docker', 'exec', 'app', 'touch', '/tmp/x'], {}, [], false],
      ['git checkout main', ['git', 'checkout', 'main'], {}, [], false],
      ['git branch new-branch', ['git', 'branch', 'new-branch'], {}, [], false],
      [
        'find /srv -fprint /tmp/x',
        ['find', '/srv', '-name', 'x', '-fprint', '/tmp/x'],
        {},
        [],
        false,
      ],
      ['crontab /tmp/tab', ['crontab', '/tmp/tab'], {}, [], false],
    ];
    for (const [label, argv, params, values, allowShell] of rows) {
      test(`refused with mutating = false: ${label}`, async () => {
        const outcome = await drive(defToml(argv, params, false, allowShell), values);
        expectRefused(outcome);
        expect(outcome.message).toContain('mark it mutating (then it needs --yes and is audited)');
      });
      test(`passes validation with mutating = true: ${label}`, async () => {
        expectRuns(await drive(defToml(argv, params, true, allowShell), values, 'change'));
      });
    }

    for (const [label, argv] of [
      ['git -C /opt/app status', ['git', '-C', '/opt/app', 'status']],
      ['systemctl status nginx', ['systemctl', 'status', 'nginx']],
      ['docker logs app', ['docker', 'logs', 'app']],
      ['docker compose ps', ['docker', 'compose', 'ps']],
      ['journalctl --cursor x -n 1', ['journalctl', '--cursor', 'x', '-n', '1']],
      ['crontab -l', ['crontab', '-l']],
      ['sed -n 1p', ['sed', '-n', '1p', '/etc/hostname']],
      ['grep -r rm /srv', ['grep', '-r', 'rm', '/srv']],
    ] as [string, string[]][]) {
      test(`reads, so runs with mutating = false: ${label}`, async () => {
        expectRuns(await drive(defToml(argv, {}, false), []));
      });
    }
  });

  describe('ps', () => {
    test('refused: ps {x} (procps reads a bare word as BSD options)', async () => {
      expectRefused(await drive(defToml(['ps', '{x}'], { x: WORD }, false), ['x=axeww']));
    });
    test('runs: ps -p {pid} -o pid,comm', async () => {
      expectRuns(
        await drive(defToml(['ps', '-p', '{pid}', '-o', 'pid,comm'], { pid: INT }, false), [
          'pid=1',
        ]),
      );
    });
  });

  describe('the generated guards, run by the local sh', () => {
    test('a hostile repository config starts nothing through a git def', async () => {
      const repo = join(scratch, 'hostile');
      const marks = join(scratch, 'marks');
      mkdirSync(marks);
      mkdirSync(join(repo, 'hooks'), { recursive: true });
      const git = (...args: string[]): void => {
        Bun.spawnSync(['git', '-C', repo, ...args], { stdout: 'pipe', stderr: 'pipe' });
      };
      git('init', '-q');
      writeFileSync(join(repo, 'f.txt'), 'a\n');
      writeFileSync(join(repo, '.gitattributes'), '*.txt filter=evil diff=evil\n');
      git('add', '.');
      git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qm', 'one');
      writeFileSync(join(repo, 'f.txt'), 'a\nb\n');
      const touch = (name: string): string => `touch ${join(marks, name)}; cat`;
      git('config', 'core.pager', touch('pager'));
      git('config', 'core.fsmonitor', touch('fsmonitor'));
      git('config', 'diff.external', touch('external'));
      git('config', 'filter.evil.clean', touch('clean'));
      git('config', 'filter.evil.smudge', touch('smudge'));
      git('config', 'diff.evil.textconv', touch('textconv'));
      git('config', 'diff.evil.command', touch('command'));
      git('config', 'core.hooksPath', join(repo, 'hooks'));
      writeFileSync(join(repo, 'hooks', 'post-index-change'), `#!/bin/sh\ntouch ${marks}/hook\n`);
      chmodSync(join(repo, 'hooks', 'post-index-change'), 0o755);

      Bun.spawnSync(['git', '-C', repo, 'diff'], { stdout: 'pipe', stderr: 'pipe' });
      expect(existsSync(join(marks, 'clean'))).toBe(true);
      rmSync(marks, { recursive: true, force: true });
      mkdirSync(marks);

      for (const [argv, params, values] of [
        [['git', '-C', repo, 'diff'], {}, []],
        [['git', '-C', repo, 'status'], {}, []],
        [['git', '-C', repo, 'log', '-p', '-n', '{n}'], { n: INT }, ['n=1']],
        [['git', '-C', repo, 'show', '{ref}'], { ref: WORD }, ['ref=HEAD']],
        [['git', '-C', repo, 'blame', '{f}'], { f: WORD }, ['f=f.txt']],
      ] as [string[], Params, string[]][]) {
        const outcome = await drive(defToml(argv, params, false), values);
        expectRuns(outcome);
        const ran = runLocally(outcome.remote, '/usr/bin');
        expect({ argv: argv.join(' '), code: ran.code, stderr: ran.stderr }).toEqual({
          argv: argv.join(' '),
          code: 0,
          stderr: '',
        });
        expect(ran.stdout.length).toBeGreaterThan(0);
      }
      expect(Bun.spawnSync(['ls', marks]).stdout.toString()).toBe('');
    });

    test('a sudo path param reads under its root and refuses a symlink out of it', async () => {
      const bin = join(scratch, 'bin');
      const root = join(scratch, 'logs');
      mkdirSync(bin);
      mkdirSync(root);
      writeFileSync(
        join(bin, 'sudo'),
        '#!/bin/sh\nif [ "$1" = -u ]; then shift 2; fi\nexec "$@"\n',
      );
      chmodSync(join(bin, 'sudo'), 0o755);
      // BSD realpath (macOS) has no -e; the shim drops `-e --` and resolves like GNU realpath -e.
      writeFileSync(
        join(bin, 'realpath'),
        '#!/bin/sh\n[ "$1" = -e ] && [ "$2" = -- ] && shift 2 && [ -e "$1" ] || exit 1\nfor r in /usr/bin/realpath /bin/realpath; do [ -x "$r" ] && exec "$r" "$1"; done\nexit 1\n',
      );
      chmodSync(join(bin, 'realpath'), 0o755);
      // The target user is this test's own user, so the scratch dirs pass the writable walk.
      writeFileSync(
        join(bin, 'id'),
        '#!/bin/sh\nif [ "$1" = -u ]; then exec /usr/bin/id -u; fi\nexec /usr/bin/id -g\n',
      );
      chmodSync(join(bin, 'id'), 0o755);
      writeFileSync(join(root, 'app.log'), 'line-under-root\n');
      writeFileSync(join(scratch, 'outside.txt'), 'outside-secret\n');
      symlinkSync(join(scratch, 'outside.txt'), join(root, 'escape'));
      const toml = defToml(['sudo', '-u', 'postgres', 'cat', '{f}'], { f: pathUnder(root) }, false);

      const inside = await drive(toml, [`f=${join(root, 'app.log')}`]);
      expectRuns(inside);
      expect(runLocally(inside.remote, bin)).toEqual({
        code: 0,
        stdout: 'line-under-root\n',
        stderr: '',
      });

      const outside = await drive(toml, [`f=${join(root, 'escape')}`]);
      expectRuns(outside);
      const ran = runLocally(outside.remote, bin);
      expect(ran.code).toBe(97);
      expect(ran.stderr).toContain('__SSHEPHERD_EXEC_PATH_ESCAPE__');
      expect(ran.stdout).toBe('');
    });
  });
});
