import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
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
import { expectVerdict, expectWarned } from './readonly-warn.ts';

/**
 * Fix M: receipt AL (a resolved name ending in a line break, curl writers under mutating = false)
 * and decision A10 (a sudo path param is refused when anyone but the target user can change a
 * component of its resolved path). Guard rows run the recorded remote line with the local sh
 * against a real scratch tree; only sudo, realpath -e, id and getent are shimmed. Fix N rows
 * (receipt a12m) sit at the end: a group is trusted only when it holds no one but the target user,
 * and a read-only curl takes only the options on its allowlist. Fix O rows (receipt a12n) close the
 * class: a read-only def runs only a program READ_ONLY_PROGRAMS reads and sets only the variables on
 * READ_ONLY_ENV, and the A10 group walk reads musl's member-less group line.
 */

const ALIAS = 'web-f12m';
let scratch = '';
let execDir = '';
let bin = '';
let root = '';
const saved: Record<string, string | undefined> = {};

interface Outcome {
  warnings?: Envelope<unknown>['warnings'];
  code: string;
  message: string;
  runs: number;
  remote: string;
}

async function drive(
  argv: string[],
  params: Record<string, string> = {},
  values: string[] = [],
  reply: { code: number; stderr: string } = { code: 0, stderr: '' },
): Promise<Outcome> {
  const path = join(execDir, `${ALIAS}.toml`);
  rmSync(path, { force: true });
  const declared = Object.entries(params)
    .map(([name, spec]) => `[w.params.${name}]\n${spec}\n`)
    .join('');
  writeFileSync(path, `[w]\nargv = ${JSON.stringify(argv)}\nmutating = false\n${declared}`);
  chmodSync(path, 0o600);
  const remotes: string[] = [];
  const runner: SshRunner = async (args) => {
    const remote = args.includes('timeout');
    if (remote) {
      remotes.push(args[args.length - 1] ?? '');
    }
    return {
      code: remote ? reply.code : 0,
      stdout: remote ? 'ran\n' : 'hostname 10.0.0.9\n',
      stderr: remote ? reply.stderr : '',
      timedOut: false,
    };
  };
  const envelope: Envelope<unknown> = await executeOp(
    getOp('exec', 'run') as OpSpec,
    { alias: ALIAS, args: { name: 'w', param: JSON.stringify(values) } },
    {
      transport: { runner },
      sshConfigPath: join(scratch, 'ssh_config'),
      auditLogPath: join(scratch, 'audit.jsonl'),
    },
  );
  return {
    code: envelope.error?.code ?? 'OK',
    warnings: envelope.warnings,
    message: envelope.error?.message ?? '',
    runs: remotes.length,
    remote: remotes.join('\n'),
  };
}

function runLocally(
  remote: string,
  groups = '',
  extra: Record<string, string> = {},
): { code: number; stdout: string; stderr: string } {
  const run = spawnSync('sh', ['-c', remote], {
    env: { PATH: `${bin}:/usr/bin:/bin`, F12M_GROUPS: groups, ...extra },
    encoding: 'utf8',
    input: '',
    timeout: 10_000,
  });
  return { code: run.status ?? -1, stdout: run.stdout, stderr: run.stderr };
}

const pathUnder = (under: string): string => `type = "path"\nunder = "${under}"`;

describe('fix M: realpath line break, curl writers, sudo writable walk', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = realpathSync(mkdtempSync(join(tmpdir(), 'sshepherd-f12m-')));
    execDir = join(scratch, 'exec');
    bin = join(scratch, 'bin');
    root = join(scratch, 'data');
    mkdirSync(execDir, { recursive: true, mode: 0o700 });
    mkdirSync(bin, { mode: 0o755 });
    mkdirSync(join(root, 'sub'), { recursive: true, mode: 0o755 });
    chmodSync(root, 0o755);
    chmodSync(join(root, 'sub'), 0o755);
    writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
    writeFileSync(join(scratch, 'targets.toml'), `[box]\nalias = "${ALIAS}"\n`);
    writeFileSync(join(root, 'sub', 'in.txt'), 'line-under-root\n');
    writeFileSync(join(scratch, 'secret.txt'), 'OUTSIDE-SECRET\n');
    writeFileSync(join(root, 'foo\n'), 'decoy\n');
    symlinkSync(join(scratch, 'secret.txt'), join(root, 'foo'));
    symlinkSync(join(root, 'foo\n'), join(root, 'bar'));
    const shim = (name: string, body: string): void => {
      writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`);
      chmodSync(join(bin, name), 0o755);
    };
    shim(
      'sudo',
      'while [ "$1" = -n ] || [ "$1" = -u ]; do [ "$1" = -u ] && shift; shift; done\nexport F12M_SUDO=1\nexec "$@"',
    );
    // F12M_HIDE stands in for a subtree the login user cannot list; sudo lists it only when
    // F12M_SUDO_LS says the sudoers allows ls.
    shim(
      'ls',
      'if [ -n "$F12M_HIDE" ]; then case "$3" in "$F12M_HIDE"/*) [ -n "$F12M_SUDO" ] && [ -n "$F12M_SUDO_LS" ] || exit 2 ;; esac; fi\nexec /bin/ls "$@"',
    );
    // BSD realpath (macOS) has no -e; the shim drops `-e --` and resolves like GNU realpath -e,
    // and hands the guard's plain `realpath <path>` (no sudo) straight through.
    shim(
      'realpath',
      'if [ "$1" = -e ] && [ "$2" = -- ]; then shift 2; [ -e "$1" ] || exit 1; fi\nexec /bin/realpath "$1"',
    );
    // root is uid 0 in group 0; any other target user is this test's own user, F12M_GROUPS
    // standing in for its group list.
    shim(
      'id',
      'if [ "$2" = root ]; then echo 0; exit 0; fi\nif [ "$1" = -u ]; then exec /usr/bin/id -u; fi\nif [ -n "$F12M_GROUPS" ]; then echo "$F12M_GROUPS"; exit 0; fi\nexec /usr/bin/id -g',
    );
    // F12M_GROUP / F12M_PASSWD stand in for the host's group and passwd databases; an unset
    // F12M_GROUP is a gid getent does not know (exit 2), F12M_PASSWD_FAIL a failing passwd lookup.
    shim(
      'getent',
      'if [ "$1" = group ]; then [ -n "$F12M_GROUP" ] || exit 2; printf "%s\\n" "$F12M_GROUP"; exit 0; fi\nif [ "$1" = passwd ]; then [ -z "$F12M_PASSWD_FAIL" ] || exit 2; [ -n "$F12M_PASSWD" ] && printf "%s\\n" "$F12M_PASSWD"; exit 0; fi\nexit 2',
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

  describe('AL-1: a resolved name ending in a line break is refused, never trimmed', () => {
    for (const argv of [
      ['sudo', '-n', '-u', 'svc', 'cat', '{f}'],
      ['cat', '{f}'],
    ]) {
      test(`${argv.join(' ')} with f -> a link to "foo<LF>"`, async () => {
        const outcome = await drive(argv, { f: pathUnder(root) }, [`f=${join(root, 'bar')}`]);
        expect(outcome.runs).toBe(1);
        const ran = runLocally(outcome.remote);
        expect(ran.stderr).toBe('__SSHEPHERD_EXEC_PATH_NEWLINE__ f\n');
        expect(ran.code).toBe(97);
        expect(ran.stdout).toBe('');
      });

      test(`${argv.join(' ')} still reads a plain path under the root`, async () => {
        const outcome = await drive(argv, { f: pathUnder(root) }, [
          `f=${join(root, 'sub', 'in.txt')}`,
        ]);
        expect(runLocally(outcome.remote)).toEqual({
          code: 0,
          stdout: 'line-under-root\n',
          stderr: '',
        });
      });
    }

    test('the marker becomes a VALIDATION_ERROR naming the param', async () => {
      const outcome = await drive(
        ['cat', '{f}'],
        { f: pathUnder(root) },
        [`f=${join(root, 'bar')}`],
        {
          code: 97,
          stderr: '__SSHEPHERD_EXEC_PATH_NEWLINE__ f\n',
        },
      );
      expect(outcome.code).toBe('VALIDATION_ERROR');
      expect(outcome.message).toBe(
        '--param f: the path (or its root) resolves to a name holding a line break on the host; the command did not run',
      );
    });
  });

  describe('A10: every component of a sudo path is changeable only by the target user', () => {
    const sudoCat = ['sudo', '-n', '-u', 'svc', 'cat', '{f}'];
    const target = (): string => join(root, 'sub', 'in.txt');

    test('owned by the target user and root, writable by no one else -> runs', async () => {
      const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
      expect(runLocally(outcome.remote)).toEqual({
        code: 0,
        stdout: 'line-under-root\n',
        stderr: '',
      });
    });

    test('a world-writable directory under the root -> refused, naming it', async () => {
      chmodSync(join(root, 'sub'), 0o757);
      try {
        const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
        expect(runLocally(outcome.remote)).toEqual({
          code: 97,
          stdout: '',
          stderr: `__SSHEPHERD_EXEC_PATH_WRITABLE__ f ${join(root, 'sub')}\n`,
        });
      } finally {
        chmodSync(join(root, 'sub'), 0o755);
      }
    });

    test('a world-writable file -> refused, naming the file', async () => {
      chmodSync(target(), 0o646);
      try {
        const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
        expect(runLocally(outcome.remote).stderr).toBe(
          `__SSHEPHERD_EXEC_PATH_WRITABLE__ f ${target()}\n`,
        );
      } finally {
        chmodSync(target(), 0o644);
      }
    });

    test('group-writable: fine when the group holds only the target user, refused otherwise', async () => {
      chmodSync(join(root, 'sub'), 0o775);
      try {
        const gid = spawnSync('/usr/bin/id', ['-g'], { encoding: 'utf8' }).stdout.trim();
        const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
        expect(runLocally(outcome.remote, gid, { F12M_GROUP: `svc:x:${gid}:svc` }).stdout).toBe(
          'line-under-root\n',
        );
        expect(
          runLocally(outcome.remote, `${gid} 4242`, { F12M_GROUP: `svc:x:${gid}:svc,mallory` }),
        ).toEqual({
          code: 97,
          stdout: '',
          stderr: `__SSHEPHERD_EXEC_PATH_WRITABLE__ f ${join(root, 'sub')}\n`,
        });
        expect(runLocally(outcome.remote, gid).code).toBe(97);
      } finally {
        chmodSync(join(root, 'sub'), 0o755);
      }
    });

    test('a component owned by a user other than root or the target user -> refused', async () => {
      const outcome = await drive(['sudo', '-n', 'cat', '{f}'], { f: pathUnder(root) }, [
        `f=${target()}`,
      ]);
      // With root as the target, the scratch tree's owner (this test's own user) is someone else.
      const ran = runLocally(outcome.remote);
      expect(ran.code).toBe(97);
      expect(ran.stderr.startsWith('__SSHEPHERD_EXEC_PATH_WRITABLE__ f /')).toBe(true);
      expect(ran.stdout).toBe('');
    });

    test('a path the login user cannot list and sudo cannot list either -> refused', async () => {
      const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
      const ran = runLocally(outcome.remote.replaceAll('ls -ldn --', 'ls -ldn --no-such-flag --'));
      expect(ran.code).toBe(97);
      expect(ran.stderr).toBe('__SSHEPHERD_EXEC_PATH_WRITABLE__ f /\n');
    });

    describe('a component the login user cannot list', () => {
      const hide = (dir = join(root, 'sub')): Record<string, string> => ({ F12M_HIDE: dir });
      const refusedAt = (component: string) => ({
        code: 97,
        stdout: '',
        stderr: `__SSHEPHERD_EXEC_PATH_WRITABLE__ f ${component}\n`,
      });
      const ran = { code: 0, stdout: 'line-under-root\n', stderr: '' };

      test('its parent searchable by others: listed through sudo, refused without ls there', async () => {
        const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
        expect(runLocally(outcome.remote, '', hide())).toEqual(refusedAt(target()));
        expect(runLocally(outcome.remote, '', { ...hide(), F12M_SUDO_LS: '1' })).toEqual(ran);
      });

      test('its parent searchable only by the owner -> nobody else reaches it, runs', async () => {
        chmodSync(root, 0o700);
        try {
          const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
          expect(runLocally(outcome.remote, '', hide(root))).toEqual(ran);
        } finally {
          chmodSync(root, 0o755);
        }
      });

      test('its parent searchable by a group: runs when only the target is in it, refused otherwise', async () => {
        chmodSync(root, 0o750);
        try {
          const gid = spawnSync('/usr/bin/id', ['-g'], { encoding: 'utf8' }).stdout.trim();
          const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
          const only = { ...hide(root), F12M_GROUP: `svc:x:${gid}:` };
          expect(runLocally(outcome.remote, gid, only)).toEqual(ran);
          expect(
            runLocally(outcome.remote, gid, {
              ...only,
              F12M_PASSWD: `svc:x:${process.getuid?.() ?? 0}:${gid}::/srv:/bin/sh\nmallory:x:1002:${gid}::/home/mallory:/bin/sh`,
            }),
          ).toEqual(refusedAt(join(root, 'sub')));
          expect(runLocally(outcome.remote, gid, { ...only, F12M_PASSWD_FAIL: '1' })).toEqual(
            refusedAt(join(root, 'sub')),
          );
        } finally {
          chmodSync(root, 0o755);
        }
      });
    });

    test('the marker becomes a VALIDATION_ERROR naming the component', async () => {
      const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`], {
        code: 97,
        stderr: '__SSHEPHERD_EXEC_PATH_WRITABLE__ f /srv/data/sub\n',
      });
      expect(outcome.code).toBe('VALIDATION_ERROR');
      expect(
        outcome.message.startsWith(
          '--param f: /srv/data/sub on the resolved path can be changed by a user other than the one sudo runs the program as',
        ),
      ).toBe(true);
    });
  });

  describe('AL-2: curl writers need mutating = true', () => {
    for (const option of [
      ['-w', '%output{/tmp/f12m}'],
      ['-w%output{/tmp/f12m}'],
      ['-sw', '%output{/tmp/f12m}'],
      ['--write-out', '%output{/tmp/f12m}'],
      ['--write-out=%output{/tmp/f12m}'],
      ['-w', '@/tmp/f12m-format'],
      ['-sD/tmp/f12m'],
      ['--cookie-jar=/tmp/f12m'],
      ['-sK', '/tmp/f12m-rc'],
      ['--config=/tmp/f12m-rc'],
      ['-T', '/etc/hostname'],
      ['--upload-file', '/etc/hostname'],
      ['--ssl-sessions', '/tmp/f12m'],
    ]) {
      const warns = ['-w @/tmp/f12m-format', '-sK /tmp/f12m-rc', '--config=/tmp/f12m-rc'].includes(
        option.join(' '),
      );
      test(`curl ${option.join(' ')} ${warns ? 'runs with a warning' : 'is refused'}`, async () => {
        const outcome = await drive(['curl', '-s', ...option, 'file:///tmp/f12m-out']);
        expectVerdict(outcome, warns);
      });
    }

    for (const option of [
      ['-w', '%{http_code}'],
      ['--write-out', '%{http_code}\\n'],
      ['-b', 'session=abc'],
      ['--cookie', 'session=abc'],
      ['--trace-time'],
      ['--ssl'],
    ]) {
      test(`curl ${option.join(' ')} still runs`, async () => {
        const outcome = await drive(['curl', '-s', ...option, 'https://example.org/']);
        expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'OK', runs: 1 });
      });
    }
  });

  describe('fix N: a read-only curl takes only the options on its allowlist', () => {
    test('-q is the first item curl gets, plain and behind sudo', async () => {
      const plain = await drive(['curl', '-s', 'https://example.org/']);
      expect(plain.code).toBe('OK');
      expect(plain.remote).toContain("'curl' '-q' '-s' 'https://example.org/'");
      const sudo = await drive(['sudo', '-n', '-u', 'svc', 'curl', '-sS', 'https://example.org/']);
      expect(sudo.remote).toContain(
        "'sudo' '-n' '-u' 'svc' 'curl' '-q' '-sS' 'https://example.org/'",
      );
    });

    for (const option of [
      ['--sil'],
      ['--silent=1'],
      ['--no-silent'],
      ['-X', 'POST'],
      ['-XDELETE'],
      ['-H', '@/etc/shadow'],
      ['-w', '%header{date}'],
      ['--data-urlencode', 'q=x'],
      ['-d', 'x=1'],
      ['-u', 'user:pass'],
      ['-:'],
      ['-'],
      ['--variable', 'x@/etc/shadow'],
    ]) {
      const warns = !['-X', '-XDELETE', '--data-urlencode', '-d'].includes(option[0] ?? '');
      test(`curl ${option.join(' ')} ${warns ? 'runs with a warning' : 'is refused'}`, async () => {
        const outcome = await drive(['curl', '-s', ...option, 'https://example.org/']);
        expectVerdict(outcome, warns);
      });
    }

    test('the refusal names the option', async () => {
      const outcome = await drive([
        'curl',
        '-s',
        '--expand-output',
        '/tmp/x',
        'https://example.org/',
      ]);
      expect(
        outcome.message.startsWith(
          "'w' passes curl --expand-output, which is not one of the options a read-only curl takes (",
        ),
      ).toBe(true);
    });

    for (const option of [
      ['-X', 'HEAD'],
      ['-XGET'],
      ['-sSfL', '--max-redirs', '3', '-m5'],
      ['--connect-timeout', '3', '--retry', '2', '-I', '-k', '-4'],
      ['-w', '%{http_code} %{time_total}\n'],
      ['-q', '-v', '--compressed'],
      ['--', '-not-an-option'],
    ]) {
      test(`curl ${option.join(' ')} still runs`, async () => {
        const outcome = await drive(['curl', '-s', ...option, 'https://example.org/']);
        expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'OK', runs: 1 });
      });
    }
  });

  describe('fix O: a read-only def runs only programs sshepherd reads, sets only listed variables', () => {
    for (const argv of [
      ['cat', '/etc/hostname'],
      ['tail', '-n', '50', '/var/log/syslog'],
      ['head', '-c', '100', '/etc/hostname'],
      ['grep', '-r', 'x', '/srv'],
      ['ls', '-la', '/srv'],
      ['stat', '/srv'],
      ['df', '-h'],
      ['du', '-sh', '/srv'],
      ['ps', 'aux'],
      ['ss', '-tlnp'],
      ['journalctl', '-u', 'cron', '-n', '50', '--no-pager'],
      ['systemctl', 'status', 'cron'],
      ['docker', 'ps'],
      ['docker', 'logs', '--tail', '5', 'app'],
      ['docker', 'inspect', 'app'],
      ['git', '-C', '/opt/app', 'log', '-n', '1'],
      ['curl', '-s', 'https://example.org/'],
      ['wc', '-l', '/etc/hostname'],
      ['sort', '/etc/hostname'],
      ['uniq', '-c', '/etc/hostname'],
      ['find', '/srv', '-name', 'x', '-print'],
      ['sed', '-n', '-e', '1,5p', '/etc/hostname'],
      ['hostname'],
      ['env'],
      ['sudo', '-n', '-l'],
      ['nice', '-n', '10', 'du', '-sh', '/srv'],
      ['timeout', '5', 'cat', '/etc/hostname'],
      ['env', 'LC_ALL=C', 'TZ=UTC', 'PAGER=cat', 'ls', '/srv'],
      ['sudo', '-n', 'LANG=C', 'cat', '/etc/hostname'],
    ]) {
      test(`runs: ${argv.join(' ')}`, async () => {
        const outcome = await drive(argv);
        expect({ code: outcome.code, message: outcome.message, runs: outcome.runs }).toEqual({
          code: 'OK',
          message: '',
          runs: 1,
        });
      });
    }

    for (const [argv, named] of [
      [['taskset', '1', 'curl', '-o', '/tmp/x', 'https://example.org/'], 'taskset'],
      [['timeout', '5', 'ionice', 'curl', '-s', 'https://example.org/'], 'ionice'],
      [['/opt/app/bin/report'], '/opt/app/bin/report'],
      [['php', 'artisan', 'route:list', '-r'], 'php'],
      [['constructor', 'toString'], 'constructor'],
      [
        ['env', '--', 'SSLKEYLOGFILE=/tmp/k', 'curl', '-s', 'https://example.org/'],
        'SSLKEYLOGFILE=/tmp/k',
      ],
    ] as const) {
      test(`warns, naming ${named}: ${argv.join(' ')}`, async () => {
        expectWarned(
          await drive([...argv]),
          `runs ${named}, which is not a program sshepherd reads for writers`,
        );
      });
    }

    for (const argv of [
      ['ionice', '-c3', 'sort', '-o', '/tmp/x', '/etc/hostname'],
      ['flock', '/tmp/l', 'gzip', '/tmp/x'],
    ]) {
      test(`a known write behind a wrapper is refused: ${argv.join(' ')}`, async () => {
        expectVerdict(await drive(argv), false);
      });
    }

    test('php behind rule A7 still passes A7, then warns as unread', async () => {
      const outcome = await drive(
        ['php', 'artisan', '{p}'],
        { p: 'type = "enum"\nvalues = ["migrate:status"]' },
        ['p=migrate:status'],
      );
      expectWarned(outcome, 'runs php, which is not a program sshepherd reads');
    });

    for (const [argv, name] of [
      [['env', 'SSLKEYLOGFILE=/tmp/k', 'curl', '-s', 'https://example.org/'], 'SSLKEYLOGFILE'],
      [['env', 'CURL_HOME=/tmp', 'curl', '-s', 'https://example.org/'], 'CURL_HOME'],
      [['env', 'HOME=/tmp', 'curl', '-s', 'https://example.org/'], 'HOME'],
      [['env', 'XDG_CONFIG_HOME=/tmp', 'curl', '-s', 'https://example.org/'], 'XDG_CONFIG_HOME'],
      [['env', 'LD_PRELOAD=/tmp/x.so', 'cat', '/etc/hostname'], 'LD_PRELOAD'],
      [['env', 'PATH=/tmp', 'cat', '/etc/hostname'], 'PATH'],
      [['env', 'GIT_DIR=/tmp', 'cat', '/etc/hostname'], 'GIT_DIR'],
      [['env', 'PAGER=less', 'systemctl', 'status', 'cron'], 'PAGER=less'],
      [['sudo', 'SSLKEYLOGFILE=/tmp/k', 'curl', '-s', 'https://example.org/'], 'SSLKEYLOGFILE'],
      [['nice', 'env', 'LC_ALL=C', 'HOME=/tmp', 'ls'], 'HOME'],
    ] as const) {
      test(`warns, naming ${name}: ${argv.join(' ')}`, async () => {
        expectWarned(await drive([...argv]), `sets ${name} for the program it runs`);
      });
    }

    test('the strict refusal carries the mutating / allow_shell hint, and allow_shell lifts it', async () => {
      const path = join(execDir, `${ALIAS}.toml`);
      writeFileSync(
        path,
        '[w]\nargv = ["ionice", "-c3", "cat", "/etc/hostname"]\nmutating = false\nstrict_readonly = true\n',
      );
      chmodSync(path, 0o600);
      const runner: SshRunner = async (args) => ({
        code: 0,
        stdout: args.includes('timeout') ? 'ran\n' : 'hostname 10.0.0.9\n',
        stderr: '',
        timedOut: false,
      });
      const run = (): Promise<Envelope<unknown>> =>
        executeOp(
          getOp('exec', 'run') as OpSpec,
          { alias: ALIAS, args: { name: 'w', param: '[]' } },
          {
            transport: { runner },
            sshConfigPath: join(scratch, 'ssh_config'),
            auditLogPath: join(scratch, 'audit.jsonl'),
          },
        );
      const refused = await run();
      expect(refused.error?.hint).toContain(
        'set mutating = true, or allow_shell, if this def is meant to change something',
      );
      writeFileSync(
        path,
        '[w]\nargv = ["ionice", "-c3", "cat", "/etc/hostname"]\nmutating = false\nallow_shell = true\nstrict_readonly = true\n',
      );
      chmodSync(path, 0o600);
      expect((await run()).error).toBeNull();
    });

    test('A10 on musl: a group line with no trailing member field is trusted when empty', async () => {
      chmodSync(join(root, 'sub'), 0o775);
      try {
        const gid = spawnSync('/usr/bin/id', ['-g'], { encoding: 'utf8' }).stdout.trim();
        const outcome = await drive(
          ['sudo', '-n', '-u', 'svc', 'cat', '{f}'],
          { f: pathUnder(root) },
          [`f=${join(root, 'sub', 'in.txt')}`],
        );
        expect(runLocally(outcome.remote, gid, { F12M_GROUP: `svc:!:${gid}` }).stdout).toBe(
          'line-under-root\n',
        );
        expect(runLocally(outcome.remote, gid, { F12M_GROUP: `svc:!:${gid}:mallory` }).code).toBe(
          97,
        );
      } finally {
        chmodSync(join(root, 'sub'), 0o755);
      }
    });
  });

  describe('fix O2: a read-only def passes each wrapper only the options on its table', () => {
    for (const [argv, named] of [
      [['sudo', '-e', 'cat', '/etc/x'], 'passes -e to sudo'],
      [['sudo', '--edit', '/etc/x'], 'passes --edit to sudo'],
      [['sudo', '-s', 'cat'], 'sudo -s starts a shell'],
      [['sudo', '-E', 'cat', '/etc/x'], 'passes -E to sudo'],
      [['sudo', '-D', '/tmp', 'cat', '/etc/x'], 'passes -D to sudo'],
      [['sudo', '-n', '-l', 'cat'], 'passes -l to sudo'],
      [['sudo', '-u', '../x', 'cat', '/etc/hostname'], 'passes -u ../x to sudo'],
      [['env', '-S', 'cat x'], 'runs env with an option that executes code'],
      [['env', '-C', '/', 'cat', '/etc/hostname'], 'passes -C to env'],
      [['env', '-i', 'cat', '/etc/hostname'], 'passes -i to env'],
      [['nice', '--adj=5', 'cat', '/etc/hostname'], 'passes --adj=5 to nice'],
      [
        ['timeout', '--kill-after=1', '5', 'cat', '/etc/hostname'],
        'passes --kill-after=1 to timeout',
      ],
      [['timeout', 'soon', 'cat', '/etc/hostname'], 'passes soon to timeout as its duration'],
      [['stdbuf', '-oL', '-x', 'tail', '/var/log/syslog'], 'passes -x to stdbuf'],
      [['xargs', '-a', '/tmp/l', 'sort'], 'passes -a to xargs'],
      [['doas', '-C', '/tmp/c', 'cat', '/etc/hostname'], 'passes -C to doas'],
      [['chroot', '/', 'cat', '/etc/hostname'], 'runs chroot, which changes what every path'],
      [['nice', '-n', '5', 'sudo', '-E', 'cat', '/etc/hostname'], 'passes -E to sudo'],
    ] as const) {
      const warns = ![
        'passes -e to sudo',
        'passes --edit to sudo',
        'sudo -s starts a shell',
        'runs env with an option that executes code',
      ].includes(named);
      test(`${warns ? 'warns' : 'refused'}, naming ${named}: ${argv.join(' ')}`, async () => {
        const outcome = await drive([...argv]);
        if (warns) {
          expectWarned(outcome, named);
          return;
        }
        expectVerdict(outcome, false);
        expect(outcome.message).toContain(named);
      });
    }

    for (const argv of [
      ['sudo', '-n', 'cat', '/etc/hostname'],
      ['sudo', '-n', '-u', 'svc', 'cat', '/etc/hostname'],
      ['sudo', '-n', '-l'],
      ['sudo', '--', 'cat', '/etc/hostname'],
      ['nice', '-n', '5', 'du', '-sh', '/srv'],
      ['nice', '--adjustment=5', 'du', '-sh', '/srv'],
      ['timeout', '5', 'cat', '/etc/hostname'],
      ['timeout', '-s', 'KILL', '-k', '2', '--preserve-status', '5', 'cat', '/etc/hostname'],
      ['env', 'LC_ALL=C', 'ls', '/srv'],
      ['stdbuf', '-oL', 'tail', '-n', '5', '/var/log/syslog'],
      ['stdbuf', '-o', '0', 'tail', '-n', '5', '/var/log/syslog'],
      ['nohup', 'cat', '/etc/hostname'],
      ['setsid', '-w', 'cat', '/etc/hostname'],
      ['xargs', '-r', '-n', '1', 'cat'],
      ['doas', '-n', '-u', 'svc', 'cat', '/etc/hostname'],
    ]) {
      test(`runs: ${argv.join(' ')}`, async () => {
        const outcome = await drive(argv);
        expect({ code: outcome.code, message: outcome.message, runs: outcome.runs }).toEqual({
          code: 'OK',
          message: '',
          runs: 1,
        });
      });
    }

    test('an unlisted wrapper option carries the mutating / allow_shell hint', async () => {
      const path = join(execDir, `${ALIAS}.toml`);
      writeFileSync(path, '[w]\nargv = ["sudo", "-e", "cat", "/etc/x"]\nmutating = false\n');
      chmodSync(path, 0o600);
      const runner: SshRunner = async () => ({
        code: 0,
        stdout: 'hostname 10.0.0.9\n',
        stderr: '',
        timedOut: false,
      });
      const refused = await executeOp(
        getOp('exec', 'run') as OpSpec,
        { alias: ALIAS, args: { name: 'w', param: '[]' } },
        {
          transport: { runner },
          sshConfigPath: join(scratch, 'ssh_config'),
          auditLogPath: join(scratch, 'audit.jsonl'),
        },
      );
      expect(refused.error?.code).toBe('VALIDATION_ERROR');
      expect(refused.error?.hint).toContain(
        'set mutating = true, or allow_shell, if this def is meant to change something',
      );
    });
  });
});
