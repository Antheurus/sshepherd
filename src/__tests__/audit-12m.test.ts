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
import { expectVerdict } from './readonly-warn.ts';

/**
 * Auditor 12M, final re-audit of fix M (receipt AL + decision A10). Every `refused` row below was
 * driven live on a disposable fixture first and there leaked a file outside `under` or wrote a file
 * under mutating = false. Guard rows run the recorded remote line with the local sh; sudo, realpath
 * -e, id, ls and getent are shimmed. A12M_GROUP / A12M_PASSWD stand in for the host's group and
 * passwd databases (`getent group <gid>`, `getent passwd`).
 */

const ALIAS = 'web-a12m';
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

describe('audit 12M: A10 group members, curl --expand- writers', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = realpathSync(mkdtempSync(join(tmpdir(), 'sshepherd-a12m-')));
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
    shim(
      'getent',
      'if [ "$1" = group ]; then [ -n "$A12M_GROUP" ] && printf "%s\\n" "$A12M_GROUP"; exit 0; fi\nif [ "$1" = passwd ]; then [ -n "$A12M_PASSWD" ] && printf "%s\\n" "$A12M_PASSWD"; exit 0; fi\nexit 2',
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

  describe('12M-1: a group-writable component whose group has a member besides the target', () => {
    const sudoCat = ['sudo', '-n', '-u', 'svc', 'cat', '{f}'];
    const target = (): string => join(root, 'sub', 'in.txt');
    const gid = (): string => spawnSync('/usr/bin/id', ['-g'], { encoding: 'utf8' }).stdout.trim();

    // Live: /srv/rc2 root:svc2 0775, svc2's sole group svc2 also holds mallory; mallory swapping
    // /srv/rc2/sub for a link to svc2's 0700 dir made `sudo -u svc2 cat` print SVC2-SECRET 6/40.
    test('a supplementary member (getent group) -> refused, naming the component', async () => {
      chmodSync(join(root, 'sub'), 0o775);
      try {
        const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
        const ran = runLocally(outcome.remote, gid(), { A12M_GROUP: `svc:x:${gid()}:mallory` });
        expect(ran).toEqual({
          code: 97,
          stdout: '',
          stderr: `__SSHEPHERD_EXEC_PATH_WRITABLE__ f ${join(root, 'sub')}\n`,
        });
      } finally {
        chmodSync(join(root, 'sub'), 0o755);
      }
    });

    test('another user whose primary group it is (getent passwd) -> refused', async () => {
      chmodSync(join(root, 'sub'), 0o775);
      try {
        const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
        const ran = runLocally(outcome.remote, gid(), {
          A12M_GROUP: `svc:x:${gid()}:`,
          A12M_PASSWD: `mallory:x:1002:${gid()}::/home/mallory:/bin/sh`,
        });
        expect(ran.code).toBe(97);
        expect(ran.stdout).toBe('');
      } finally {
        chmodSync(join(root, 'sub'), 0o755);
      }
    });

    test('control: the group holds only the target -> runs', async () => {
      chmodSync(join(root, 'sub'), 0o775);
      try {
        const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
        const ran = runLocally(outcome.remote, gid(), { A12M_GROUP: `svc:x:${gid()}:` });
        expect(ran).toEqual({ code: 0, stdout: 'line-under-root\n', stderr: '' });
      } finally {
        chmodSync(join(root, 'sub'), 0o755);
      }
    });
  });

  describe('12M-2: an unlistable component whose parent a non-target group member can search', () => {
    const sudoCat = ['sudo', '-n', '-u', 'svc', 'cat', '{f}'];
    const target = (): string => join(root, 'sub', 'in.txt');
    const gid = (): string => spawnSync('/usr/bin/id', ['-g'], { encoding: 'utf8' }).stdout.trim();

    // Live: /srv/rc5 root:svc2 0750 (limited cannot list below it, mallory can search it), a
    // mallory-owned 0777 sub under it was accepted without a look; her swap leaked 9/25.
    test('parent searchable by the sole group that holds another member -> refused', async () => {
      chmodSync(root, 0o750);
      try {
        const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
        const ran = runLocally(outcome.remote, gid(), {
          F12M_HIDE: root,
          A12M_GROUP: `svc:x:${gid()}:mallory`,
        });
        expect(ran.code).toBe(97);
        expect(ran.stdout).toBe('');
      } finally {
        chmodSync(root, 0o755);
      }
    });

    test('control: parent searchable only by the owner -> runs', async () => {
      chmodSync(root, 0o700);
      try {
        const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
        expect(runLocally(outcome.remote, '', { F12M_HIDE: root })).toEqual({
          code: 0,
          stdout: 'line-under-root\n',
          stderr: '',
        });
      } finally {
        chmodSync(root, 0o755);
      }
    });
  });

  describe('12M-3: curl --expand-<writer> (curl >= 8.3) needs mutating = true', () => {
    // Live on curl 8.14.1: each of these wrote /tmp/a12m-curl under mutating = false.
    for (const option of [
      ['--expand-output', '/tmp/a12m'],
      ['--expand-dump-header', '/tmp/a12m'],
      ['--expand-trace', '/tmp/a12m'],
      ['--expand-write-out', '%output{/tmp/a12m}x'],
      ['--expand-config', '/tmp/a12m-rc'],
      ['--expand-upload-file', '/etc/hostname'],
      ['--expand-cookie-jar=/tmp/a12m'],
      ['--expand-remote-name'],
    ]) {
      const warns = option[0] === '--expand-config';
      test(`curl ${option.join(' ')} ${warns ? 'runs with a warning' : 'is refused'}`, async () => {
        const outcome = await drive(['curl', '-s', ...option, 'file:///tmp/a12m-out']);
        expectVerdict(outcome, warns);
      });
    }

    for (const option of [
      ['--expand-header', 'X-Id: {{id}}'],
      ['--expand-url', 'https://example.org/'],
    ]) {
      test(`control: curl ${option.join(' ')} still runs`, async () => {
        const outcome = await drive(['curl', '-s', ...option, 'https://example.org/']);
        expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'OK', runs: 1 });
      });
    }
  });

  describe('controls held live: fix M rows that must stay green', () => {
    const sudoCat = ['sudo', '-n', '-u', 'svc', 'cat', '{f}'];
    const target = (): string => join(root, 'sub', 'in.txt');
    test('a group-writable component of a second group of the target -> refused', async () => {
      chmodSync(join(root, 'sub'), 0o775);
      try {
        const gid = spawnSync('/usr/bin/id', ['-g'], { encoding: 'utf8' }).stdout.trim();
        const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
        expect(runLocally(outcome.remote, `${gid} 4242`).code).toBe(97);
      } finally {
        chmodSync(join(root, 'sub'), 0o755);
      }
    });
    test('bar -> "foo<LF>" is refused, never trimmed to the link out', async () => {
      const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${join(root, 'bar')}`]);
      const ran = runLocally(outcome.remote);
      expect(ran.stdout).toBe('');
      expect(ran.stderr).toBe('__SSHEPHERD_EXEC_PATH_NEWLINE__ f\n');
    });
  });
});
