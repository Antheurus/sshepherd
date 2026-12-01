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
import { expectWarned } from './readonly-warn.ts';

/**
 * Auditor 12N, final re-audit of fix N (receipt a12m). Every `refused` row below was
 * driven live on a disposable fixture first and there leaked a file outside `under` or wrote a file
 * under mutating = false. Guard rows run the recorded remote line with the local sh; sudo, realpath
 * -e, id, ls and getent are shimmed. A12M_GROUP / A12M_PASSWD stand in for the host's group and
 * passwd databases (`getent group <gid>`, `getent passwd`).
 */

const ALIAS = 'web-a12n';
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

describe('audit 12N: getent parsing, curl behind unknown programs, env writers', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = realpathSync(mkdtempSync(join(tmpdir(), 'sshepherd-a12n-')));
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
    // Like getent: `group <gid>` prints the FIRST line of A12M_GROUP whose third field is the
    // gid, exactly as written (musl prints no trailing ':' when the member list is empty), and
    // `group` with no key enumerates every line.
    shim(
      'getent',
      'if [ "$1" = group ] && [ -z "$2" ]; then printf "%s\\n" "$A12M_GROUP"; exit 0; fi\nif [ "$1" = group ]; then printf "%s\\n" "$A12M_GROUP" | while IFS= read -r l; do g=${l#*:}; g=${g#*:}; g=${g%%:*}; [ "$g" = "$2" ] && { printf "%s\\n" "$l"; exit 3; }; done; [ $? = 3 ] && exit 0; exit 2; fi\nif [ "$1" = passwd ]; then [ -n "$A12M_PASSWD" ] && printf "%s\\n" "$A12M_PASSWD"; exit 0; fi\nexit 2',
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

  const sudoCat = ['sudo', '-n', '-u', 'svc', 'cat', '{f}'];
  const target = (): string => join(root, 'sub', 'in.txt');
  const gid = (): string => spawnSync('/usr/bin/id', ['-g'], { encoding: 'utf8' }).stdout.trim();
  const groupWritable = async (group: string): Promise<{ code: number; stdout: string }> => {
    chmodSync(join(root, 'sub'), 0o775);
    try {
      const outcome = await drive(sudoCat, { f: pathUnder(root) }, [`f=${target()}`]);
      const ran = runLocally(outcome.remote, gid(), { A12M_GROUP: group });
      return { code: ran.code, stdout: ran.stdout };
    } finally {
      chmodSync(join(root, 'sub'), 0o755);
    }
  };

  // Live (alpine 3, musl getent): `getent group 1001` prints `svc:!:1001` with no trailing ':',
  // so ${e##*:} is the gid and the walk refuses /srv/g1 root:svc 0775 with no other member.
  test('12N-1 musl getent, empty member list -> trusted (runs)', async () => {
    expect(await groupWritable(`svc:!:${gid()}`)).toEqual({ code: 0, stdout: 'line-under-root\n' });
  });
  test('12N-1 control: glibc form with trailing colon -> runs', async () => {
    expect(await groupWritable(`svc:x:${gid()}:`)).toEqual({
      code: 0,
      stdout: 'line-under-root\n',
    });
  });

  // Live (debian + alpine): `evil:x:1001:mallory` after `svc:x:1001:` gives mallory gid 1001
  // (id mallory lists 1001(svc)) and she created files in /srv/g1, yet `getent group 1001`
  // returns only the first line, so the walk trusted the group (10/40 race runs OK).
  test('12N-2 a second group line with the same gid holding another user -> refused', async () => {
    const ran = await groupWritable(`svc:x:${gid()}:\nevil:x:${gid()}:mallory`);
    expect(ran.code).toBe(97);
    expect(ran.stdout).toBe('');
  });
  test('12N-2 control: trailing comma and a repeated other member stay refused', async () => {
    expect((await groupWritable(`svc:x:${gid()}:svc,mallory,`)).code).toBe(97);
    expect((await groupWritable(`svc:x:${gid()}:mallory,mallory`)).code).toBe(97);
  });
  test('12N-2 control: an unknown gid fails closed', async () => {
    expect((await groupWritable('other:x:4242:')).code).toBe(97);
  });

  // Live (curl 7.88 + 8.14): each wrote /tmp/a12n-m under mutating = false; `ionice -c3 curl -s`
  // also read a root ~/.curlrc naming output (no -q inserted).
  for (const argv of [
    ['ionice', '-c3', 'curl', '-o', '/tmp/a12n-m', 'file:///etc/hostname'],
    ['flock', '/tmp/a12n-l', 'curl', '-o', '/tmp/a12n-m', 'file:///etc/hostname'],
  ]) {
    test(`12N-3 a known write behind a wrapper: ${argv.join(' ')} -> refused`, async () => {
      const outcome = await drive(argv);
      expect({ code: outcome.code, runs: outcome.runs }).toEqual({
        code: 'VALIDATION_ERROR',
        runs: 0,
      });
    });
  }

  test('12N-3 curl behind an unknown program: ionice -c3 curl -s -> runs with a warning', async () => {
    expectWarned(
      await drive(['ionice', '-c3', 'curl', '-s', 'file:///etc/hostname']),
      'which is not a program sshepherd reads',
    );
  });

  // Live (debian, curl 7.88/OpenSSL): wrote the TLS key log /tmp/a12n-k under mutating = false.
  test('12N-4 env SSLKEYLOGFILE=<file> curl -> runs with a warning', async () => {
    const outcome = await drive([
      'env',
      'SSLKEYLOGFILE=/tmp/a12n-k',
      'curl',
      '-sk',
      'https://127.0.0.1:8443/',
    ]);
    expectWarned(outcome, 'sets SSLKEYLOGFILE for the program it runs');
  });

  describe('controls that hold', () => {
    for (const argv of [
      ['curl', '-sSo', '/tmp/x', 'file:///etc/hostname'],
      ['curl', '-Lo', '/tmp/x', 'file:///etc/hostname'],
      ['curl', '-s', '-w', '%output{/tmp/x}', 'file:///etc/hostname'],
      ['curl', '-s', '--expand-output', '/tmp/x', 'file:///etc/hostname'],
    ]) {
      test(`refused: ${argv.join(' ')}`, async () => {
        expect((await drive(argv)).code).toBe('VALIDATION_ERROR');
      });
    }
    test('warns: curl -s -H @/etc/passwd file:///etc/hostname', async () => {
      expectWarned(await drive(['curl', '-s', '-H', '@/etc/passwd', 'file:///etc/hostname']));
    });
    for (const argv of [
      ['env', 'LC_ALL=C', 'curl', '-s', 'file:///etc/hostname'],
      ['timeout', '5', 'curl', '-s', 'file:///etc/hostname'],
      ['sudo', '-n', 'curl', '-s', 'file:///etc/hostname'],
      ['nice', '-n', '5', 'curl', '-s', 'file:///etc/hostname'],
    ]) {
      test(`-q right after curl: ${argv.join(' ')}`, async () => {
        const outcome = await drive(argv);
        expect(outcome.code).toBe('OK');
        expect(outcome.remote).toContain("'curl' '-q' '-s'");
      });
    }
  });
});
