import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { Envelope, OpSpec } from '../types.ts';

/**
 * Fix S: decision A10 trusts a system account (a uid below the host's UID_MIN that getent passwd
 * knows, not nobody) as a writer of a sudo path component, so a stock `/var/log` (root:syslog 0775)
 * and `/var/log/nginx` (www-data) read through sudo again, while a login user, the world, an ACL
 * and an unknown uid stay refused; `sudo_strict_writers = true` restores root-and-target only. The
 * recorded remote line runs with the local sh against a scratch tree; sudo, realpath -e, id,
 * getent, sed over /etc/login.defs and `ls -ldn` of the two stand-in directories are shimmed.
 */

const ALIAS = 'web-f12s';
let scratch = '';
let execDir = '';
let bin = '';
let root = '';
const saved: Record<string, string | undefined> = {};

interface Outcome {
  code: string;
  message: string;
  runs: number;
  remote: string;
}

async function drive(extraToml = ''): Promise<Outcome> {
  const path = join(execDir, `${ALIAS}.toml`);
  rmSync(path, { force: true });
  writeFileSync(
    path,
    `[w]\nargv = ["sudo", "-n", "-u", "svc", "tail", "-n", "1", "{f}"]\nmutating = false\n${extraToml}[w.params.f]\ntype = "path"\nunder = "${root}"\n`,
  );
  chmodSync(path, 0o600);
  const remotes: string[] = [];
  const runner: SshRunner = async (args) => {
    const remote = args.includes('timeout');
    if (remote) {
      remotes.push(args[args.length - 1] ?? '');
    }
    return {
      code: 0,
      stdout: remote ? 'ran\n' : 'hostname 10.0.0.9\n',
      stderr: '',
      timedOut: false,
    };
  };
  const envelope: Envelope<unknown> = await executeOp(
    getOp('exec', 'run') as OpSpec,
    { alias: ALIAS, args: { name: 'w', param: JSON.stringify([`f=${join(root, 'syslog')}`]) } },
    {
      transport: { runner },
      sshConfigPath: join(scratch, 'ssh_config'),
      auditLogPath: join(scratch, 'audit.jsonl'),
    },
  );
  return {
    code: envelope.error?.code ?? 'OK',
    message: envelope.error?.message ?? '',
    runs: remotes.length,
    remote: remotes.join('\n'),
  };
}

const LOGIN_DEFS = '# shadow\nMAIL_DIR /var/mail\nUID_MIN\t\t\t 1000\nUID_MAX\t\t\t60000\n';
const PASSWD = [
  'root:x:0:0:root:/root:/bin/bash',
  'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin',
  'syslog:x:104:110::/nonexistent:/usr/sbin/nologin',
  'nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin',
  'alice:x:1001:1001:Alice:/home/alice:/bin/bash',
].join('\n');
const GROUPS = ['adm:x:4:syslog', 'www-data:x:33:', 'syslog:x:110:', 'alice:x:1001:'].join('\n');

function runLocally(
  remote: string,
  dirLine: string,
  extra: Record<string, string> = {},
): { code: number; stdout: string; stderr: string } {
  const run = spawnSync('sh', ['-c', remote], {
    env: {
      PATH: `${bin}:/usr/bin:/bin`,
      F12S_DIR: root,
      F12S_DIR_LINE: `${dirLine} ${root}`,
      F12S_LOGIN_DEFS: LOGIN_DEFS,
      F12S_PASSWD: PASSWD,
      F12S_GROUP: GROUPS,
      ...extra,
    },
    encoding: 'utf8',
    input: '',
    timeout: 10_000,
  });
  return { code: run.status ?? -1, stdout: run.stdout, stderr: run.stderr };
}

const ran = { code: 0, stdout: 'last-line\n', stderr: '' };
const refused = (): { code: number; stdout: string; stderr: string } => ({
  code: 97,
  stdout: '',
  stderr: `__SSHEPHERD_EXEC_PATH_WRITABLE__ f ${root}\n`,
});
const SYSLOG_DIR = 'drwxrwxr-x 2 0 110 4096 Jan 1 00:00';
const NGINX_DIR = 'drwxr-xr-x 2 33 4 4096 Jan 1 00:00';

describe('fix S: A10 trusts system accounts as writers of a sudo path', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = realpathSync(mkdtempSync(join(tmpdir(), 'sshepherd-f12s-')));
    execDir = join(scratch, 'exec');
    bin = join(scratch, 'bin');
    root = join(scratch, 'log');
    mkdirSync(execDir, { recursive: true, mode: 0o700 });
    mkdirSync(bin, { mode: 0o755 });
    mkdirSync(root, { mode: 0o755 });
    chmodSync(root, 0o755);
    writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
    writeFileSync(join(scratch, 'targets.toml'), `[box]\nalias = "${ALIAS}"\n`);
    writeFileSync(join(root, 'syslog'), 'first-line\nlast-line\n');
    chmodSync(join(root, 'syslog'), 0o644);
    const shim = (name: string, body: string): void => {
      writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`);
      chmodSync(join(bin, name), 0o755);
    };
    shim(
      'sudo',
      'while [ "$1" = -n ] || [ "$1" = -u ]; do [ "$1" = -u ] && shift; shift; done\nexec "$@"',
    );
    shim(
      'realpath',
      'if [ "$1" = -e ] && [ "$2" = -- ]; then shift 2; [ -e "$1" ] || exit 1; fi\nexec /bin/realpath "$1"',
    );
    // The target user is this test's own user, so the real scratch tree passes as the target's.
    shim('id', 'if [ "$1" = -u ]; then exec /usr/bin/id -u; fi\nexec /usr/bin/id -g');
    // The stand-in log directory lists as F12S_DIR_LINE (mode, links, uid, gid, ...); every other
    // path lists for real.
    shim(
      'ls',
      'if [ "$1" = -ldn ] && [ "$3" = "$F12S_DIR" ]; then printf "%s\\n" "$F12S_DIR_LINE"; exit 0; fi\nexec /bin/ls "$@"',
    );
    // Unset F12S_LOGIN_DEFS is a host without /etc/login.defs.
    shim(
      'sed',
      'if [ "$3" = /etc/login.defs ]; then [ -n "$F12S_LOGIN_DEFS" ] || exit 2; printf "%s" "$F12S_LOGIN_DEFS" | /usr/bin/sed "$1" "$2"; exit; fi\nexec /usr/bin/sed "$@"',
    );
    // getent group <gid> prints the lines with that gid (exit 2 when none); F12S_PASSWD_FAIL is a
    // failing passwd lookup.
    shim(
      'getent',
      [
        'if [ "$1" = group ]; then',
        '  if [ -z "$2" ]; then printf "%s\\n" "$F12S_GROUP"; exit 0; fi',
        '  o=$(printf "%s\\n" "$F12S_GROUP" | /usr/bin/grep -E "^[^:]*:[^:]*:$2(:|\\$)") || exit 2',
        '  printf "%s\\n" "$o"; exit 0',
        'fi',
        'if [ "$1" = passwd ]; then [ -z "$F12S_PASSWD_FAIL" ] || exit 2; printf "%s\\n" "$F12S_PASSWD"; exit 0; fi',
        'exit 2',
      ].join('\n'),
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

  test('/var/log as root:syslog 0775, syslog a system user (primary group) -> runs', async () => {
    const outcome = await drive();
    expect(outcome.runs).toBe(1);
    expect(runLocally(outcome.remote, SYSLOG_DIR)).toEqual(ran);
  });

  test('the same with syslog listed as a member name of the group -> runs', async () => {
    const outcome = await drive();
    expect(
      runLocally(outcome.remote, SYSLOG_DIR, {
        F12S_GROUP: GROUPS.replace('syslog:x:110:', 'syslog:x:110:syslog'),
      }),
    ).toEqual(ran);
  });

  test('/var/log/nginx owned by www-data (uid 33), group adm, 0755 -> runs', async () => {
    const outcome = await drive();
    expect(runLocally(outcome.remote, NGINX_DIR)).toEqual(ran);
  });

  test('a login user (uid 1001) in the writing group -> refused, naming the directory', async () => {
    const outcome = await drive();
    expect(
      runLocally(outcome.remote, SYSLOG_DIR, {
        F12S_GROUP: GROUPS.replace('syslog:x:110:', 'syslog:x:110:alice'),
      }),
    ).toEqual(refused());
  });

  test('a login user whose primary group is the writing group -> refused', async () => {
    const outcome = await drive();
    expect(
      runLocally(outcome.remote, SYSLOG_DIR, {
        F12S_PASSWD: `${PASSWD}\nbob:x:1002:110::/home/bob:/bin/sh`,
      }),
    ).toEqual(refused());
  });

  test('owned by a login user (uid 1001) -> refused', async () => {
    const outcome = await drive();
    expect(runLocally(outcome.remote, 'drwxr-xr-x 2 1001 4 4096 Jan 1 00:00')).toEqual(refused());
  });

  test('world-writable (owned by root, group syslog) -> refused', async () => {
    const outcome = await drive();
    expect(runLocally(outcome.remote, 'drwxrwxrwx 2 0 110 4096 Jan 1 00:00')).toEqual(refused());
  });

  test('a system owner with an ACL (+) -> refused', async () => {
    const outcome = await drive();
    expect(runLocally(outcome.remote, 'drwxr-xr-x+ 2 33 4 4096 Jan 1 00:00')).toEqual(refused());
  });

  test('owned by nobody (65534), even with UID_MIN above it -> refused', async () => {
    const outcome = await drive();
    expect(
      runLocally(outcome.remote, 'drwxr-xr-x 2 65534 4 4096 Jan 1 00:00', {
        F12S_LOGIN_DEFS: 'UID_MIN 70000\n',
      }),
    ).toEqual(refused());
  });

  test('a uid below UID_MIN that getent passwd does not know -> refused', async () => {
    const outcome = await drive();
    expect(runLocally(outcome.remote, 'drwxr-xr-x 2 105 4 4096 Jan 1 00:00')).toEqual(refused());
  });

  test('a group member name getent passwd does not know -> refused', async () => {
    const outcome = await drive();
    expect(
      runLocally(outcome.remote, SYSLOG_DIR, {
        F12S_GROUP: GROUPS.replace('syslog:x:110:', 'syslog:x:110:ghost'),
      }),
    ).toEqual(refused());
  });

  test('a failing getent passwd -> refused', async () => {
    const outcome = await drive();
    expect(runLocally(outcome.remote, NGINX_DIR, { F12S_PASSWD_FAIL: '1' })).toEqual(refused());
  });

  test('a gid getent group does not know -> refused', async () => {
    const outcome = await drive();
    expect(runLocally(outcome.remote, 'drwxrwxr-x 2 0 777 4096 Jan 1 00:00')).toEqual(refused());
  });

  test('UID_MIN is read from login.defs: 100 makes www-data (33) trusted, syslog (104) not', async () => {
    const outcome = await drive();
    const defs = { F12S_LOGIN_DEFS: 'UID_MIN 100\n' };
    expect(runLocally(outcome.remote, NGINX_DIR, defs)).toEqual(ran);
    expect(runLocally(outcome.remote, SYSLOG_DIR, defs)).toEqual(refused());
  });

  test('no /etc/login.defs means UID_MIN 1000; a garbled UID_MIN trusts no system account', async () => {
    const outcome = await drive();
    expect(runLocally(outcome.remote, SYSLOG_DIR, { F12S_LOGIN_DEFS: '' })).toEqual(ran);
    expect(runLocally(outcome.remote, NGINX_DIR, { F12S_LOGIN_DEFS: 'UID_MIN 1e3\n' })).toEqual(
      refused(),
    );
  });

  test('sudo_strict_writers = true -> the syslog and nginx cases are refused again', async () => {
    const outcome = await drive('sudo_strict_writers = true\n');
    expect(outcome.runs).toBe(1);
    expect(outcome.remote.includes('/etc/login.defs')).toBe(false);
    expect(runLocally(outcome.remote, SYSLOG_DIR)).toEqual(refused());
    expect(runLocally(outcome.remote, NGINX_DIR)).toEqual(refused());
  });

  test('sudo_strict_writers = false keeps system accounts trusted', async () => {
    const outcome = await drive('sudo_strict_writers = false\n');
    expect(runLocally(outcome.remote, SYSLOG_DIR)).toEqual(ran);
  });

  test('sudo_strict_writers that is not a boolean is a definition error, no ssh call', async () => {
    const outcome = await drive('sudo_strict_writers = "yes"\n');
    expect(outcome.runs).toBe(0);
    expect(outcome.message.includes('[w].sudo_strict_writers must be true or false')).toBe(true);
  });
});
