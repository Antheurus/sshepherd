import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { executeOp, getOp } from '../registry.ts';
import type { SpawnOutcome, SshRunner } from '../transport.ts';
import type { Envelope, OpSpec } from '../types.ts';

const ALIAS = 'fix-14c-box';
const REPO_NAMES = ['cred', 'credurl', 'tls', 'tlsurl', 'tlson', 'alt', 'families', 'wt', 'wtout'];
const ok = (stdout: string): SpawnOutcome => ({ code: 0, stdout, stderr: '', timedOut: false });

let scratch = '';
const savedAllowlist = process.env.SSHEPHERD_FILES_ALLOWLIST_PATH;
const savedProfile = process.env.SSHEPHERD_PROFILE;

function op(group: string, name: string): OpSpec {
  const found = getOp(group, name);
  if (found === undefined) {
    throw new Error(`no op ${group} ${name}`);
  }
  return found;
}

async function drive(
  group: string,
  name: string,
  args: Record<string, string | boolean>,
  runner: SshRunner,
): Promise<Envelope<unknown>> {
  return executeOp(
    op(group, name),
    { alias: ALIAS, args },
    {
      transport: { runner },
      sshConfigPath: join(scratch, 'ssh_config'),
      yes: true,
      auditLogPath: join(scratch, 'audit.jsonl'),
    },
  );
}

beforeAll(() => {
  scratch = realpathSync(mkdtempSync(join(tmpdir(), 'sshepherd-fix-14c-')));
  writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
  writeFileSync(
    join(scratch, 'files-allowlist.toml'),
    `[${ALIAS}]\npaths = ${JSON.stringify(['/srv/site', ...REPO_NAMES.map((name) => join(scratch, 'repos', name))])}\n`,
  );
  process.env.SSHEPHERD_FILES_ALLOWLIST_PATH = join(scratch, 'files-allowlist.toml');
  delete process.env.SSHEPHERD_PROFILE;
});

afterAll(() => {
  if (savedAllowlist === undefined) {
    delete process.env.SSHEPHERD_FILES_ALLOWLIST_PATH;
  } else {
    process.env.SSHEPHERD_FILES_ALLOWLIST_PATH = savedAllowlist;
  }
  if (savedProfile !== undefined) {
    process.env.SSHEPHERD_PROFILE = savedProfile;
  }
  rmSync(scratch, { recursive: true, force: true });
});

/** A fake host for `files sync`: staging and compare answer empty, the apply call (the one wrapped
 *  in the remote lock) answers `apply`, and every remote command is kept in order. */
function syncHost(apply: SpawnOutcome): { runner: SshRunner; remotes: string[] } {
  const remotes: string[] = [];
  const runner: SshRunner = async (args) => {
    if (!args.includes('timeout')) {
      return ok('hostname 10.0.0.9\n');
    }
    const remote = args[args.length - 1] ?? '';
    remotes.push(remote);
    return remote.includes('sshepherd-lock') ? apply : ok('');
  };
  return { runner, remotes };
}

function source(name: string, count: number): string {
  const root = join(scratch, name);
  mkdirSync(root, { recursive: true });
  for (let index = 0; index < count; index += 1) {
    writeFileSync(join(root, `page-${index}.html`), `<p>${index}</p>\n`);
  }
  return root;
}

describe('fix 14c N5 — the apply step reports by index and a cut report is never a success', () => {
  test('a report cut at the read ceiling: ok:false, the unknown count, and the stage removed', async () => {
    const host = syncHost({ ...ok('add f0\nadd f1\n'), stdoutTruncated: true });
    const envelope = await drive(
      'files',
      'sync',
      { local_path: source('cut', 5), remote_path: '/srv/site/cut' },
      host.runner,
    );
    const data = envelope.error?.data as Record<string, unknown> | undefined;
    expect({
      ok: envelope.ok,
      code: envelope.error?.code,
      unknown: data?.unknown,
      verified: data?.verified,
      added: (data?.added_paths as string[] | undefined)?.length,
      saysCut: envelope.error?.message.includes('cut at the read ceiling'),
      saysZeroFailed: /\b0 path\(s\) could not be written/.test(envelope.error?.message ?? ''),
      cleanup: host.remotes[host.remotes.length - 1]?.startsWith(
        "'rm' '-rf' '--' '/tmp/sshepherd-sync-",
      ),
    }).toEqual({
      ok: false,
      code: 'COMMAND_FAILED',
      unknown: 3,
      verified: false,
      added: 2,
      saysCut: true,
      saysZeroFailed: false,
      cleanup: true,
    });
  });

  test('a report that ends without __DONE__ (session killed) says so and counts the unknown', async () => {
    const host = syncHost(ok('add f0\nfail f3\n'));
    const envelope = await drive(
      'files',
      'sync',
      { local_path: source('killed', 4), remote_path: '/srv/site/killed' },
      host.runner,
    );
    const data = envelope.error?.data as Record<string, unknown> | undefined;
    expect({
      ok: envelope.ok,
      code: envelope.error?.code,
      unknown: data?.unknown,
      failed: data?.failed,
      saysEnded: envelope.error?.message.includes('ended without its closing line'),
      cleanup: host.remotes[host.remotes.length - 1]?.startsWith(
        "'rm' '-rf' '--' '/tmp/sshepherd-sync-",
      ),
    }).toEqual({
      ok: false,
      code: 'COMMAND_FAILED',
      unknown: 2,
      failed: ['page-3.html'],
      saysEnded: true,
      cleanup: true,
    });
  });

  test('refs come back as paths: f<i> a manifest file, d<i> a manifest directory', async () => {
    const root = source('refs', 3);
    mkdirSync(join(root, 'assets'));
    writeFileSync(join(root, 'assets', 'app.js'), 'x\n');
    const host = syncHost(ok('add f0\nadd f1\nover f2\nadd f3\n__DONE__\n'));
    const envelope = await drive(
      'files',
      'sync',
      { local_path: root, remote_path: '/srv/site/refs' },
      host.runner,
    );
    const data = envelope.data as Record<string, unknown> | null;
    const all = [
      ...((data?.added_paths as string[]) ?? []),
      ...((data?.overwritten_paths as string[]) ?? []),
    ].sort();
    expect({
      ok: envelope.ok,
      all,
      overwritten: ((data?.overwritten_paths as string[] | undefined) ?? []).length,
    }).toEqual({
      ok: true,
      all: ['assets/app.js', 'page-0.html', 'page-1.html', 'page-2.html'],
      overwritten: 1,
    });
  });

  test('the apply script writes through an exclusive mktemp temp, never a run-id-named path', async () => {
    const envelope = await drive(
      'files',
      'sync',
      { local_path: source('plan', 1), remote_path: '/srv/site/plan', 'dry-run': true },
      syncHost(ok('')).runner,
    );
    const command = String((envelope.data as Record<string, unknown>).remote_command);
    expect({
      mktemp: command.includes('mktemp "${x%/*}/.sshepherd-XXXXXXXX"'),
      runIdTemp: command.includes('.sshepherd-<run_id>') || command.includes('$x.sshepherd-'),
      printsPath: command.includes('"$w" "$p"'),
      writtenDirsRefuseAnyWriteBit: command.includes('-perm -0002 -o -perm -0020'),
    }).toEqual({
      mktemp: true,
      runIdTemp: false,
      printsPath: false,
      writtenDirsRefuseAnyWriteBit: true,
    });
  });
});

/** A host that is this machine: the remote command runs under `sh -c`, asynchronously so a local
 *  HTTP upstream in this process can still answer it. */
function localHost(env: Record<string, string>): SshRunner {
  return async (args) => {
    if (!args.includes('timeout')) {
      return ok('hostname 10.0.0.9\n');
    }
    const proc = Bun.spawn(['sh', '-c', args[args.length - 1] ?? ''], {
      env,
      stdin: 'ignore',
      stdout: 'pipe',
      stderr: 'pipe',
      timeout: 60_000,
    });
    const [stdout, stderr, code] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    return { code, stdout, stderr, timedOut: false };
  };
}

describe('fix 14c N4 — a failed files sync step carries remote_exit and stderr_tail at the top of error', () => {
  test('the apply step exits 2 with stderr: error.remote_exit is a number, error.stderr_tail a string, error.data has neither', async () => {
    const host = syncHost({ code: 2, stdout: '', stderr: 'cp: write error', timedOut: false });
    const envelope = await drive(
      'files',
      'sync',
      { local_path: source('n4', 2), remote_path: '/srv/site/n4' },
      host.runner,
    );
    const data = envelope.error?.data as Record<string, unknown> | undefined;
    expect({
      ok: envelope.ok,
      remoteExit: typeof envelope.error?.remote_exit,
      stderrTail: typeof envelope.error?.stderr_tail,
      dataRemoteExit: data?.remote_exit,
      dataStderrTail: data?.stderr_tail,
    }).toEqual({
      ok: false,
      remoteExit: 'number',
      stderrTail: 'string',
      dataRemoteExit: undefined,
      dataStderrTail: undefined,
    });
  });
});

describe('fix 14c N2/N3 — git pull refuses repo config that runs a helper or weakens TLS', () => {
  let server: ReturnType<typeof Bun.serve> | undefined;
  let env: Record<string, string> = {};
  const repos = (): string => join(scratch, 'repos');
  const marker = (): string => join(scratch, 'marker');

  function git(cwd: string, ...args: string[]): string {
    const proc = Bun.spawnSync(['git', '-C', cwd, ...args], {
      env,
      stdin: 'ignore',
      stdout: 'pipe',
      stderr: 'pipe',
      timeout: 30_000,
    });
    return proc.stdout.toString() + proc.stderr.toString();
  }

  /** A fresh clone of a local upstream that is one commit ahead of it. */
  function cloneBehind(name: string): string {
    const upstream = join(scratch, `${name}-up.git`);
    const work = join(scratch, `${name}-w`);
    const clone = join(repos(), name);
    Bun.spawnSync(['git', 'init', '-q', '--bare', upstream], { env });
    Bun.spawnSync(['git', 'clone', '-q', upstream, work], { env, stderr: 'pipe' });
    writeFileSync(join(work, 'a.txt'), 'one\n');
    git(work, 'add', '.');
    git(work, 'commit', '-qm', 'one');
    git(work, 'push', '-q', 'origin', 'HEAD:main');
    git(upstream, 'symbolic-ref', 'HEAD', 'refs/heads/main');
    Bun.spawnSync(['git', 'clone', '-q', upstream, clone], { env, stderr: 'pipe' });
    writeFileSync(join(work, 'b.txt'), 'two\n');
    git(work, 'add', '.');
    git(work, 'commit', '-qm', 'two');
    git(work, 'push', '-q', 'origin', 'HEAD:main');
    return clone;
  }

  beforeAll(() => {
    mkdirSync(repos(), { recursive: true });
    mkdirSync(join(scratch, 'home'), { recursive: true });
    env = {
      PATH: process.env.PATH ?? '/usr/bin:/bin',
      HOME: join(scratch, 'home'),
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_TERMINAL_PROMPT: '0',
      GIT_AUTHOR_NAME: 'Fixture',
      GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
      GIT_COMMITTER_NAME: 'Fixture',
      GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
    };
    server = Bun.serve({
      port: 0,
      hostname: '127.0.0.1',
      fetch: () =>
        new Response('auth required\n', {
          status: 401,
          headers: { 'WWW-Authenticate': 'Basic realm="repo"' },
        }),
    });
  }, 120_000);

  afterAll(() => {
    server?.stop(true);
  });

  async function pull(clone: string): Promise<Envelope<unknown>> {
    rmSync(marker(), { force: true });
    return drive('git', 'pull', { path: clone }, localHost(env));
  }

  test('N3: a local credential.helper "!cmd" with a 401 upstream — control fires, pull refuses it', async () => {
    const clone = cloneBehind('cred');
    git(clone, 'remote', 'set-url', 'origin', `http://127.0.0.1:${server?.port}/repo.git`);
    git(clone, 'config', 'credential.helper', `!touch ${marker()}; true`);
    rmSync(marker(), { force: true });
    const control = Bun.spawn(
      ['git', '-C', clone, '-c', 'protocol.http.allow=always', 'fetch', '-q', 'origin'],
      { env, stdin: 'ignore', stdout: 'ignore', stderr: 'ignore', timeout: 30_000 },
    );
    await control.exited;
    const controlFired = existsSync(marker());
    const envelope = await pull(clone);
    expect({
      controlFired,
      ok: envelope.ok,
      code: envelope.error?.code,
      keys: (envelope.error?.data as { keys?: string[] } | undefined)?.keys,
      marker: existsSync(marker()),
    }).toEqual({
      controlFired: true,
      ok: false,
      code: 'VALIDATION_ERROR',
      keys: ['credential.helper'],
      marker: false,
    });
  });

  test('N3: credential.<url>.helper in any case is refused too', async () => {
    const clone = cloneBehind('credurl');
    git(clone, 'config', 'Credential.https://Example.invalid.Helper', `!touch ${marker()}`);
    const envelope = await pull(clone);
    const keys = (envelope.error?.data as { keys?: string[] } | undefined)?.keys ?? [];
    expect({
      ok: envelope.ok,
      count: keys.length,
      credentialKey: keys[0]?.startsWith('credential.https:'),
    }).toEqual({ ok: false, count: 1, credentialKey: true });
  });

  test('N3: http.sslVerify=false (plain and URL-scoped) is refused naming the key; true is not', async () => {
    const plain = cloneBehind('tls');
    git(plain, 'config', 'http.sslVerify', 'false');
    const scoped = cloneBehind('tlsurl');
    git(scoped, 'config', 'http.https://git.example.invalid/.sslVerify', 'NO');
    const kept = cloneBehind('tlson');
    git(kept, 'config', 'http.sslVerify', 'true');
    const refusedPlain = await pull(plain);
    const refusedScoped = await pull(scoped);
    const allowed = await pull(kept);
    expect({
      plain: (refusedPlain.error?.data as { keys?: string[] } | undefined)?.keys,
      scoped: (refusedScoped.error?.data as { keys?: string[] } | undefined)?.keys,
      allowedOk: allowed.ok,
      pulled: (allowed.data as { commits_pulled?: number } | null)?.commits_pulled,
    }).toEqual({
      plain: ['http.sslverify'],
      scoped: ['http.https://git.example.invalid/.sslverify'],
      allowedOk: true,
      pulled: 1,
    });
  });

  test('N2: core.alternateRefsCommand with objects/info/alternates — control fires, pull refuses it', async () => {
    const clone = cloneBehind('alt');
    const other = cloneBehind('altother');
    writeFileSync(
      join(clone, '.git', 'objects', 'info', 'alternates'),
      `${join(other, '.git', 'objects')}\n`,
    );
    git(clone, 'config', 'core.alternateRefsCommand', `touch ${marker()}; true`);
    rmSync(marker(), { force: true });
    git(clone, 'fetch', '-q', 'origin');
    const controlFired = existsSync(marker());
    const envelope = await pull(clone);
    expect({
      controlFired,
      ok: envelope.ok,
      keys: (envelope.error?.data as { keys?: string[] } | undefined)?.keys,
      marker: existsSync(marker()),
    }).toEqual({
      controlFired: true,
      ok: false,
      keys: ['core.alternaterefscommand'],
      marker: false,
    });
  });

  test('a local core.worktree is refused: named when it is the root, refused anyway outside it', async () => {
    const root = cloneBehind('wt');
    git(root, 'config', 'core.worktree', root);
    const outside = cloneBehind('wtout');
    git(outside, 'config', 'core.worktree', join(scratch, 'home'));
    const named = await pull(root);
    const away = await pull(outside);
    expect({
      namedOk: named.ok,
      keys: (named.error?.data as { keys?: string[] } | undefined)?.keys,
      awayOk: away.ok,
      awayCode: away.error?.code,
    }).toEqual({
      namedOk: false,
      keys: ['core.worktree'],
      awayOk: false,
      awayCode: 'VALIDATION_ERROR',
    });
  });

  test('every command-running key family is refused by name', async () => {
    const keys: Array<[string, string]> = [
      ['core.askPass', '/bin/true'],
      ['core.editor', 'vi'],
      ['sequence.editor', 'vi'],
      ['merge.ours.driver', 'true'],
      ['diff.bin.textconv', 'cat'],
      ['gpg.program', 'gpg'],
      ['gpg.ssh.program', 'ssh-keygen'],
      ['uploadpack.packObjectsHook', 'true'],
      ['include.path', '/dev/null'],
      ['includeIf.gitdir:/x/.path', '/dev/null'],
      ['http.sslCAInfo', '/dev/null'],
      ['http.https://h.example.invalid/.sslCAPath', '/dev/null'],
    ];
    const clone = cloneBehind('families');
    for (const [key, value] of keys) {
      git(clone, 'config', key, value);
    }
    const envelope = await pull(clone);
    expect((envelope.error?.data as { keys?: string[] } | undefined)?.keys?.sort()).toEqual(
      [
        'core.askpass',
        'core.editor',
        'sequence.editor',
        'merge.ours.driver',
        'diff.bin.textconv',
        'gpg.program',
        'gpg.ssh.program',
        'uploadpack.packobjectshook',
        'include.path',
        'includeif.gitdir:/x/.path',
        'http.sslcainfo',
        'http.https://h.example.invalid/.sslcapath',
      ].sort(),
    );
  });
});

const PROJECT = process.env.SSHEPHERD_SMOKE_PROJECT ?? '';
const DEBIAN = `${PROJECT}-fixture-sshd-debian`;
const BIN = join(import.meta.dir, '..', '..', 'dist', 'sshepherd');
const FIXTURE_STATE = `/tmp/${PROJECT}`;

function containerUp(): boolean {
  if (PROJECT.length === 0) {
    return false;
  }
  const proc = Bun.spawnSync(['docker', 'inspect', '-f', '{{.State.Running}}', DEBIAN], {
    stdin: 'ignore',
    stdout: 'pipe',
    stderr: 'pipe',
    timeout: 15_000,
  });
  return proc.exitCode === 0 && proc.stdout.toString().trim() === 'true';
}

const FIXTURE_UP =
  existsSync(join(FIXTURE_STATE, 'ssh_config')) && existsSync(BIN) && containerUp();

function onHost(script: string): string {
  const proc = Bun.spawnSync(['docker', 'exec', DEBIAN, 'sh', '-c', `umask 022\n${script}`], {
    stdin: 'ignore',
    stdout: 'pipe',
    stderr: 'pipe',
    timeout: 60_000,
  });
  return proc.stdout.toString();
}

describe.skipIf(!FIXTURE_UP)(
  'fix 14c N1 — a root sync never writes outside its destination',
  () => {
    let work = '';
    let cliEnv: Record<string, string> = {};

    beforeAll(() => {
      work = mkdtempSync('/tmp/f14ct-');
      for (const dir of ['state', 'tunnels', 'run']) {
        mkdirSync(join(work, dir), { mode: 0o700 });
      }
      writeFileSync(join(work, 'files-allowlist.toml'), '[smoke-debian]\npaths = ["/opt/f14ct"]\n');
      cliEnv = {
        PATH: process.env.PATH ?? '/usr/bin:/bin',
        HOME: work,
        SSHEPHERD_SSH_CONFIG_PATH: join(FIXTURE_STATE, 'ssh_config'),
        SSHEPHERD_STATE_DIR: join(work, 'state'),
        SSHEPHERD_TUNNEL_STATE_DIR: join(work, 'tunnels'),
        SSHEPHERD_AUDIT_PATH: join(work, 'audit.jsonl'),
        SSHEPHERD_FILES_ALLOWLIST_PATH: join(work, 'files-allowlist.toml'),
        SSHEPHERD_TARGETS_PATH: join(work, 'targets.toml'),
        SSHEPHERD_REVEAL_ALLOWLIST_PATH: join(work, 'reveal-allowlist.toml'),
        XDG_RUNTIME_DIR: join(work, 'run'),
        SSHEPHERD_PROFILE: 'deploy',
      };
      mkdirSync(join(work, 'src'));
      for (let index = 1; index <= 20; index += 1) {
        writeFileSync(join(work, 'src', `f${index}.txt`), 'payload\n');
      }
      onHost(
        [
          'rm -rf /opt/f14ct /etc/f14ct-outside',
          'mkdir -p /opt/f14ct/gs /etc/f14ct-outside',
          'chown root:www-data /opt/f14ct/gs; chmod 1775 /opt/f14ct/gs',
          'for i in $(seq 1 20); do echo orig > /etc/f14ct-outside/v$i; done',
        ].join('\n'),
      );
    }, 120_000);

    afterAll(() => {
      onHost('pkill -u www-data -f f14ct 2>/dev/null; rm -rf /opt/f14ct /etc/f14ct-outside');
      rmSync(work, { recursive: true, force: true });
    });

    test('sticky + group-writable dest with a www-data planter: refused up front, 0 outside written', () => {
      const planter = [
        'while :; do for d in /tmp/sshepherd-sync-*; do id=${d#/tmp/sshepherd-sync-}; [ "$id" = "*" ] && continue',
        'for i in $(seq 1 20); do ln -s /etc/f14ct-outside/v$i /opt/f14ct/gs/f$i.txt.sshepherd-$id 2>/dev/null; done; done; done',
      ].join('\n');
      Bun.spawnSync(
        [
          'docker',
          'exec',
          '-d',
          DEBIAN,
          'timeout',
          '40',
          'su',
          '-s',
          '/bin/sh',
          'www-data',
          '-c',
          planter,
        ],
        { stdin: 'ignore', timeout: 15_000 },
      );
      Bun.sleepSync(1_000);
      const proc = Bun.spawnSync(
        [BIN, 'files', 'sync', 'smoke-debian', join(work, 'src'), '/opt/f14ct/gs', '--yes'],
        { env: cliEnv, stdin: 'ignore', stdout: 'pipe', stderr: 'pipe', timeout: 120_000 },
      );
      const envelope = JSON.parse(proc.stdout.toString()) as Envelope<unknown>;
      expect({
        ok: envelope.ok,
        code: envelope.error?.code,
        unsafe: (envelope.error?.data as { unsafe_directories?: string[] } | undefined)
          ?.unsafe_directories,
        outsideWritten: onHost('grep -l payload /etc/f14ct-outside/* | wc -l').trim(),
      }).toEqual({
        ok: false,
        code: 'VALIDATION_ERROR',
        unsafe: ['/opt/f14ct/gs'],
        outsideWritten: '0',
      });
    }, 180_000);
  },
);
