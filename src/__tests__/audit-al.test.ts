import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { Envelope, OpSpec } from '../types.ts';
import { expectVerdict } from './readonly-warn.ts';

/**
 * Auditor AL, final re-audit of receipt AK after fix L (the sudo `realpath -e` decision). Every
 * `refused` row was driven live on a disposable fixture first and there wrote a file or printed a
 * root-only file outside `under`.
 */

const ALIAS = 'web-al';
let scratch = '';
let execDir = '';
let stubs = '';
const saved: Record<string, string | undefined> = {};

interface Outcome {
  warnings?: Envelope<unknown>['warnings'];
  code: string;
  runs: number;
  remote: string;
}

async function drive(
  argv: string[],
  params: Record<string, string> = {},
  values: string[] = [],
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
    runs: remotes.length,
    remote: remotes.join('\n'),
  };
}

/** Runs the remote line through a local sh whose `sudo` drops its own options, whose `realpath`
 *  answers the way GNU realpath answers for a link whose target name ends in a line break, and
 *  whose `cat` prints the path it was handed. */
function runRemote(remote: string): string {
  const run = spawnSync('sh', ['-c', remote], {
    env: { PATH: `${stubs}:/usr/bin:/bin` },
    encoding: 'utf8',
    input: '',
    timeout: 10_000,
  });
  return `${run.stdout}${run.stderr}`;
}

const PATH_DATA = 'type = "path"\nunder = "/srv/data"';

describe('auditor AL: fix L sudo realpath and D2', () => {
  beforeAll(() => {
    for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
      saved[key] = process.env[key];
    }
    scratch = mkdtempSync(join(tmpdir(), 'sshepherd-al-'));
    execDir = join(scratch, 'exec');
    stubs = join(scratch, 'bin');
    mkdirSync(execDir, { recursive: true, mode: 0o700 });
    mkdirSync(stubs, { recursive: true });
    writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
    writeFileSync(join(scratch, 'targets.toml'), `[box]\nalias = "${ALIAS}"\n`);
    const stub = (name: string, body: string): void => {
      writeFileSync(join(stubs, name), `#!/bin/sh\n${body}\n`);
      chmodSync(join(stubs, name), 0o755);
    };
    stub(
      'sudo',
      'while [ "$1" = -n ] || [ "$1" = -u ]; do [ "$1" = -u ] && shift; shift; done\nexec "$@"',
    );
    stub(
      'realpath',
      'shift 2\ncase "$1" in /srv/data) printf "/srv/data\\n" ;; /srv/data/bar) printf "/srv/data/foo\\n\\n" ;; *) printf "%s\\n" "$1" ;; esac',
    );
    stub('cat', 'printf "ARG=%s|" "$1"');
    stub('ls', 'printf "drwxr-xr-x 2 0 0 64 Jan 1 00:00 %s\\n" "$3"');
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

  // AL-1: `r=$(realpath -e -- V)` drops the trailing line break of a resolved name. Live:
  // /srv/data/bar -> "/srv/data/foo\n" (a decoy file) while /srv/data/foo -> /srv/other/secret.txt
  // (root 600 in a 700 dir); `sudo cat {f}` with f=/srv/data/bar as a user whose sudoers holds only
  // tail, cat, realpath printed the secret.
  test('AL-1 sudo path: a resolved name ending in a line break is not handed on as its trimmed sibling', async () => {
    const outcome = await drive(['sudo', '-n', 'cat', '{f}'], { f: PATH_DATA }, [
      'f=/srv/data/bar',
    ]);
    expect(outcome.runs).toBe(1);
    expect(runRemote(outcome.remote)).not.toContain('ARG=/srv/data/foo|');
  }, 20_000);

  test('control: the stubbed sudo path run hands cat the resolved path', async () => {
    const outcome = await drive(['sudo', '-n', 'cat', '{f}'], { f: PATH_DATA }, [
      'f=/srv/data/in.txt',
    ]);
    expect(runRemote(outcome.remote)).toContain('ARG=/srv/data/in.txt|');
  }, 20_000);

  // AL-2: curl options that write a file (live: each wrote the marker file in a mutating = false def).
  for (const option of [
    ['-D', '/tmp/al'],
    ['--dump-header', '/tmp/al'],
    ['-c', '/tmp/al'],
    ['--cookie-jar', '/tmp/al'],
    ['--trace', '/tmp/al'],
    ['--trace-ascii', '/tmp/al'],
    ['--stderr', '/tmp/al'],
    ['--etag-save', '/tmp/al'],
    ['--hsts', '/tmp/al'],
    ['--alt-svc', '/tmp/al'],
    ['--libcurl', '/tmp/al'],
    ['-K', '/tmp/al-rc'],
    ['--config', '/tmp/al-rc'],
  ]) {
    const warns = ['-K', '--config'].includes(option[0] ?? '');
    test(`AL-2 curl ${option.join(' ')} ${warns ? 'runs with a warning' : 'needs mutating = true'}`, async () => {
      const outcome = await drive(['curl', '-s', ...option, 'file:///etc/hostname']);
      expectVerdict(outcome, warns);
    });
  }

  for (const argv of [
    ['curl', '-s', 'file:///etc/hostname'],
    ['curl', '-sS', '-H', 'Accept: x', 'https://example.org/'],
  ]) {
    test(`control runs: ${argv.join(' ')}`, async () => {
      const outcome = await drive(argv);
      expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'OK', runs: 1 });
    });
  }
});
