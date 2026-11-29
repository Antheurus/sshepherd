import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const PROJECT = process.env.SSHEPHERD_SMOKE_PROJECT ?? 'sshepherd-smoke-a14b';
const FIXTURE_STATE = `/tmp/${PROJECT}`;
const DEBIAN = `${PROJECT}-fixture-sshd-debian`;
const BIN = join(import.meta.dir, '..', '..', 'dist', 'sshepherd');
const SITE = join(import.meta.dir, 'fixtures', 'site');

function containerUp(): boolean {
  const proc = Bun.spawnSync(['docker', 'inspect', '-f', '{{.State.Running}}', DEBIAN], {
    stdout: 'pipe',
    stderr: 'pipe',
  });
  return proc.exitCode === 0 && proc.stdout.toString().trim() === 'true';
}

const FIXTURE_UP =
  existsSync(join(FIXTURE_STATE, 'ssh_config')) && existsSync(BIN) && containerUp();

let scratch = '';
let env: Record<string, string> = {};

function onHost(script: string): string {
  const proc = Bun.spawnSync(['docker', 'exec', DEBIAN, 'sh', '-c', `umask 022\n${script}`], {
    stdout: 'pipe',
    stderr: 'pipe',
  });
  return proc.stdout.toString();
}

interface Envelope {
  ok: boolean;
  data: Record<string, unknown> | null;
  error: { code: string; message: string } | null;
}

function cli(...args: string[]): Envelope {
  const proc = Bun.spawnSync([BIN, ...args], { env, stdout: 'pipe', stderr: 'pipe' });
  return JSON.parse(proc.stdout.toString()) as Envelope;
}

function tree(name: string, files: Record<string, string>): string {
  const root = join(scratch, name);
  rmSync(root, { recursive: true, force: true });
  for (const [rel, body] of Object.entries(files)) {
    const path = join(root, rel);
    mkdirSync(join(path, '..'), { recursive: true });
    writeFileSync(path, body);
  }
  return root;
}

describe.skipIf(!FIXTURE_UP)('audit 14b: files sync and git pull on the smoke fixture', () => {
  beforeAll(() => {
    scratch = mkdtempSync('/tmp/a14bt-');
    const allowlist = `[smoke-debian]\npaths = ["/opt/a14bt", "/opt/a14bt/repo"]\n`;
    writeFileSync(join(scratch, 'files-allowlist.toml'), allowlist);
    for (const dir of ['state', 'tunnels', 'run']) {
      mkdirSync(join(scratch, dir), { mode: 0o700 });
    }
    env = {
      PATH: process.env.PATH ?? '/usr/bin:/bin',
      HOME: process.env.HOME ?? scratch,
      SSHEPHERD_SSH_CONFIG_PATH: join(FIXTURE_STATE, 'ssh_config'),
      SSHEPHERD_STATE_DIR: join(scratch, 'state'),
      SSHEPHERD_TUNNEL_STATE_DIR: join(scratch, 'tunnels'),
      SSHEPHERD_AUDIT_PATH: join(scratch, 'audit.jsonl'),
      SSHEPHERD_FILES_ALLOWLIST_PATH: join(scratch, 'files-allowlist.toml'),
      SSHEPHERD_TARGETS_PATH: join(scratch, 'targets.toml'),
      SSHEPHERD_REVEAL_ALLOWLIST_PATH: join(scratch, 'reveal-allowlist.toml'),
      XDG_RUNTIME_DIR: join(scratch, 'run'),
      SSHEPHERD_PROFILE: 'deploy',
    };
    onHost(
      [
        'rm -rf /opt/a14bt /opt/a14bt-up.git /tmp/a14bt-pwned',
        'mkdir -p /opt/a14bt',
        'git config --global user.email a@example.invalid; git config --global user.name a14b',
        'git init -q --bare /opt/a14bt-up.git',
        'w=$(mktemp -d); git clone -q /opt/a14bt-up.git "$w/c" 2>/dev/null',
        'echo base > "$w/c/base.txt"; git -C "$w/c" add .; git -C "$w/c" commit -qm base; git -C "$w/c" push -q origin HEAD:main',
        'git clone -q /opt/a14bt-up.git /opt/a14bt/repo',
        'echo next > "$w/c/next.txt"; git -C "$w/c" add .; git -C "$w/c" commit -qm next; git -C "$w/c" push -q origin HEAD:main',
        'rm -rf "$w"',
      ].join('\n'),
    );
  });

  afterAll(() => {
    onHost('rm -rf /opt/a14bt /opt/a14bt-up.git /tmp/a14bt-pwned');
    rmSync(scratch, { recursive: true, force: true });
  });

  test('F1: updating the last file of the manifest overwrites it and verifies', () => {
    const first = cli('files', 'sync', 'smoke-debian', SITE, '/opt/a14bt/site', '--yes');
    expect(first.ok).toBe(true);
    const edited = join(scratch, 'site-edited');
    Bun.spawnSync(['cp', '-R', SITE, edited]);
    writeFileSync(join(edited, 'js/app.js'), 'console.log("changed");\n');
    const second = cli('files', 'sync', 'smoke-debian', edited, '/opt/a14bt/site', '--yes');
    expect(second.error).toBeNull();
    expect(second.data?.overwritten_paths).toEqual(['js/app.js']);
    expect(second.data?.verified).toBe(true);
  });

  test('F3: 2,500 one-byte files stage without overflowing one command line', () => {
    const files: Record<string, string> = {};
    for (let index = 0; index < 2_500; index += 1) {
      files[`f${String(index).padStart(5, '0')}`] = 'x';
    }
    const envelope = cli(
      'files',
      'sync',
      'smoke-debian',
      tree('tiny', files),
      '/opt/a14bt/tiny',
      '--yes',
    );
    expect(envelope.error).toBeNull();
    expect(envelope.data?.added).toBe(2_500);
  }, 600_000);

  test('F4: a 0600 source file does not land group- or world-readable', () => {
    const root = tree('private', { 'secret.conf': 'k=v\n', 'z.txt': 'z\n' });
    chmodSync(join(root, 'secret.conf'), 0o600);
    const envelope = cli('files', 'sync', 'smoke-debian', root, '/opt/a14bt/private', '--yes');
    expect(envelope.ok).toBe(true);
    expect(onHost('stat -c %a /opt/a14bt/private/secret.conf').trim()).toBe('600');
  });

  test('F6a: files sync refuses to write into a .git directory', () => {
    const root = tree('dotgit', {
      '.git/config': '[remote "origin"]\n\tuploadpack = touch /tmp/a14bt-pwned; git-upload-pack\n',
      'zz.txt': 'z\n',
    });
    const envelope = cli('files', 'sync', 'smoke-debian', root, '/opt/a14bt/repo', '--dry-run');
    expect(envelope.ok).toBe(false);
  });

  test('F6b: git pull runs no command named by the repository config', () => {
    onHost(
      "git -C /opt/a14bt/repo config remote.origin.uploadpack 'touch /tmp/a14bt-pwned; git-upload-pack'",
    );
    cli('git', 'pull', 'smoke-debian', '/opt/a14bt/repo', '--yes');
    expect(onHost('ls /tmp/a14bt-pwned 2>/dev/null').trim()).toBe('');
  });
});
