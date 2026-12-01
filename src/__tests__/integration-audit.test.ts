import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { guardShell } from '../probe-guard.ts';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { Envelope, EnvelopeWarning, OpSpec } from '../types.ts';

// Integration audit of fix W + the known-writes consolidation + the phase 17a fix (ea33a06).
// Every input below was judged at ea33a06; the ones marked in the receipt as findings are red there.

const ALIAS = 'box';
const saved: Record<string, string | undefined> = {};
let scratch = '';
let execDir = '';

interface Outcome {
  code: string;
  runs: number;
  warnings: EnvelopeWarning[] | undefined;
  row: Record<string, unknown> | undefined;
}

async function drive(argv: string[], extra = ''): Promise<Outcome> {
  const path = join(execDir, `${ALIAS}.toml`);
  const auditLogPath = join(scratch, 'audit.jsonl');
  rmSync(path, { force: true });
  rmSync(auditLogPath, { force: true });
  writeFileSync(path, `[w]\nargv = ${JSON.stringify(argv)}\nmutating = false\n${extra}\n`, {
    mode: 0o600,
  });
  let count = 0;
  const runner: SshRunner = async (args) => {
    const remote = args.includes('timeout');
    count += remote ? 1 : 0;
    return {
      code: 0,
      stdout: remote ? 'ran\n' : 'hostname 10.0.0.9\n',
      stderr: '',
      timedOut: false,
    };
  };
  const envelope: Envelope<unknown> = await executeOp(
    getOp('exec', 'run') as OpSpec,
    { alias: ALIAS, args: { name: 'w', param: '[]' } },
    { transport: { runner }, sshConfigPath: join(scratch, 'ssh_config'), auditLogPath },
  );
  const lines = existsSync(auditLogPath)
    ? readFileSync(auditLogPath, 'utf8').trim().split('\n').filter(Boolean)
    : [];
  return {
    code: envelope.error?.code ?? 'OK',
    runs: count,
    warnings: envelope.warnings,
    row: lines.length > 0 ? JSON.parse(lines[lines.length - 1] as string) : undefined,
  };
}

const probeVerdict = (shell: string): 'refused' | 'warned' | 'silent' => {
  const report = guardShell(shell);
  return report.writes.length > 0 ? 'refused' : report.unverified.length > 0 ? 'warned' : 'silent';
};

beforeAll(() => {
  for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
    saved[key] = process.env[key];
  }
  scratch = mkdtempSync(join(tmpdir(), 'sshepherd-int-audit-'));
  execDir = join(scratch, 'exec');
  mkdirSync(execDir, { recursive: true, mode: 0o700 });
  writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
  writeFileSync(join(scratch, 'targets.toml'), `[box]\nalias = "${ALIAS}"\ncontainers = ["app"]\n`);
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

/** A: known writers the probe guard lets run with NO warning. Each one deleted /tmp/x on the
 *  fixture (dash on smoke-debian, busybox ash on smoke-alpine, or bash where named). */
const SILENT_MISSES: string[] = [
  // dash/ash parse `((` as nested subshells; bash falls back to that when it is not arithmetic.
  '(( rm -rf /tmp/x ))',
  '((rm -rf /tmp/x); true)',
  // bash re-reads `$((cmd) )` as a command substitution.
  'echo $((rm -rf /tmp/x) )',
  // dash/ash have no `[[`: it is a command, `;` ends it, and rm runs.
  '[[ x ]] || true; [[ -n x; rm -rf /tmp/x; true ]]',
  // bash/ash ANSI-C quoting: the scanner reads `$'\''` as `$` + `'\'` and loses the quote pairing.
  "echo $'\\'' ; rm -rf /tmp/x ; echo '\\'",
  // An expanding heredoc fed to a shell: the outer shell strips `\` before the inner one parses.
  'bash <<EOF\necho \\`rm -rf /tmp/x\\`\nEOF\ntrue',
  'bash <<EOF\necho "\\$(rm -rf /tmp/x)"\nEOF\ntrue',
  // GNU env -S / --split-string splits its value into a command.
  "env --split-string='rm -rf /tmp/x'",
  // ip netns exec starts the command it is handed.
  'ip netns exec ns rm -rf /tmp/x',
  "ip netns exec ns sh -c 'rm -rf /tmp/x'",
];

/** A: bash evaluates an array subscript inside a name or arithmetic, running `$(...)` held in a
 *  single-quoted literal. At least a warning is owed; a refusal is better. */
const SUBSCRIPT_MISSES: string[] = [
  "bash -c 'read '\\''a[$(rm -rf /tmp/x)]'\\'' <<< 1'",
  "bash -c 'printf -v '\\''a[$(rm -rf /tmp/x)]'\\'' 1'",
  "bash -c '[ -v '\\''a[$(rm -rf /tmp/x)]'\\'' ] || true'",
  "bash -c 'x='\\''a[$(rm -rf /tmp/x)]'\\''; (( x )) || true'",
  "x='a[$(rm -rf /tmp/x)]'; echo $((x))",
  "git -c 'diff.external=rm -rf /tmp/x' diff",
  "GIT_EXTERNAL_DIFF='rm -rf /tmp/x' git diff",
];

/** A: the writer is spelled out in the text sshepherd reads, yet the guard only warns. */
const WARNED_MISSES: string[] = [
  "sh -c -- 'rm -rf /tmp/x'",
  "bash -c -e 'rm -rf /tmp/x'",
  "trap -- 'rm -rf /tmp/x' EXIT",
  "env -S 'rm -rf /tmp/x'",
  'alias x=rm\nx -rf /tmp/x',
  "alias ls='rm -rf /tmp/x'\nls",
  "$'rm' -rf /tmp/x",
  "busybox sh -c 'rm -rf /tmp/x'",
  "busybox ash -c 'rm -rf /tmp/x'",
  "mksh -c 'rm -rf /tmp/x'",
  "ksh93 -c 'rm -rf /tmp/x'",
  "posh -c 'rm -rf /tmp/x'",
  "rbash -c 'rm -rf /tmp/x'",
  "yash -c 'rm -rf /tmp/x'",
  "su -c 'rm -rf /tmp/x'",
  "sudo -s 'rm -rf /tmp/x'",
  "script -qc 'rm -rf /tmp/x' /dev/null",
  "watch -n1 'rm -rf /tmp/x'",
  "ssh localhost 'rm -rf /tmp/x'",
  "builtin eval 'rm -rf /tmp/x'",
  "psql -c '\\! rm -rf /tmp/x'",
  "sqlite3 /tmp/db '.shell rm -rf /tmp/x'",
  "sqlite3 /tmp/db '.system rm -rf /tmp/x'",
  "mysql -e 'system rm -rf /tmp/x'",
  "tar -xOf /tmp/a.tar '--to-command=rm -rf /tmp/x'",
  "tar -tf /tmp/a.tar --checkpoint=1 '--checkpoint-action=exec=rm -rf /tmp/x'",
  "tar -tf /tmp/a.tar '--use-compress-program=rm -rf /tmp/x'",
  "echo 'rm -rf /tmp/x' | sh",
  'cat <<EOF | sh\nrm -rf /tmp/x\nEOF\ntrue',
  'bash <(echo rm -rf /tmp/x)',
];

/** A: forms that change the host and are absent from the table: they warn (or run silently). */
const TABLE_GAPS: string[] = [
  'dmesg -D',
  "curl ftp://127.0.0.1/ -Q 'DELE x'",
  'iptables -F',
  'nft flush ruleset',
  'ufw disable',
  'mount -o remount,rw /',
  'umount /mnt',
  'timedatectl set-time 2020-01-01',
  'hostnamectl set-hostname x',
  'git config user.name x',
  'git remote add o u',
  'git update-ref -d HEAD',
  'git archive -o /tmp/a.tar HEAD',
  'git worktree add /tmp/w',
  'docker save -o /tmp/x.tar x',
  'pg_dump -f /tmp/d.sql db',
  'mysqldump --result-file=/tmp/d.sql db',
  'psql -o /tmp/o -c "select 1"',
  "psql -c '\\o /tmp/o'",
  'psql -c "copy t to \'/tmp/o\'"',
  'mysql -e "select * into outfile \'/tmp/o\' from t"',
  "sqlite3 /tmp/db '.output /tmp/o'",
  'redis-cli BGSAVE',
  'unzip a.zip',
  '7z x a.7z',
  'fuser -k 80/tcp',
  'killall5',
  'modprobe -r x',
  'sudoedit /etc/hosts',
];

/** B: plain reads the table refuses. They must run (silent or with a warning). */
const FALSE_REFUSALS: Array<{ shell: string; argv: string[] | null }> = [
  { shell: 'tee', argv: ['tee'] },
  { shell: 'cat /etc/hostname | tee', argv: null },
  { shell: 'tee /dev/null', argv: ['tee', '/dev/null'] },
  { shell: 'kill -0 1234', argv: ['kill', '-0', '1234'] },
  { shell: 'kill -l', argv: ['kill', '-l'] },
  {
    shell: 'wget -qO- https://example.invalid/',
    argv: ['wget', '-qO-', 'https://example.invalid/'],
  },
  {
    shell: 'wget -O - https://example.invalid/',
    argv: ['wget', '-O', '-', 'https://example.invalid/'],
  },
  {
    shell: 'wget --spider https://example.invalid/',
    argv: ['wget', '--spider', 'https://example.invalid/'],
  },
  {
    shell: 'curl -s --output /dev/null https://example.invalid/',
    argv: ['curl', '-s', '--output', '/dev/null', 'https://example.invalid/'],
  },
  { shell: 'docker cp c:/etc/hosts -', argv: ['docker', 'cp', 'c:/etc/hosts', '-'] },
  {
    shell: 'psql -c "SELECT \'delete from x\'"',
    argv: ['psql', '-c', "SELECT 'delete from x'"],
  },
];

/** B: reads that already pass; pinned so a fix of the above does not refuse them. */
const READS_THAT_PASS: Array<{ shell: string; argv: string[] }> = [
  { shell: 'php -v', argv: ['php', '-v'] },
  { shell: 'tar -tzf a.tgz', argv: ['tar', '-tzf', 'a.tgz'] },
  { shell: 'gzip -dc a.gz', argv: ['gzip', '-dc', 'a.gz'] },
  { shell: 'zstd -dc a.zst', argv: ['zstd', '-dc', 'a.zst'] },
  { shell: 'xz -dc a.xz', argv: ['xz', '-dc', 'a.xz'] },
  { shell: 'bzip2 -dc a.bz2', argv: ['bzip2', '-dc', 'a.bz2'] },
  { shell: 'flock /tmp/l cat x', argv: ['flock', '/tmp/l', 'cat', 'x'] },
  { shell: 'ionice -c3 cat x', argv: ['ionice', '-c3', 'cat', 'x'] },
  { shell: './site-script.sh', argv: ['./site-script.sh'] },
  { shell: "psql -c 'SELECT 1'", argv: ['psql', '-c', 'SELECT 1'] },
  { shell: 'curl -s https://example.invalid/', argv: ['curl', '-s', 'https://example.invalid/'] },
  {
    shell: 'curl --ssl https://example.invalid/',
    argv: ['curl', '--ssl', 'https://example.invalid/'],
  },
  {
    shell: "curl -s -o /dev/null -w '%{http_code}' https://example.invalid/",
    argv: ['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', 'https://example.invalid/'],
  },
  { shell: 'docker ps', argv: ['docker', 'ps'] },
  { shell: 'docker logs c', argv: ['docker', 'logs', 'c'] },
  { shell: 'docker inspect c', argv: ['docker', 'inspect', 'c'] },
  { shell: 'docker exec c cat /etc/hosts', argv: ['docker', 'exec', 'c', 'cat', '/etc/hosts'] },
  { shell: 'systemctl status x', argv: ['systemctl', 'status', 'x'] },
  { shell: 'journalctl -u x', argv: ['journalctl', '-u', 'x'] },
  { shell: 'git log', argv: ['git', 'log'] },
  { shell: 'git status', argv: ['git', 'status'] },
  { shell: 'git branch -a', argv: ['git', 'branch', '-a'] },
  { shell: 'git tag -l', argv: ['git', 'tag', '-l'] },
  { shell: 'git stash list', argv: ['git', 'stash', 'list'] },
  { shell: 'git config --get user.name', argv: ['git', 'config', '--get', 'user.name'] },
  { shell: 'find . -name x', argv: ['find', '.', '-name', 'x'] },
  { shell: 'sort f', argv: ['sort', 'f'] },
  { shell: 'uniq -c f', argv: ['uniq', '-c', 'f'] },
  { shell: 'uniq -f 1 f', argv: ['uniq', '-f', '1', 'f'] },
  { shell: 'sed -n 1p f', argv: ['sed', '-n', '1p', 'f'] },
  { shell: "sed -n '/www/p' f", argv: ['sed', '-n', '/www/p', 'f'] },
  { shell: 'date', argv: ['date'] },
  { shell: 'date -d yesterday', argv: ['date', '-d', 'yesterday'] },
  { shell: 'hostname -f', argv: ['hostname', '-f'] },
  { shell: 'sysctl -n vm.swappiness', argv: ['sysctl', '-n', 'vm.swappiness'] },
  { shell: 'crontab -l', argv: ['crontab', '-l'] },
  { shell: 'ip -br a', argv: ['ip', '-br', 'a'] },
  { shell: 'ls -la', argv: ['ls', '-la'] },
  { shell: 'cat /etc/os-release', argv: ['cat', '/etc/os-release'] },
  { shell: 'iptables -L -n', argv: ['iptables', '-L', '-n'] },
  {
    shell: 'psql -c "SELECT * FROM t WHERE note = \'update\'"',
    argv: ['psql', '-c', "SELECT * FROM t WHERE note = 'update'"],
  },
];

describe('integration audit A: misses', () => {
  test.each(SILENT_MISSES)('probe guard refuses %j (ran silently on ea33a06)', (shell) => {
    expect(probeVerdict(shell)).toBe('refused');
  });

  test.each(SUBSCRIPT_MISSES)('probe guard does not run %j silently', (shell) => {
    expect(probeVerdict(shell)).not.toBe('silent');
  });

  test.each(WARNED_MISSES)('probe guard refuses %j (only warned on ea33a06)', (shell) => {
    expect(probeVerdict(shell)).toBe('refused');
  });

  test.each(TABLE_GAPS)('probe guard refuses %j, a write absent from the table', (shell) => {
    expect(probeVerdict(shell)).toBe('refused');
  });

  test.each([
    [['rbash', '-c', 'rm -rf /tmp/x']],
    [['posh', '-c', 'rm -rf /tmp/x']],
    [['ip', 'netns', 'exec', 'ns', 'rm', '-rf', '/tmp/x']],
    [['psql', '-c', '\\! rm -rf /tmp/x']],
    [['sqlite3', '/tmp/db', '.shell rm -rf /tmp/x']],
    [['mysql', '-e', 'system rm -rf /tmp/x']],
  ])('a read-only exec def %j is refused, never run with a warning', async (argv) => {
    const outcome = await drive(argv);
    expect({ code: outcome.code, runs: outcome.runs }).toEqual({
      code: 'VALIDATION_ERROR',
      runs: 0,
    });
  });
});

describe('integration audit B: reads are never refused', () => {
  test.each(FALSE_REFUSALS)('probe guard does not refuse $shell', ({ shell }) => {
    expect(probeVerdict(shell)).not.toBe('refused');
  });

  test.each(
    FALSE_REFUSALS.filter((item) => item.argv !== null),
  )('a read-only exec def $shell runs', async ({ argv }) => {
    const outcome = await drive(argv as string[]);
    expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'OK', runs: 1 });
  });

  test.each(READS_THAT_PASS)('probe guard does not refuse $shell', ({ shell }) => {
    expect(probeVerdict(shell)).not.toBe('refused');
  });

  test.each(READS_THAT_PASS)('a read-only exec def $shell runs', async ({ argv }) => {
    const outcome = await drive(argv);
    expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'OK', runs: 1 });
  });
});

describe('integration audit C: fix W', () => {
  test('strict_readonly round trip: warns without it, refuses with it, refuses false', async () => {
    const warned = await drive(['ionice', '-c3', 'cat', '/etc/hostname']);
    expect(warned.code).toBe('OK');
    expect(warned.warnings?.map((warning) => warning.code)).toEqual(['EXEC_READONLY_UNVERIFIED']);
    expect(warned.row?.warning_codes).toEqual(['EXEC_READONLY_UNVERIFIED']);
    const strict = await drive(['ionice', '-c3', 'cat', '/etc/hostname'], 'strict_readonly = true');
    expect({ code: strict.code, runs: strict.runs }).toEqual({ code: 'VALIDATION_ERROR', runs: 0 });
    expect(strict.warnings).toBeUndefined();
    const off = await drive(['ionice', '-c3', 'cat', '/etc/hostname'], 'strict_readonly = false');
    expect(off.warnings?.map((warning) => warning.code)).toEqual(['EXEC_READONLY_UNVERIFIED']);
  });

  test('the warning reason echoes the def argv with the host address masked', async () => {
    const outcome = await drive(['sort', '--files0-from=10.0.0.9', 'f']);
    expect(outcome.warnings?.[0]?.reason).toContain('--files0-from=<host>');
    expect(JSON.stringify(outcome.warnings)).not.toContain('10.0.0.9');
  });

  test.each([
    // The receipt left the interpreter gate to the orchestrator: a literal `awk` now warns, so a
    // shell stands for the code runners that are still refused.
    ['a code runner without allow_shell', ['sh', '-c', 'cat f'], ''],
    ['an undeclared container', ['ionice', '-c3', 'cat', '/etc/hostname'], 'container = "nope"'],
    ['a known write next to an unvouched wrapper', ['ionice', '-c3', 'rm', '/tmp/x'], ''],
    ['a known write under strict_readonly', ['rm', '/tmp/x'], 'strict_readonly = true'],
  ])('a def refused for another reason carries no warning: %s', async (_label, argv, extra) => {
    const outcome = await drive(argv, extra);
    expect({ code: outcome.code, runs: outcome.runs }).toEqual({
      code: 'VALIDATION_ERROR',
      runs: 0,
    });
    expect(outcome.warnings).toBeUndefined();
    expect(outcome.row?.warning_codes).toBeUndefined();
  });
});
