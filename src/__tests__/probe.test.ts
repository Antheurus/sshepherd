import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildProbeOpContext } from '../ops/probe.ts';
import { guardShell } from '../probe-guard.ts';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { OpSpec } from '../types.ts';

const ALIAS = 'web-01';
let scratch = '';
let saved: string | undefined;

beforeAll(() => {
  scratch = mkdtempSync(join(tmpdir(), 'sshepherd-probe-'));
  saved = process.env.SSHEPHERD_PROBES_DIR;
  process.env.SSHEPHERD_PROBES_DIR = scratch;
  writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
});

afterAll(() => {
  if (saved === undefined) {
    delete process.env.SSHEPHERD_PROBES_DIR;
  } else {
    process.env.SSHEPHERD_PROBES_DIR = saved;
  }
  rmSync(scratch, { recursive: true, force: true });
});

function writeProbe(name: string, steps: string, header = `alias = "${ALIAS}"`): void {
  writeFileSync(
    join(scratch, `${name}.toml`),
    `name = "${name}"\n${header}\nworkdir = "/opt/myapp"\ndescription = "probe"\n${steps}`,
  );
}

const shellStep = (run: string, extra = ''): string =>
  `[[step]]\nname = "look"\nkind = "shell"\nrun = '''${run}'''\n${extra}`;

async function runProbe(name: string, args: Record<string, string> = {}) {
  const sshCalls: string[][] = [];
  const runner: SshRunner = async (argv) => {
    if (argv[0] === '-G') {
      return { code: 0, stdout: 'hostname 10.0.0.9\n', stderr: '', timedOut: false };
    }
    if (argv.some((item) => item.includes('/opt/myapp'))) {
      sshCalls.push(argv);
    }
    return { code: 0, stdout: 'ok-output\n', stderr: '', timedOut: false };
  };
  const auditLogPath = join(scratch, `audit-${name}.jsonl`);
  const envelope = await executeOp(
    getOp('probe', 'run') as OpSpec,
    buildProbeOpContext(name, args),
    { transport: { runner }, sshConfigPath: join(scratch, 'ssh_config'), auditLogPath },
  );
  return { envelope, sshCalls, auditLogPath };
}

describe('read-only guard', () => {
  const WRITES = [
    'rm -rf /tmp/x',
    '/bin/rm -rf /tmp/x',
    'df -h; rm -f a',
    'ls && mv a b',
    'cat a | tee b',
    'echo hi > /tmp/out',
    'echo hi >>log',
    'grep x f 2>errors.txt',
    'sudo -u www-data touch f',
    'FOO=1 timeout 5 cp a b',
    'echo $(rm x)',
    'echo "`rm x`"',
    '(cd /opt/myapp; rm x)',
    'if true; then rm x; fi',
    'for f in a b; do rm "$f"; done',
    'case "$x" in a) rm y ;; esac',
    'bash -lc "rm -rf /tmp/x"',
    "sh <<'EOF'\nrm x\nEOF",
    'docker exec myapp rm -rf /tmp/x',
    'docker exec -u root myapp sh -c "echo a > /etc/f"',
    'docker compose exec -T app php artisan migrate --force',
    'docker restart myapp',
    'docker compose up -d',
    'docker system prune -f',
    'systemctl restart nginx',
    'sudo systemctl stop nginx',
    'git -C /opt/myapp push origin main',
    'git pull',
    "sed -i 's/a/b/' f",
    "find /tmp -name '*.log' -delete",
    'find . -exec rm {} +',
    'sort -o out in',
    'curl -X DELETE http://127.0.0.1/x',
    'curl -sd a=1 http://127.0.0.1/x',
    'curl -o page.html http://127.0.0.1/',
    'psql -U app -c "DELETE FROM users"',
    "psql <<'SQL'\nUPDATE users SET a = 1;\nSQL",
    'xargs rm < list',
    "trap 'rm -f /tmp/x' EXIT; df -h",
    'kill 123',
    'apt-get install -y jq',
  ];
  test.each(WRITES)('known writer: %s', (script) => {
    expect(guardShell(script).writes.length).toBeGreaterThan(0);
  });

  const READS = [
    'df -h',
    'free -m && uptime',
    'docker ps --format "{{.Names}}" | head -5',
    'docker compose logs --tail 20 app 2>&1 | grep -c error',
    'docker exec myapp cat /etc/hostname',
    'systemctl status nginx --no-pager',
    'git -C /opt/myapp log -1 --format=%H',
    'curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1/health',
    'ls /opt 2>/dev/null >/dev/null',
    'echo "rm -rf / is only text"',
    "grep -F 'a > b' file # rm x in a comment",
    'if [[ -n $a ]]; then echo $((1 > 0)); fi',
    'case "$1" in rm|mv) echo no ;; *) echo yes ;; esac',
    "cat <<'EOF'\nrm -rf /\nEOF",
    'command -v rm',
    'set -euo pipefail; umask 077; df -h',
    "sed -n '1,20p' file",
    'find /var/log -type f -mtime -1',
    'uniq --skip-fields 1 file',
    'uniq -cf 2 file',
    'curl --ssl --cookie session=abc http://127.0.0.1/',
    'curl -s -- -not-an-option',
    'journalctl --cursor s=1',
  ];
  // dash has no `[[`: there `>` creates a file, so bash's comparison is warned, never silent.
  test.each([
    'if [[ $a > b ]]; then echo x; fi',
    '(( 2 > 1 )) || true',
  ])('warned, not refused: %s', (script) => {
    const report = guardShell(script);
    expect(report.writes).toEqual([]);
    expect(report.unverified).toContain('> that sh reads as a redirect and bash as a comparison');
  });

  test.each(READS)('vouched read: %s', (script) => {
    expect(guardShell(script)).toEqual({ writes: [], unverified: [] });
  });

  const UNVERIFIED = [
    'php -v',
    'node check.js',
    './status.sh',
    '$TOOL --version',
    'tar -tf backup.tar',
    'psql -c "SELECT 1"',
    'docker exec myapp my-health-tool',
    'echo "unterminated',
  ];
  test.each(UNVERIFIED)('unverified, not refused: %s', (script) => {
    const report = guardShell(script);
    expect(report.writes).toEqual([]);
    expect(report.unverified.length).toBeGreaterThan(0);
  });
});

describe('probe run', () => {
  test('rm -rf /tmp/x is PROBE_NOT_READ_ONLY with no ssh call', async () => {
    writeProbe('myapp-bad', shellStep('rm -rf /tmp/x'));
    const { envelope, sshCalls } = await runProbe('myapp-bad');
    expect(envelope.error?.code).toBe('PROBE_NOT_READ_ONLY');
    expect(envelope.error?.message).toContain("step 'look' runs rm");
    expect(sshCalls).toEqual([]);
    expect(envelope.warnings).toBeUndefined();
  });

  test('a read-only probe runs without --yes, with no warning, and writes one audit row', async () => {
    writeProbe('myapp-disk', shellStep('df -h'));
    const { envelope, sshCalls, auditLogPath } = await runProbe('myapp-disk');
    expect(envelope.error).toBeNull();
    expect(envelope.data).toEqual({ probe: 'myapp-disk', output: 'ok-output' });
    expect(envelope.warnings).toBeUndefined();
    expect(sshCalls).toHaveLength(1);
    const row = JSON.parse(readFileSync(auditLogPath, 'utf8').trim()) as Record<string, unknown>;
    expect(row.command).toBe('probe run');
    expect(row.probe).toBe('myapp-disk');
  });

  test('an unvouched command runs and warns PROBE_READONLY_UNVERIFIED', async () => {
    writeProbe('myapp-php', shellStep('php -v'));
    const { envelope, sshCalls } = await runProbe('myapp-php');
    expect(envelope.ok).toBe(true);
    expect(sshCalls).toHaveLength(1);
    expect(envelope.warnings?.map(({ code, step, reason }) => ({ code, step, reason }))).toEqual([
      { code: 'PROBE_READONLY_UNVERIFIED', step: 'look', reason: 'php' },
    ]);
  });

  test.each([
    ['the command ran and failed', 3, 'COMMAND_FAILED' as const, 1],
    ['ssh never ran it', 255, 'SSH_TRANSPORT_ERROR' as const, 0],
  ])('warnings ride on a run only when %s', async (_label, code, errorCode, count) => {
    writeProbe('myapp-fail', shellStep('php -v'));
    const runner: SshRunner = async (argv) => ({
      code: argv.some((item) => item.includes('/opt/myapp')) ? code : 0,
      stdout: argv[0] === '-G' ? 'hostname 10.0.0.9\n' : '',
      stderr: '',
      timedOut: false,
    });
    const envelope = await executeOp(
      getOp('probe', 'run') as OpSpec,
      buildProbeOpContext('myapp-fail', {}),
      {
        transport: { runner },
        sshConfigPath: join(scratch, 'ssh_config'),
        auditLogPath: join(scratch, 'audit-fail.jsonl'),
      },
    );
    expect(envelope.error?.code).toBe(errorCode);
    expect(envelope.warnings?.length ?? 0).toBe(count);
  });

  test('a shell step declared mutates = true is refused', async () => {
    writeProbe('myapp-declared', shellStep('df -h', 'mutates = true\n'));
    const { envelope, sshCalls } = await runProbe('myapp-declared');
    expect(envelope.error?.code).toBe('PROBE_NOT_READ_ONLY');
    expect(sshCalls).toEqual([]);
  });

  test.each([
    ['compose', 'kind = "compose"\nrun = "up -d"'],
    ['recreate', 'kind = "recreate"\nservices = ["app"]'],
  ])('a %s step that changes the host is refused', async (kind, body) => {
    const name = `myapp-${kind}`;
    writeProbe(name, `[[step]]\nname = "s"\n${body}\n`, `format = 2\nalias = "${ALIAS}"`);
    const { envelope, sshCalls } = await runProbe(name);
    expect(envelope.error?.code).toBe('PROBE_NOT_READ_ONLY');
    expect(sshCalls).toEqual([]);
  });

  test('a param that becomes a writing verb is judged after substitution', async () => {
    writeProbe(
      'myapp-unit',
      '[params.verb]\ntype = "enum"\nvalues = ["status", "restart"]\n' +
        shellStep(`systemctl \${verb} nginx`),
      `format = 2\nalias = "${ALIAS}"`,
    );
    const read = await runProbe('myapp-unit', { param: JSON.stringify(['verb=status']) });
    expect(read.envelope.error).toBeNull();
    const write = await runProbe('myapp-unit', { param: JSON.stringify(['verb=restart']) });
    expect(write.envelope.error?.code).toBe('PROBE_NOT_READ_ONLY');
    expect(write.sshCalls).toEqual([]);
  });

  test('a reason names the program, never an argument value', () => {
    expect(guardShell('bun -e "console.log(1)"').unverified).toEqual(['bun']);
    expect(guardShell('git "a b c"').unverified).toEqual(['git']);
  });

  test('a broken probe file is reported as a probe, not a recipe', () => {
    writeFileSync(join(scratch, 'myapp-broken.toml'), 'alias = "web-01\n');
    expect(() => buildProbeOpContext('myapp-broken', {})).toThrow(
      "probe 'myapp-broken' is not valid",
    );
  });

  test('an unknown probe names its neighbours; a path is never a probe name', () => {
    writeProbe('myapp-disk', shellStep('df -h'));
    expect(() => buildProbeOpContext('myapp-dsk', {})).toThrow("probe 'myapp-dsk' not found");
    expect(() => buildProbeOpContext('../myapp-disk', {})).toThrow('not found');
  });
});
