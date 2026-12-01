import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { KNOWN_WRITE_FORMS } from '../known-writes.ts';
import { guardShell } from '../probe-guard.ts';
import { shq } from '../quote.ts';
import { executeOp, getOp } from '../registry.ts';
import type { SshRunner } from '../transport.ts';
import type { Envelope, OpSpec } from '../types.ts';

const ALIAS = 'box';

interface Example {
  argv: string[];
  /** The same command as shell text, when quoting the argv would change what it means. */
  shell?: string;
}

const run = (line: string): Example => ({ argv: line.split(' ') });
const runs = (...lines: string[]): Example[] => lines.map(run);
const each = (names: string): Record<string, Example[]> =>
  Object.fromEntries(names.split(' ').map((name) => [name, runs(`${name} x`)]));

/** At least one write per table entry, pinned here so an entry that goes missing is seen. */
const WRITES: Record<string, Example[]> = {
  ...each(
    'rm rmdir unlink mv cp ln link tee dd sponge truncate touch mkdir mknod mkfifo chmod chown chgrp install shred split csplit patch wget logrotate sudoedit',
  ),
  ...each('kill pkill killall killall5'),
  ...each(
    'reboot shutdown poweroff halt useradd userdel usermod groupadd groupdel passwd chpasswd mkfs mkswap swapon swapoff rsync scp umount',
  ),
  iptables: runs('iptables -F', 'iptables -A INPUT -j DROP'),
  ip6tables: runs('ip6tables --flush'),
  'iptables-restore': runs('iptables-restore rules'),
  'ip6tables-restore': runs('ip6tables-restore rules'),
  nft: runs('nft flush ruleset'),
  ufw: runs('ufw disable', 'ufw allow 80'),
  mount: runs('mount -o remount,rw /', 'mount /mnt'),
  timedatectl: runs('timedatectl set-time 2020-01-01'),
  hostnamectl: runs('hostnamectl set-hostname x'),
  fuser: runs('fuser -k 80/tcp'),
  modprobe: runs('modprobe -r x'),
  unzip: runs('unzip a.zip'),
  '7z': runs('7z x a.7z'),
  '7za': runs('7za a a.7z f'),
  '7zr': runs('7zr x a.7z'),
  pg_dump: runs('pg_dump -f /tmp/d.sql db'),
  pg_dumpall: runs('pg_dumpall --file=/tmp/d.sql'),
  mysqldump: runs('mysqldump --result-file=/tmp/d.sql db'),
  'mariadb-dump': runs('mariadb-dump -r /tmp/d.sql db'),
  dd: runs('dd of=/tmp/f'),
  '>': [{ argv: ['sh', '-c', 'echo a > /tmp/f'], shell: 'echo a > /tmp/f' }],
  sudo: runs('sudo -e /etc/hosts', 'sudo --edit /etc/hosts'),
  git: runs(
    'git push',
    'git -C /opt/myapp pull',
    'git branch -D old',
    'git tag v1',
    'git stash',
    'git log --output=/tmp/f',
    'git describe --dirty',
  ),
  docker: runs(
    'docker restart myapp',
    'docker compose up -d',
    'docker compose config -o /tmp/f',
    'docker system prune',
    'docker exec myapp rm /tmp/f',
    'docker cp a myapp:/a',
  ),
  'docker-compose': runs('docker-compose down'),
  systemctl: runs('systemctl restart nginx', 'systemctl --user stop myapp'),
  kubectl: runs('kubectl delete pod x'),
  ...Object.fromEntries(
    'apt apt-get dnf yum apk npm pnpm yarn bun pip pip3 composer'
      .split(' ')
      .map((name) => [name, runs(`${name} install jq`)]),
  ),
  pm2: runs('pm2 restart all'),
  supervisorctl: runs('supervisorctl restart all'),
  sed: [run('sed -i s/a/b/ /tmp/f'), run('sed --in-place s/a/b/ f'), run('sed -n w/tmp/o f')],
  perl: runs(
    'perl -i -pe s/a/b/ /tmp/f',
    'perl -pi -e s/a/b/ /tmp/f',
    'perl -pi.bak -e s/a/b/ f',
    'perl -0777pi -e s/a/b/ f',
    'perl -w -I lib -i -e s/a/b/ f',
    'perl -e s/a/b/ -i f',
  ),
  sort: runs('sort -o /tmp/o f', 'sort --output=/tmp/o f'),
  uniq: runs('uniq in out'),
  find: runs('find /tmp -delete', 'find . -fprint /tmp/o', 'find . -exec rm {} +'),
  curl: runs(
    'curl -o /tmp/f http://127.0.0.1/',
    'curl -sO http://127.0.0.1/a',
    'curl -X DELETE http://127.0.0.1/',
    'curl -sd a=1 http://127.0.0.1/',
    'curl --json {} http://127.0.0.1/',
    'curl --remote-name http://127.0.0.1/a',
  ),
  tar: runs('tar -xf a.tar', 'tar -cf a.tar dir', 'tar xzf a.tgz', 'tar --extract -f a.tar'),
  gzip: runs('gzip file', 'gzip -k file', 'gzip -d a.gz'),
  gunzip: runs('gunzip a.gz'),
  bzip2: runs('bzip2 file'),
  bunzip2: runs('bunzip2 a.bz2'),
  xz: runs('xz file', 'xz -d a.xz'),
  unxz: runs('unxz a.xz'),
  lzma: runs('lzma file'),
  unlzma: runs('unlzma a.lzma'),
  zstd: runs('zstd file', 'zstd -d -c -o out a.zst'),
  unzstd: runs('unzstd a.zst'),
  date: runs('date -s 2020-01-01', 'date 010100002030'),
  hostname: runs('hostname newname'),
  ss: runs('ss -K dst 10.0.0.1'),
  journalctl: runs('journalctl --rotate', 'journalctl --vacuum-size=1M'),
  dmesg: runs('dmesg -C'),
  sysctl: runs('sysctl -w vm.swappiness=10', 'sysctl -p'),
  ip: runs('ip addr add 10.9.9.9/32 dev lo'),
  crontab: runs('crontab -r', 'crontab /tmp/tab'),
  service: runs('service nginx restart'),
  nginx: runs('nginx -s reload'),
  'redis-cli': runs('redis-cli flushall'),
  php: runs('php artisan migrate --force'),
  ...Object.fromEntries(
    ['psql', 'mysql', 'mariadb', 'sqlite3'].map((client) => [
      client,
      [{ argv: [client, '-c', 'DELETE FROM users'] }],
    ]),
  ),
};

const VERB_WRITES: Example[] = Object.entries(KNOWN_WRITE_FORMS).flatMap(([program, form]) =>
  [...(form.verbs?.writes ?? [])].map((verb) => run(`${program} ${verb} x`)),
);

/** Calls nothing says write: they run, with a warning. */
const UNVOUCHED = runs(
  'php -v',
  'tar -tzf a.tgz',
  'gzip -dc a.gz',
  'zstd -dc a.zst',
  'xz -dc a.xz',
  'flock /tmp/l cat x',
  'ionice -c3 cat x',
  './site-script.sh',
).concat([{ argv: ['psql', '-c', 'SELECT 1'] }]);

const inShell = (interpreter: string, script: string): Example => ({
  argv: [interpreter, '-c', script],
  shell: script,
});

/** Known writes behind shell syntax: exec reaches each through `sh -c`, a probe reads it as is. */
const HIDDEN: Example[] = [
  inShell('sh', 'cat <<EOF\n$(rm -rf /tmp/x)\nEOF\necho done'),
  inShell('sh', 'cat <<EOF\n`rm -rf /tmp/x`\nEOF\necho done'),
  inShell('sh', "cat <<-EOF\n\t'$(rm -rf /tmp/x)'\n\tEOF"),
  inShell('sh', 'cat <<EOF\n$(( $(rm -rf /tmp/x) ))\nEOF'),
  inShell('sh', '(( $(rm -rf /tmp/x) )) || true'),
  inShell('sh', '(( `rm -rf /tmp/x` )) || true'),
  inShell('bash', '[[ `rm -rf /tmp/x` ]] || true'),
  inShell('bash', '[[ -n $(echo $(rm -rf /tmp/x)) ]]'),
  inShell('bash', '[[ "\'$(rm -rf /tmp/x)\'" ]]'),
  inShell('sh', 'echo $(( `rm -rf /tmp/x` ))'),
  inShell('bash', 'function f { rm -rf /tmp/x; }; f'),
  inShell('bash', 'function f\n{\n  rm -rf /tmp/x\n}\nf'),
  inShell('sh', 'f() { rm -rf /tmp/x; }; f'),
  run('git diff --output=/tmp/f'),
  run('git show --output=/tmp/f'),
];

/** Text that only looks like those writes: nothing here is a known write. */
const NOT_WRITES: string[] = [
  "cat <<'EOF'\n$(rm -rf /tmp/x)\nEOF",
  'cat <<\\EOF\n`rm -rf /tmp/x`\nEOF',
  'cat <<"EOF"\n$(rm -rf /tmp/x)\nEOF',
  'cat <<EOF\n\\$(rm -rf /tmp/x) \\`rm -rf /tmp/x\\` rm -rf /tmp/x\nEOF',
  "[[ '$(rm -rf /tmp/x)' == x ]]",
  'function f { [[ b > a ]]; }; f',
  'function f { (( 2 > 1 )); }; f',
  'uniq -f 1 /etc/hostname',
  'uniq -s 3 /etc/hostname',
  "perl -ne 'print if /x/' /etc/hostname",
  "perl -e 'print 1'",
  'perl -Ilib -MData::Dumper -e 1',
  'perl script.pl -i',
  'perl -e 1 -- -i',
];

const shellOf = (example: Example): string =>
  example.shell ??
  example.argv.map((word) => (/^[\w./=:-]+$/.test(word) ? word : shq(word))).join(' ');

const saved: Record<string, string | undefined> = {};
let scratch = '';
let execDir = '';

async function drive(
  argv: string[],
  allowShell: boolean,
): Promise<{ code: string; runs: number; warnings: string[] }> {
  const path = join(execDir, `${ALIAS}.toml`);
  rmSync(path, { force: true });
  writeFileSync(
    path,
    `[w]\nargv = ${JSON.stringify(argv)}\nmutating = false\n${allowShell ? 'allow_shell = true\n' : ''}`,
    { mode: 0o600 },
  );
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
    {
      transport: { runner },
      sshConfigPath: join(scratch, 'ssh_config'),
      auditLogPath: join(scratch, 'audit.jsonl'),
    },
  );
  return {
    code: envelope.error?.code ?? 'OK',
    runs: count,
    warnings: (envelope.warnings ?? []).map((warning) => warning.code),
  };
}

beforeAll(() => {
  for (const key of ['SSHEPHERD_EXEC_DIR', 'SSHEPHERD_PROFILE', 'SSHEPHERD_TARGETS_PATH']) {
    saved[key] = process.env[key];
  }
  scratch = mkdtempSync(join(tmpdir(), 'sshepherd-parity-'));
  execDir = join(scratch, 'exec');
  mkdirSync(execDir, { recursive: true, mode: 0o700 });
  writeFileSync(join(scratch, 'ssh_config'), `Host ${ALIAS}\n  HostName 10.0.0.9\n`);
  writeFileSync(join(scratch, 'targets.toml'), `[box]\nalias = "${ALIAS}"\n`);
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

describe('one known-write table, two readers', () => {
  test('every table entry has a pinned example, and every example an entry', () => {
    expect(Object.keys(WRITES).sort()).toEqual(Object.keys(KNOWN_WRITE_FORMS).sort());
  });

  const known = [
    ...Object.entries(WRITES).flatMap(([form, examples]) =>
      examples.map((example) => [form, shellOf(example), example] as const),
    ),
    ...VERB_WRITES.map((example) => [example.argv[0] ?? '', shellOf(example), example] as const),
  ];

  test.each(known)('%s: `%s` is refused by exec and by a probe', async (_form, shell, example) => {
    expect(guardShell(shell).writes.length).toBeGreaterThan(0);
    // allow_shell lifts every other layer that could refuse, so the table is what answers.
    expect(await drive(example.argv, true)).toEqual({
      code: 'VALIDATION_ERROR',
      runs: 0,
      warnings: [],
    });
  });

  // exec starts an interpreter only with allow_shell, which also lifts its warning; neither is the
  // write table, which stays out of both.
  test('a probe warns on awk, and exec runs it once allow_shell is declared', async () => {
    const report = guardShell("awk '{print $1}' f");
    expect(report.writes).toEqual([]);
    expect(report.unverified).toEqual(['awk']);
    expect(await drive(['awk', '{print $1}', 'f'], true)).toEqual({
      code: 'OK',
      runs: 1,
      warnings: [],
    });
  });

  test.each(
    HIDDEN.map((example) => [shellOf(example), example] as const),
  )('hidden: %j is refused by exec and by a probe', async (shell, example) => {
    expect(guardShell(shell).writes.length).toBeGreaterThan(0);
    expect(await drive(example.argv, true)).toEqual({
      code: 'VALIDATION_ERROR',
      runs: 0,
      warnings: [],
    });
  });

  test.each(NOT_WRITES)('%j is a known write to neither', async (shell) => {
    expect(guardShell(shell).writes).toEqual([]);
    expect((await drive(['bash', '-c', shell], true)).runs).toBe(1);
  });

  test.each(
    UNVOUCHED.map((example) => [shellOf(example), example] as const),
  )('`%s` runs with a warning in both', async (shell, example) => {
    const report = guardShell(shell);
    expect(report.writes).toEqual([]);
    expect(report.unverified.length).toBeGreaterThan(0);
    expect(await drive(example.argv, false)).toEqual({
      code: 'OK',
      runs: 1,
      warnings: ['EXEC_READONLY_UNVERIFIED'],
    });
  });
});
