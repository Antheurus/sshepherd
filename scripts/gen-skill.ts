import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { listOps } from '../src/registry.ts';
import { SETUP_SUB_GROUPS } from '../src/setup.ts';
import type { OpSpec } from '../src/types.ts';

export const BLOCK_START = '<!-- gen-skill:start (bun run gen-skill; do not edit by hand) -->';
export const BLOCK_END = '<!-- gen-skill:end -->';

const SKILL_MD_PATH = join(import.meta.dir, '..', 'SKILL.md');
const COMMENT_COLUMN = 62;
/** Required flags the row replaces with the CLI shorthand in its extra text (`--from`). */
const SHORTHAND_FLAGS = new Set(['config put --content-base64']);

/** Groups whose first positional is not an ssh alias (their ArgSpecs name it themselves). */
const NO_ALIAS_GROUPS = new Set(['db', 'deploy', 'audit', 'probe', 'recipe']);
const NO_ALIAS_OPS = new Set(['hosts list', 'hosts disconnect', 'tunnel list', 'tunnel close']);

/** `[command, what the caller wants, extra flags worth showing]`, in the order they are printed.
 *  Kept here rather than on `OpSpec`: it is wording for this one document, and the order of the
 *  rows is part of it. */
const INTENTS: ReadonlyArray<readonly [string, string, string?]> = [
  ['hosts list', 'see which aliases exist'],
  ['hosts test', 'know why a server is unreachable', '[--diagnose]'],
  ['hosts info', 'know what the box is'],
  ['hosts disconnect', 'drop a reused connection', '[--all]'],
  ['hosts fingerprints', 'read the host key before trusting it'],
  ['hosts trust', 'record a host key a human confirmed', '--fingerprint SHA256:<fp>'],
  ['check overview', '"is the server OK?" (start here)'],
  ['check mem', 'low or leaking memory'],
  ['check disk', 'a full disk'],
  ['check cpu', 'high load'],
  ['check ports', 'what is listening'],
  ['check oom-history', 'was something OOM-killed'],
  ['check kernel', 'swap, overcommit, file limits'],
  ['services ps', 'which containers run or keep restarting'],
  ['services stats', 'which container eats CPU or memory'],
  ['services inspect', 'one container in depth', '[--fields networks,mounts]'],
  ['services compose-ps', 'state of a compose file'],
  ['services healthcheck', 'is this container healthy'],
  ['services restart', 'restart a container'],
  ['services systemctl-status', 'state of a systemd unit'],
  ['services systemctl-start', 'start a unit'],
  ['services systemctl-stop', 'stop a unit'],
  ['services systemctl-restart', 'restart a unit'],
  ['services systemctl-reload', 'reload a unit'],
  ['logs docker', 'container logs', '[--grep RE] [--since 60m]'],
  ['logs compose', 'logs of a whole compose project'],
  ['logs service', 'journal of a systemd unit'],
  ['logs docker-daemon', 'why Docker killed something'],
  ['logs nginx', 'nginx error or access log (stream: error|access)'],
  ['files ls', 'list a directory'],
  ['files cat', 'read a file, secrets masked', '[--lines 120:180] [--reveal KEY]'],
  ['files head', 'first lines of a file'],
  ['files tail', 'last lines of a file'],
  ['files grep', 'search files on the host'],
  ['files find', 'find files by name', "[--name '*.log']"],
  ['files download', 'copy a file here without printing it'],
  ['files disk-usage', 'how big a path is'],
  ['files upload', 'copy one file to the host'],
  ['files sync', 'copy a directory (add/update, verified)'],
  ['env keys', 'which env keys are set (never values)', '(--container C | --path FILE)'],
  ['env diff', 'which env keys are missing'],
  ['config get', 'read a server config'],
  ['config validate', 'syntax-check it'],
  ['config put', 'replace it (backs up first)', '--from FILE'],
  ['config reload', 'apply it'],
  ['git head', 'which commit is deployed'],
  ['git log', 'recent commits there'],
  ['git diff-stat', 'was anything edited on the server'],
  ['git pull', 'fast-forward the checkout'],
  ['http get', 'call a localhost API from the host', '[--auth env:KEY@container=C]'],
  ['http send', 'POST/PUT/PATCH/DELETE to it', '[--json @body.json]'],
  ['wait for', 'block until healthy / port / log line'],
  ['db list', 'which database targets exist'],
  ['db tables', 'tables and their sizes'],
  ['db describe', 'columns, indexes, foreign keys'],
  ['db count', 'count rows', '[--where-eq col=val]'],
  ['db query', 'run one SELECT'],
  ['db migrations', 'applied and pending migrations'],
  ['db activity', 'what is running or blocked now'],
  ['db connections', 'are connections exhausted'],
  ['db slow', 'slowest queries'],
  ['db size', 'database sizes'],
  ['db exec', 'change data from a .sql file', '[--allow-ddl] [--rollback]'],
  ['db backup', 'dump the database on the host'],
  ['db backup-verify', 'prove a dump restores'],
  ['deploy list', 'which recipes exist, which are stale', '[--stale]'],
  ['deploy run', 'deploy (preview with --dry-run)', '[--alias A] [--param k=v] [--detach]'],
  ['deploy wait', 'follow a --detach run'],
  ['deploy status', 'what the deploy is running'],
  ['deploy logs', 'logs of the deployed project'],
  ['deploy migrate', 'run only the migration steps'],
  ['deploy rollback', 'go back to the previous images'],
  ['deploy gc', 'archive stale recipes (never deletes)'],
  ['probe run', 'run a saved read-only diagnosis', '[--alias A] [--param k=v]'],
  ['recipe lint', 'check recipe files', '[--all]'],
  ['recipe migrate', 'upgrade recipe config', '(--dry-run | --out DIR)'],
  ['exec list', 'which custom commands are declared'],
  ['exec run', 'run a declared read-only command', '[--param k=v]'],
  ['exec change', 'run a declared mutating command', '[--param k=v]'],
  ['security ssh-audit', 'how hardened sshd is'],
  ['security listeners', 'attack surface: sockets and owners'],
  ['security authorized-keys', 'who can log in'],
  ['security fail2ban', 'banned IPs per jail'],
  ['security harden', 'apply safe sshd hardening'],
  ['tunnel open', 'reach a remote port locally', '--remote localhost:5432'],
  ['tunnel list', 'open tunnels (also prunes expired ones)'],
  ['tunnel close', 'close one'],
  ['audit tail', 'what was run, and how it ended', '[--alias A] [--op "deploy run"]'],
  ['setup host add', 'add a new server in one command', '<alias> --host H --user U --yes'],
  ['setup ssh-alias adopt-env', 'import SSH_* from a project .env', '<dir> --yes'],
  ['setup ssh-alias register', 'declare an alias', '<alias> --host H --user U --yes'],
  ['setup ssh-alias keygen', 'create its key', '<alias> --yes'],
  ['setup ssh-alias install', 'install the key (human types)', '<alias> --yes'],
  ['setup ssh-alias list', 'alias names'],
  ['setup ssh-alias status', 'does the alias have a key', '<alias>'],
  ['setup ssh-alias update', 'change host/port', '<alias> --port N --yes'],
  ['setup ssh-alias remove', 'delete the alias', '<alias> --yes'],
  ['setup db-target scaffold', 'add a database target', '<name> --alias A --yes ...'],
  ['setup db-target ro-role', 'SQL for the read-only role', '<name> --print-sql'],
  ['setup db-target discover', 'find postgres containers', '<alias>'],
  ['setup config-allowlist scaffold', 'allow config paths', '<alias> --paths P --yes'],
  ['setup files-allowlist scaffold', 'allow files paths', '<alias> --paths P --yes'],
  ['setup reveal-allowlist scaffold', 'allow --reveal keys', '<alias> --keys K --yes'],
  ['setup deploy-recipe scaffold', 'start a recipe', '<name> --alias A --workdir D --yes'],
];

function usage(op: OpSpec, extra: string | undefined): string {
  const command = `${op.group} ${op.name}`;
  const parts = ['sshepherd', command];
  if (!NO_ALIAS_GROUPS.has(op.group) && !NO_ALIAS_OPS.has(command)) {
    parts.push('<alias>');
  }
  for (const arg of op.args) {
    if (arg.kind === 'positional') {
      parts.push(arg.required ? `<${arg.name}>` : `[${arg.name}]`);
    } else if (arg.required && !SHORTHAND_FLAGS.has(`${command} --${arg.name}`)) {
      parts.push(`--${arg.name} <${arg.name}>`);
    }
  }
  if (extra !== undefined) {
    parts.push(extra);
  }
  if (op.mutating) {
    parts.push('--yes');
  }
  return parts.join(' ');
}

/** Throws when a registry op or setup action has no intent row, has two, or a row names neither. */
export function renderBlock(): string {
  const ops = new Map(listOps().map((op) => [`${op.group} ${op.name}`, op]));
  const setups = SETUP_SUB_GROUPS.flatMap((sub) =>
    sub.actions.map((action) => `setup ${sub.name} ${action}`),
  );
  const named = INTENTS.map(([command]) => command);
  const problems = [
    ...[...ops.keys(), ...setups]
      .filter((command) => !named.includes(command))
      .map((c) => `no intent for ${c}`),
    ...named
      .filter((command) => !ops.has(command) && !setups.includes(command))
      .map((c) => `unknown command ${c}`),
    ...named.filter((command, i) => named.indexOf(command) !== i).map((c) => `two intents: ${c}`),
  ];
  if (problems.length > 0) {
    throw new Error(`gen-skill: ${problems.join('; ')}`);
  }

  const lines = INTENTS.map(([command, intent, extra]) => {
    const op = ops.get(command);
    const line = op
      ? usage(op, extra)
      : ['sshepherd', command, extra].filter((part) => part !== undefined).join(' ');
    return `${line.padEnd(COMMENT_COLUMN)} # ${intent}`;
  });
  const groups = new Set(listOps().map((op) => op.group)).size;
  return [
    BLOCK_START,
    `## Quick reference — ${groups} registry-driven groups (${ops.size} ops) + 1 \`setup\` group (${SETUP_SUB_GROUPS.length} sub-groups, ${setups.length} actions)`,
    '',
    'I want to … (the `#` note) → run (the command). `<x>` required, `[x]` optional; `--help` on any action lists every flag.',
    '',
    '```bash',
    ...lines,
    '```',
    BLOCK_END,
  ].join('\n');
}

export function applyBlock(skillMd: string): string {
  const start = skillMd.indexOf(BLOCK_START);
  const end = skillMd.indexOf(BLOCK_END);
  if (start < 0 || end < start) {
    throw new Error('gen-skill: SKILL.md has no gen-skill start/end markers');
  }
  return skillMd.slice(0, start) + renderBlock() + skillMd.slice(end + BLOCK_END.length);
}

if (import.meta.main) {
  writeFileSync(SKILL_MD_PATH, applyBlock(readFileSync(SKILL_MD_PATH, 'utf8')));
  console.log(`gen-skill: wrote the command table into ${SKILL_MD_PATH}`);
}
