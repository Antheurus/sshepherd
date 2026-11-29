import {
  GIT_DIFF_STAT_MAX_FILES,
  GIT_LOG_DEFAULT_COMMITS,
  GIT_LOG_MAX_COMMITS,
  GIT_PULL_TIMEOUT_SEC,
  GIT_TIMEOUT_SEC,
} from '../limits.ts';
import { arg, DRY_RUN_ARG, optStrOrNull, reqStr } from '../op-args.ts';
import { shellJoin, shq } from '../quote.ts';
import { type OpContext, OpError, type OpSpec } from '../types.ts';

const NOT_FOUND = '__NOT_FOUND__';
const NOT_A_REPO = '__NOT_A_REPO__';
const NOT_REPO_ROOT = '__NOT_REPO_ROOT__';
const UNSAFE_OWNER = '__UNSAFE_OWNER__';
const CONFIG_UNREADABLE = '__CONFIG_UNREADABLE__';
const UNNAMEABLE_DRIVER = '__UNNAMEABLE_DRIVER__';
const EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';

/** Command-valued keys with a fixed name, each switched off on every git call. What the git read
 *  ops (rev-parse, symbolic-ref, log, status, rev-list, remote, diff --numstat) can otherwise start:
 *  the fsmonitor hook or daemon, hooks (post-index-change), a pager, the signature verifier `log`
 *  runs under log.showSignature, an external diff, and — never reached offline, closed anyway — a
 *  credential helper, askpass, ssh command, alternate-refs command and any remote transport. */
const FIXED_OVERRIDES = [
  'core.fsmonitor=false',
  'core.hooksPath=/dev/null',
  'core.pager=cat',
  'log.showSignature=false',
  'diff.external=',
  'credential.helper=',
  'core.askPass=',
  'core.sshCommand=',
  'core.alternateRefsCommand=',
  'protocol.allow=never',
];

/** The command-valued keys whose name a repository chooses (`filter.<driver>.clean|smudge|process`,
 *  which `status` and `diff` run on worktree files; `diff.<driver>.textconv|command`), read from
 *  `git config --list --name-only` (every scope, includes followed) and each emptied, plus
 *  `filter.<driver>.required=false` so an emptied filter is skipped rather than fatal. A `-c` splits
 *  at the first `=`, so a driver whose name holds one cannot be named: the op refuses instead. */
const DRIVER_OVERRIDES_AWK = String.raw`
/^filter\..+\.(clean|smudge|process)$/ || /^diff\..+\.(textconv|command)$/ { k = $0 "=" }
/^filter\..+\.required$/ { k = $0 "=false" }
k != "" { if (index($0, "=") > 0) bad = 1; else print k; k = "" }
END { if (bad) print "${UNNAMEABLE_DRIVER}" }
`;

/** Every git call runs read-only and starts no command a repository's config names: no optional
 *  index lock (`git status` would otherwise rewrite the index), `FIXED_OVERRIDES`, and the
 *  repository's own filter and diff drivers emptied (`DRIVER_OVERRIDES_AWK`); submodules are never
 *  entered, since their config would name drivers of its own. The path must be the repository's
 *  root, so an allowlisted directory never reads a repository above it. */
function gitPrelude(path: string): string[] {
  return [
    `p=${shq(path)}`,
    `[ -d "$p" ] || { echo ${NOT_FOUND}; exit 0; }`,
    'command -v git >/dev/null 2>&1 || exit 127',
    'set -f',
    // An empty GIT_ALLOW_PROTOCOL outranks every protocol.<name>.allow a repository sets, so a
    // partial clone's lazy fetch of a missing blob (which would run the repository's uploadpack or
    // an ext:: URL) fails instead; GIT_NO_LAZY_FETCH stops it earlier on git 2.44 and newer.
    'export GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0 GIT_PAGER=cat GIT_ALLOW_PROTOCOL= GIT_NO_LAZY_FETCH=1',
    `gb() { git --no-pager ${FIXED_OVERRIDES.map((entry) => `-c ${shq(entry)}`).join(' ')} -C "$p" "$@"; }`,
    `top=$(gb rev-parse --show-toplevel 2>&1) || { case "$top" in *"dubious ownership"*) echo ${UNSAFE_OWNER} ;; *) echo ${NOT_A_REPO} ;; esac; exit 0; }`,
    `[ "$top" = "$(cd "$p" && pwd -P)" ] || { echo ${NOT_REPO_ROOT}; exit 0; }`,
    `names=$(gb config --list --name-only 2>/dev/null) || { echo ${CONFIG_UNREADABLE}; exit 0; }`,
    `ov=$(printf '%s\n' "$names" | awk ${shq(DRIVER_OVERRIDES_AWK)})`,
    `case "$ov" in *${UNNAMEABLE_DRIVER}*) echo ${UNNAMEABLE_DRIVER}; exit 0 ;; esac`,
    "nl='\n'",
    'g() {',
    '  n=$#; oifs=$IFS; IFS=$nl',
    '  for o in $ov; do set -- "$@" -c "$o"; done',
    '  IFS=$oifs',
    '  while [ "$n" -gt 0 ]; do a=$1; shift; set -- "$@" "$a"; n=$((n - 1)); done',
    '  gb "$@"',
    '}',
  ];
}

/** A remote's fetch URL with any `user:password@` removed on the host, so the credential never
 *  crosses the wire; `name<TAB>url` per remote. */
const REMOTES_AWK = String.raw`$3 == "(fetch)" { u = $2; sub(/:\/\/[^\/]*@/, "://", u); print "remote\t" $1 "\t" u }`;

function gitCommand(path: string, body: string[]): string {
  return shellJoin(['sh', '-c', [...gitPrelude(path), ...body].join('\n')]);
}

function refuseMarker(text: string, ctx: OpContext): void {
  const path = reqStr(ctx, 'path');
  const marker = text.trim();
  const messages: Record<string, [string, string]> = {
    [NOT_FOUND]: [
      `'${path}' is not a directory on the host`,
      'Check the path with files ls on its parent directory.',
    ],
    [NOT_A_REPO]: [
      `'${path}' is not a git repository`,
      "Pass the directory that holds the repository's .git.",
    ],
    [NOT_REPO_ROOT]: [
      `'${path}' is inside a git repository whose root is another directory`,
      'Pass the repository root itself; a human allowlists that exact path.',
    ],
    [UNSAFE_OWNER]: [
      `git refuses '${path}': the repository is owned by another user than the ssh login`,
      'A human adds it to safe.directory for the login user on the host, or logs in as its owner.',
    ],
    [CONFIG_UNREADABLE]: [
      `the git config of '${path}' cannot be listed, so the commands it names cannot be switched off`,
      'git config --list --name-only needs git 2.6 or newer on the host; a human upgrades git there.',
    ],
    [UNNAMEABLE_DRIVER]: [
      `the git config of '${path}' names a filter or diff driver with '=' in its name, which sshepherd cannot switch off`,
      'A human renames that driver (filter.<name>.* / diff.<name>.*) in the repository config and its attributes.',
    ],
  };
  const refusal = messages[marker];
  if (refusal !== undefined) {
    throw new OpError('VALIDATION_ERROR', `git: ${refusal[0]}`, { hint: refusal[1] });
  }
}

export interface GitRemote {
  name: string;
  url: string;
}

function readRemotes(lines: string[]): GitRemote[] {
  return lines
    .filter((line) => line.startsWith('remote\t'))
    .map((line) => {
      const [, name = '', url = ''] = line.split('\t');
      return { name, url };
    });
}

export interface GitHead {
  branch: string | null;
  commit: string | null;
  subject: string | null;
  committed_at: string | null;
  author: string | null;
  dirty: boolean;
  upstream: string | null;
  ahead: number | null;
  behind: number | null;
  remotes: GitRemote[];
}

function field(lines: string[], key: string): string | null {
  const line = lines.find((entry) => entry.startsWith(`${key}=`));
  const value = line?.slice(key.length + 1) ?? '';
  return value.length > 0 ? value : null;
}

const PATH_ARGS = [
  arg('path', 'positional', true, 'Repository root on the host — must be on files-allowlist.toml.'),
];

const gitHead: OpSpec<GitHead> = {
  group: 'git',
  name: 'head',
  summary:
    'Where a repository on the host stands: branch, HEAD commit and subject, dirty, upstream ahead/behind, and remote URLs with any credential removed on the host.',
  args: PATH_ARGS,
  mutating: false,
  exposes: 'content',
  timeoutSec: GIT_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'path' }],
  buildRemote: (ctx) =>
    gitCommand(reqStr(ctx, 'path'), [
      'echo "branch=$(g symbolic-ref --short -q HEAD)"',
      "g log -1 --format='commit=%H%nsubject=%s%ncommitted_at=%cI%nauthor=%an' 2>/dev/null || true",
      'echo "dirty=$(g status --porcelain --untracked-files=no --ignore-submodules=all 2>/dev/null | wc -l)"',
      `u=$(g rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>/dev/null) && echo "upstream=$u" && echo "ahead_behind=$(g rev-list --left-right --count 'HEAD...@{u}' 2>/dev/null)"`,
      `g remote -v | awk ${shq(REMOTES_AWK)}`,
    ]),
  shape: (parsed, ctx) => {
    const text = parsed as string;
    refuseMarker(text, ctx);
    const lines = text.split('\n');
    const counts = field(lines, 'ahead_behind');
    const [ahead, behind] = counts === null ? [] : counts.trim().split(/\s+/).map(Number);
    return {
      branch: field(lines, 'branch'),
      commit: field(lines, 'commit'),
      subject: field(lines, 'subject'),
      committed_at: field(lines, 'committed_at'),
      author: field(lines, 'author'),
      dirty: Number((field(lines, 'dirty') ?? '0').trim()) > 0,
      upstream: field(lines, 'upstream'),
      ahead: ahead !== undefined && Number.isInteger(ahead) ? ahead : null,
      behind: behind !== undefined && Number.isInteger(behind) ? behind : null,
      remotes: readRemotes(lines),
    };
  },
};

function commitCount(ctx: OpContext): number {
  const raw = optStrOrNull(ctx, 'n');
  if (raw === null) {
    return GIT_LOG_DEFAULT_COMMITS;
  }
  const value = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
  if (!Number.isInteger(value) || value < 1 || value > GIT_LOG_MAX_COMMITS) {
    throw new OpError(
      'INVALID_ARGS',
      `git log: --n must be a whole number from 1 to ${GIT_LOG_MAX_COMMITS}`,
    );
  }
  return value;
}

export interface GitCommit {
  commit: string;
  committed_at: string;
  author: string;
  subject: string;
}

const gitLog: OpSpec<{ commits: GitCommit[]; truncated: boolean }> = {
  group: 'git',
  name: 'log',
  summary: 'The newest commits of a repository on the host: commit, committed_at, author, subject.',
  args: [
    ...PATH_ARGS,
    arg(
      'n',
      'flag',
      false,
      `Commits to return (1-${GIT_LOG_MAX_COMMITS}, default ${GIT_LOG_DEFAULT_COMMITS}).`,
    ),
  ],
  mutating: false,
  exposes: 'content',
  timeoutSec: GIT_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'path' }],
  buildRemote: (ctx) =>
    gitCommand(reqStr(ctx, 'path'), [
      `g log -n ${commitCount(ctx) + 1} --format='commit%x09%H%x09%cI%x09%an%x09%s' 2>/dev/null || true`,
    ]),
  shape: (parsed, ctx) => {
    const text = parsed as string;
    refuseMarker(text, ctx);
    const commits = text
      .split('\n')
      .filter((line) => line.startsWith('commit\t'))
      .map((line) => {
        const [, commit = '', committedAt = '', author = '', ...subject] = line.split('\t');
        return { commit, committed_at: committedAt, author, subject: subject.join('\t') };
      });
    const limit = commitCount(ctx);
    return { commits: commits.slice(0, limit), truncated: commits.length > limit };
  },
};

export interface GitFileStat {
  path: string;
  /** Null for a binary file, whose lines git does not count. */
  added: number | null;
  deleted: number | null;
}

interface GitDiffStat {
  files: GitFileStat[];
  files_changed: number;
  insertions: number;
  deletions: number;
  untracked: number;
  truncated: boolean;
}

/** The first `m` numstat lines as `stat\t...`, then `totals=<files> <added> <deleted>` over every
 *  line, so the totals stay true when the list is capped (a binary file counts no lines). */
const NUMSTAT_AWK = String.raw`{ c++; if ($1 != "-") a += $1; if ($2 != "-") d += $2; if (c <= m) print "stat\t" $0 } END { printf "totals=%d %d %d\n", c, a, d }`;

const gitDiffStat: OpSpec<GitDiffStat> = {
  group: 'git',
  name: 'diff-stat',
  summary:
    'Uncommitted changes in a repository on the host, against HEAD: per file lines added/deleted, totals, and the untracked file count — never the diff text.',
  args: PATH_ARGS,
  mutating: false,
  exposes: 'metadata',
  timeoutSec: GIT_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'path' }],
  buildRemote: (ctx) =>
    gitCommand(reqStr(ctx, 'path'), [
      `base=$(g rev-parse -q --verify HEAD) || base=${EMPTY_TREE}`,
      `g diff --numstat --no-ext-diff --no-textconv --ignore-submodules=all "$base" | awk -v m=${GIT_DIFF_STAT_MAX_FILES} ${shq(NUMSTAT_AWK)}`,
      'echo "untracked=$(g status --porcelain --untracked-files=normal --ignore-submodules=all | grep -c "^??")"',
    ]),
  shape: (parsed, ctx) => {
    const text = parsed as string;
    refuseMarker(text, ctx);
    const lines = text.split('\n');
    const all = lines
      .filter((line) => line.startsWith('stat\t'))
      .map((line): GitFileStat => {
        const [, added = '-', deleted = '-', ...path] = line.split('\t');
        return {
          path: path.join('\t'),
          added: added === '-' ? null : Number(added),
          deleted: deleted === '-' ? null : Number(deleted),
        };
      });
    const [filesChanged = 0, insertions = 0, deletions = 0] = (field(lines, 'totals') ?? '')
      .trim()
      .split(/\s+/)
      .map(Number);
    return {
      files: all.slice(0, GIT_DIFF_STAT_MAX_FILES),
      files_changed: filesChanged,
      insertions,
      deletions,
      untracked: Number((field(lines, 'untracked') ?? '0').trim()),
      truncated: filesChanged > GIT_DIFF_STAT_MAX_FILES,
    };
  },
};

const NOT_FF = '__NOT_FF__';
const DIRTY = '__DIRTY__';
const DETACHED = '__DETACHED__';
const NO_UPSTREAM = '__NO_UPSTREAM__';
const LOCAL_COMMAND_KEY = '__LOCAL_COMMAND_KEY__';
const LOCAL_CONFIG_UNREADABLE = '__LOCAL_CONFIG_UNREADABLE__';

/** Key families of the repository's own config (local and worktree scope, includes followed) that
 *  `git pull` (fetch, then a fast-forward merge) would run as a command or a helper, that re-open a
 *  transport the pull closes, that pull in config the check never read, or that replace the TLS
 *  trust anchor: the remote's upload-pack, the ssh command and git proxy, the alternate-refs
 *  command, askpass and the editors, filter, diff and merge drivers, gpg programs, uploadpack hooks,
 *  every credential key (a `!cmd` helper runs on a 401), protocol allows, include and includeIf
 *  paths, http's sslCAInfo/sslCAPath, and core.worktree (it points the checkout's writes outside the
 *  repository). The machine's global and system config stay trusted.
 *  Matched by `git config --get-regexp` against names it lowercases in section and key, so a family
 *  matches in any case; a subsection keeps its case and is matched by `.+`. Left out on purpose:
 *  core.fsmonitor, core.hooksPath, core.pager and diff.external, which `gp`'s own `-c` outranks. */
const PULL_COMMAND_KEYS =
  '^(remote\\..+\\.(uploadpack|receivepack)|core\\.(sshcommand|gitproxy|alternaterefscommand|askpass|editor|worktree)|sequence\\.editor|filter\\..+\\.(smudge|clean|process)|diff\\..+\\.(command|textconv)|merge\\..+\\.driver|gpg\\.(.+\\.)?program|uploadpack\\..+|credential\\..+|protocol\\.(.+\\.)?allow|include\\.path|includeif\\..+\\.path|http\\.(.+\\.)?(sslcainfo|sslcapath))$';
/** Keys read with their values: remote URLs and their rewrites (an `ext::` or `fd::` URL runs a
 *  command) and `http[.<url>].sslVerify`, refused when it is false (TLS verification off). */
const PULL_URL_KEYS =
  '^(remote\\..+\\.(url|pushurl)|url\\..+\\.(insteadof|pushinsteadof)|http\\.(.+\\.)?sslverify)$';

/** The change `git pull` makes, after `gitPrelude`'s checks: fetch and fast-forward only, never a
 *  rebase or a merge commit, never into submodules. It refuses a repository whose own config names
 *  a command (`PULL_COMMAND_KEYS`, an `ext::`/`fd::` URL), then runs as a plain `git` with hooks, the
 *  fsmonitor, the ext and fd transports switched off and `GIT_ALLOW_PROTOCOL` set to the transports
 *  the upstream needs; the fetch needs the host's own credential helper and ssh command (global and
 *  system config), so `gb`'s offline overrides are not applied to it. git's own output is captured with
 *  every `user:password@` cut out of URLs on the host, and reaches stderr only on a failure that is
 *  not one of the refusals below. */
function gitPullBody(): string[] {
  return [
    'gp() { GIT_TERMINAL_PROMPT=0 git --no-pager -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.pager=cat -c diff.external= -c protocol.ext.allow=never -c protocol.fd.allow=never -C "$p" "$@"; }',
    `b=$(gb symbolic-ref --short -q HEAD) || { echo ${DETACHED}; exit 0; }`,
    `u=$(gb rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>/dev/null) || { echo ${NO_UPSTREAM}; exit 0; }`,
    'lk() { s=$1; shift; gb config "$s" --includes "$@"; c=$?; [ "$c" -le 1 ] || [ "$s" = --worktree ]; }',
    `keys=$(lk --local --name-only --get-regexp ${shq(PULL_COMMAND_KEYS)} && lk --worktree --name-only --get-regexp ${shq(PULL_COMMAND_KEYS)} 2>/dev/null) || { echo ${LOCAL_CONFIG_UNREADABLE}; exit 0; }`,
    `urls=$(lk --local --get-regexp ${shq(PULL_URL_KEYS)} && lk --worktree --get-regexp ${shq(PULL_URL_KEYS)} 2>/dev/null) || { echo ${LOCAL_CONFIG_UNREADABLE}; exit 0; }`,
    `bad=$(printf '%s\n' "$urls" | grep -iE '(^|[ .])(ext|fd)::|^http\\.(.+\\.)?sslverify (false|no|off|0)?$' | cut -d' ' -f1)`,
    `if [ -n "$keys$bad" ]; then printf '%s\n%s\n' "$keys" "$bad" | sed '/^$/d' | sort -u | sed 's/^/${LOCAL_COMMAND_KEY}\t/'; exit 0; fi`,
    // The transports the pull may use: the network ones, and file only when the upstream remote's
    // own URL is a local path.
    'rn=$(gb config --get "branch.$b.remote" 2>/dev/null); ru=$(gb config --get "remote.$rn.url" 2>/dev/null)',
    'case $ru in /*|./*|../*|file://*) GIT_ALLOW_PROTOCOL=https:ssh:git:file ;; *) GIT_ALLOW_PROTOCOL=https:ssh:git ;; esac',
    'export GIT_ALLOW_PROTOCOL',
    'before=$(gb rev-parse HEAD)',
    'out=$(gp pull --ff-only --no-rebase --no-recurse-submodules -q 2>&1); rc=$?',
    `out=$(printf '%s\n' "$out" | sed 's#://[^/@]*@#://#g')`,
    'if [ "$rc" -ne 0 ]; then',
    `case $out in *"ot possible to fast-forward"*|*"iverg"*) echo ${NOT_FF}; exit 0 ;; *"would be overwritten"*) echo ${DIRTY}; exit 0 ;; esac`,
    `printf '%s\n' "$out" >&2`,
    'exit 1',
    'fi',
    'after=$(gb rev-parse HEAD)',
    'echo "branch=$b"',
    'echo "upstream=$u"',
    'echo "before=$before"',
    'echo "after=$after"',
    'echo "pulled=$(gb rev-list --count "$before..$after")"',
    `g remote -v | awk ${shq(REMOTES_AWK)}`,
  ];
}

function refusePull(text: string, ctx: OpContext): void {
  const path = reqStr(ctx, 'path');
  const read = `sshepherd git log ${ctx.alias} ${path} and sshepherd git diff-stat ${ctx.alias} ${path}`;
  const messages: Record<string, [string, string]> = {
    [NOT_FF]: [
      `'${path}' cannot fast-forward to its upstream (it has commits the upstream lacks, or the two diverged); nothing changed`,
      `Read where it stands with ${read}; git pull only fast-forwards, so a human merges or rebases on the host.`,
    ],
    [DIRTY]: [
      `local changes in '${path}' would be overwritten by the pull; nothing changed`,
      `See them with sshepherd git diff-stat ${ctx.alias} ${path}; a human commits, stashes or discards them on the host.`,
    ],
    [DETACHED]: [
      `'${path}' has a detached HEAD, so there is no branch to pull into; nothing changed`,
      `See where HEAD is with sshepherd git head ${ctx.alias} ${path}; a human checks out the branch on the host.`,
    ],
    [NO_UPSTREAM]: [
      `the current branch of '${path}' has no upstream to pull from; nothing changed`,
      'A human sets one on the host (git branch --set-upstream-to=<remote>/<branch>).',
    ],
    [LOCAL_CONFIG_UNREADABLE]: [
      `the repository config of '${path}' cannot be read, so sshepherd cannot rule out a command it names; nothing changed`,
      'Check it on the host with git config --local --list; a human repairs the file.',
    ],
  };
  const keys = text
    .split('\n')
    .filter((line) => line.startsWith(`${LOCAL_COMMAND_KEY}\t`))
    .map((line) => line.slice(LOCAL_COMMAND_KEY.length + 1));
  if (keys.length > 0) {
    throw new OpError(
      'VALIDATION_ERROR',
      `git pull: the repository's own config sets ${keys.join(', ')}, which git would run as a command or helper (or a transport that runs one), that pulls in config sshepherd did not read, or that weakens TLS verification during a pull; nothing changed`,
      {
        hint: `If that config is intended, run git pull by hand on the host; otherwise a human removes it there (git -C ${path} config --local --unset <key>). sshepherd never pulls through a command the repository's config names.`,
        data: { keys },
      },
    );
  }
  const refusal = messages[text.trim()];
  if (refusal !== undefined) {
    throw new OpError('VALIDATION_ERROR', `git pull: ${refusal[0]}`, {
      hint: refusal[1],
      next: `sshepherd git log ${ctx.alias} ${path}`,
    });
  }
}

interface GitPull {
  branch: string | null;
  upstream: string | null;
  before: string | null;
  after: string | null;
  updated: boolean;
  commits_pulled: number;
  remotes: GitRemote[];
}

const gitPull: OpSpec<GitPull> = {
  group: 'git',
  name: 'pull',
  summary:
    'Fast-forward a repository on the host to its upstream (git pull --ff-only, never a rebase or a merge): branch, the commit before and after, commits pulled, and remote URLs with any credential removed. Needs --yes; refuses a non-fast-forward or local changes it would overwrite.',
  args: [...PATH_ARGS, DRY_RUN_ARG],
  mutating: true,
  exposes: 'metadata',
  timeoutSec: GIT_PULL_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'path' }],
  buildRemote: (ctx) => gitCommand(reqStr(ctx, 'path'), gitPullBody()),
  shape: (parsed, ctx) => {
    const text = parsed as string;
    refuseMarker(text, ctx);
    refusePull(text, ctx);
    const lines = text.split('\n');
    const before = field(lines, 'before');
    const after = field(lines, 'after');
    const pulled = Number((field(lines, 'pulled') ?? '0').trim());
    return {
      branch: field(lines, 'branch'),
      upstream: field(lines, 'upstream'),
      before,
      after,
      updated: before !== after,
      commits_pulled: Number.isInteger(pulled) ? pulled : 0,
      remotes: readRemotes(lines),
    };
  },
  plan: (ctx) => ({
    remote_command: gitCommand(reqStr(ctx, 'path'), gitPullBody()),
    undo: `git pull only fast-forwards: the real run reports before, the commit the branch was at, and moving the branch back to it on the host (git -C ${reqStr(ctx, 'path')} reset --keep <before>) undoes it.`,
  }),
};

export const gitOps = [gitHead, gitLog, gitDiffStat, gitPull] as OpSpec[];
