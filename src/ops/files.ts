import {
  closeSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { join, sep } from 'node:path';
import {
  DEFAULT_HEAD_LINES,
  DOWNLOAD_MAX_BYTES,
  DOWNLOAD_MAX_STDOUT_BYTES,
  FILES_SYNC_APPLY_TIMEOUT_SEC,
  FILES_SYNC_CALL_MAX_BYTES,
  FILES_SYNC_CHUNK_BYTES,
  FILES_SYNC_DEFAULT_MAX_BYTES,
  FILES_SYNC_MAX_BYTES_CEILING,
  FILES_SYNC_MAX_ENTRIES,
  FILES_SYNC_MAX_LISTED_PATHS,
  FILES_SYNC_STEP_TIMEOUT_SEC,
  MAX_FILES_GREP_PATTERN_CHARS,
  MAX_FILES_LINE_SPAN,
  MAX_FIND_NAME_CHARS,
  MAX_FIND_RESULTS,
  MAX_GREP_CONTEXT_LINES,
  MAX_GREP_MATCH_LINES,
  MAX_HEAD_LINES,
  MAX_PEM_SECRET_RANGES,
} from '../limits.ts';
import {
  arg,
  DEFAULT_LOG_TAIL,
  DRY_RUN_ARG,
  FILE_CAT_MAX_BYTES,
  FILE_TIMEOUT_SEC,
  optStr,
  optStrOrNull,
  reqStr,
} from '../op-args.ts';
import { parseDu } from '../parsers/du.ts';
import { capLines, recountLines } from '../parsers/logs-shape.ts';
import { parseLs } from '../parsers/ls.ts';
import { shellJoin, shq } from '../quote.ts';
import { niced } from '../remote-nice.ts';
import { isEnvFile, MASK, maskEnvContent, scrubText } from '../scrub.ts';
import { run, type TransportDeps, type TransportResult } from '../transport.ts';
import {
  maskedPayload,
  type OpContext,
  OpError,
  type OpSpec,
  Premasked,
  type RemoteLockHandle,
} from '../types.ts';
import { loadFilesAllowlist, loadScrubExtraPatterns, revealKeysOf } from './config.ts';

const DOWNLOAD_TIMEOUT_SEC = 30;
/** The size header's number is canonical: no sign, padding or leading zero. */
const DOWNLOAD_HEADER_OK = /^__OK__:(0|[1-9]\d*)$/;
const DOWNLOAD_HEADER_TOO_LARGE = /^__TOO_LARGE__:(0|[1-9]\d*)$/;

// ---------------------------------------------------------------------------
// files
// ---------------------------------------------------------------------------

const filesLs: OpSpec<ReturnType<typeof parseLs>> = {
  group: 'files',
  name: 'ls',
  summary: 'Directory listing (structured, byte sizes).',
  args: [
    arg('path', 'positional', true, 'Remote directory path — must be on files-allowlist.toml.'),
  ],
  mutating: false,
  exposes: 'metadata',
  timeoutSec: FILE_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'path' }],
  buildRemote: (ctx) =>
    shellJoin(['ls', '-la', '--time-style=long-iso', '--', reqStr(ctx, 'path')]),
  shape: (parsed) => parseLs(parsed as string),
};

/** `--lines A:B`: lines A to B of the file, 1-based and inclusive, at most `MAX_FILES_LINE_SPAN`. */
interface LineRange {
  start: number;
  end: number;
}

const LINES_ARG = arg(
  'lines',
  'flag',
  false,
  `A:B — only lines A to B of the file (1-based, inclusive, at most ${MAX_FILES_LINE_SPAN} lines); not combined with --n.`,
);

function lineRangeOf(ctx: OpContext): LineRange | null {
  const raw = optStrOrNull(ctx, 'lines');
  if (raw === null) {
    return null;
  }
  if (optStrOrNull(ctx, 'n') !== null) {
    throw new OpError('INVALID_ARGS', '--lines and --n pick lines two ways; pass one of them');
  }
  const match = /^(\d{1,9}):(\d{1,9})$/.exec(raw);
  const start = Number(match?.[1] ?? 0);
  const end = Number(match?.[2] ?? 0);
  if (start < 1 || end < start || end - start + 1 > MAX_FILES_LINE_SPAN) {
    throw new OpError(
      'INVALID_ARGS',
      `--lines must be A:B with 1 <= A <= B and at most ${MAX_FILES_LINE_SPAN} lines (got '${raw}')`,
      { hint: 'For example --lines 120:180.' },
    );
  }
  return { start, end };
}

const ENV_ENTRY = /^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$/;
const ENV_SKIPPED = /^\s*(?:#.*)?$/;

/** Index of the first `quote` in `text` no backslash escapes, or -1. */
function unescapedQuote(text: string, quote: string): number {
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\\') {
      i += 1;
    } else if (text[i] === quote) {
      return i;
    }
  }
  return -1;
}

/** The lines of an env-shaped file read from line 1, masked line for line (so line numbers still
 *  hold): each `KEY=value` as `files cat` masks it, and every line of a quoted value that runs on
 *  past its own line masked whole, as is any other line that is neither an entry nor a comment. */
function maskEnvLines(lines: readonly string[], revealKeys: ReadonlySet<string>): string[] {
  let open = '';
  return lines.map((line) => {
    if (open !== '') {
      if (unescapedQuote(line, open) !== -1) {
        open = '';
      }
      return MASK;
    }
    if (ENV_SKIPPED.test(line)) {
      return line;
    }
    const value = ENV_ENTRY.exec(line)?.[4];
    if (value === undefined) {
      return MASK;
    }
    const quote = value[0];
    if ((quote === '"' || quote === "'") && unescapedQuote(value.slice(1), quote) === -1) {
      open = quote;
    }
    return maskEnvContent(line, revealKeys);
  });
}

/** Per-line PEM membership of one whole file, decided on the host in one pass: every marker of every
 *  line (`-----BEGIN|END <label>-----`, any number per line, joined to its neighbours or not) is read
 *  in order; a private-key BEGIN opens a block, its END closes it, an unterminated one runs to EOF,
 *  and a certificate's markers change nothing. A line is secret when any part of it inside a block
 *  holds base64 text, so marker lines stay visible. NULs become spaces first and both tools run in
 *  the C locale, so no binary byte or invalid UTF-8 hides a marker. Prints one line: the secret
 *  ranges and the line count read (`3-4 9-12 =57`), or `x =57` past `MAX_PEM_SECRET_RANGES`. */
const PEM_MEMBERSHIP_AWK = String.raw`function content(s,  t) { t = s; gsub(/\\n/, "", t); return t ~ /[A-Za-z0-9+=\/]/ }
function flush() { if (first > 0) { if (++count > cap) over = 1; else ranges = ranges first "-" last " " } first = 0 }
{ secret = 0
  if (index($0, "-----") == 0) { secret = inside && content($0) }
  else { k = split($0, part, /-----+/)
    for (i = 1; i <= k; i++) {
      if (i > 1 && i < k && part[i] ~ /^(BEGIN|END) [A-Z0-9 ]+$/) {
        if (part[i] ~ /^BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?$/) inside = 1
        else if (part[i] ~ /^END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?$/) inside = 0
      } else if (inside && content(part[i])) secret = 1 } }
  if (secret) { if (first > 0 && last == NR - 1) last = NR; else { flush(); first = NR; last = NR } } }
END { flush(); if (over) printf "x =%d\n", NR; else printf "%s=%d\n", ranges, NR }`;

/** Shell text printing the PEM membership of the file `fileRef` names. */
function pemMembershipScript(fileRef: string): string {
  return `{ LC_ALL=C tr '\\000' ' ' < ${fileRef}; } 2>/dev/null | LC_ALL=C awk -v cap=${MAX_PEM_SECRET_RANGES} ${shq(PEM_MEMBERSHIP_AWK)}`;
}

interface PemMembership {
  /** Lines the pass read; null when it failed, was cut off or passed the cap. */
  total: number | null;
  /** Whether line `n` of the file is masked: a secret line, any line past `total`, every line when
   *  the pass gave no usable answer. */
  isSecret: (n: number) => boolean;
}

const PEM_MEMBERSHIP = /^((?:\d+-\d+ )*)=(\d+)$/;

function parsePemMembership(text: string | null): PemMembership {
  const match = PEM_MEMBERSHIP.exec(text?.trim() ?? '');
  const ranges = (match?.[1] ?? '')
    .split(' ')
    .filter((range) => range !== '')
    .map((range) => range.split('-').map(Number));
  if (match === null || ranges.length > MAX_PEM_SECRET_RANGES) {
    return { total: null, isSecret: () => true };
  }
  const total = Number(match[2]);
  return {
    total,
    isSecret: (n) =>
      n < 1 || n > total || ranges.some(([start = 0, end = 0]) => n >= start && n <= end),
  };
}

/** Which side of the NUL the membership sits on: the side a too-long stream keeps (`tail` keeps
 *  its end, `head` and `cat` their start), so a cut can drop read lines but never the membership. */
type MembershipSide = 'first' | 'last';

/** The last line a tail read prints: the membership's line count, or `--lines`' B when that is
 *  lower or the count is unknown. The shell computes the same `e` before it reads. */
function tailReadEnd(range: LineRange | null, total: number | null): number {
  const t = total ?? 0;
  if (range === null) {
    return t;
  }
  return t > 0 && t < range.end ? t : range.end;
}

/** The remote read for head/tail: the whole file's PEM membership, taken first, then the lines, a
 *  NUL between them. A tail read stops at the membership's last line (`tailReadEnd`), so its lines
 *  are numbered back from that line even after the transport cut its front; an env-shaped `--lines`
 *  read starts at line 1 (its masking needs every value from its start). A range is cut with
 *  `head | tail -n +A`, never `sed`: busybox sed counts a NUL as a line break, so its line numbers
 *  would drift from the membership's. With no usable count, tail runs as asked and every line it
 *  prints is masked. The exit status is the read's. */
function textReadCommand(
  path: string,
  range: LineRange | null,
  count: string,
  side: MembershipSide,
): string {
  let read: string;
  if (range === null) {
    read =
      side === 'first'
        ? `head -n ${shq(count)} -- "$p"`
        : `t=\${m##*=}; case $t in ''|0|*[!0-9]*) tail -n ${shq(count)} -- "$p" ;; *) head -n "$t" -- "$p" | tail -n ${shq(count)} ;; esac`;
  } else {
    const end = side === 'first' ? String(range.end) : '"$e"';
    const lines = isEnvFile(path)
      ? `head -n ${end} -- "$p"`
      : `if [ -f "$p" ]; then head -n ${end} -- "$p" | tail -n +${range.start}; else head -n 1 -- "$p"; exit 1; fi`;
    read =
      side === 'first'
        ? lines
        : `t=\${m##*=}; e=${range.end}; case $t in ''|0|*[!0-9]*) ;; *) [ "$t" -lt "$e" ] && e=$t ;; esac; ${lines}`;
  }
  const membership = `m=$(${pemMembershipScript('"$p"')})`;
  const script =
    side === 'first'
      ? [`p=${shq(path)}`, membership, `printf '%s\\0' "$m"`, read].join('; ')
      : [`p=${shq(path)}`, membership, read, 'rc=$?', `printf '\\0%s' "$m"`, 'exit $rc'].join('; ');
  return shellJoin(['sh', '-c', script]);
}

/** Output of a read split into the lines and the membership (null when the NUL was cut off). */
function splitMembership(
  text: string,
  side: MembershipSide,
): { body: string; membership: string | null } {
  const at = side === 'first' ? text.indexOf('\0') : text.lastIndexOf('\0');
  if (at === -1) {
    return { body: text, membership: null };
  }
  return side === 'first'
    ? { body: text.slice(at + 1), membership: text.slice(0, at) }
    : { body: text.slice(0, at), membership: text.slice(at + 1) };
}

/** A read's text as lines, without the empty string a final newline leaves. */
function readLines(body: string): string[] {
  const lines = body.split('\n');
  if (lines.at(-1) === '') {
    lines.pop();
  }
  return lines;
}

interface FilesCatResult {
  found: boolean;
  truncated: boolean;
  size_bytes: number | null;
  masked: boolean;
  content: string | null;
}

/** `files cat`'s `truncated` also covers a `content` that `--max-bytes` (or the transport) cut. */
function recountCat(before: unknown, after: unknown, sourceCut: boolean): unknown {
  if (typeof after !== 'object' || after === null || !Object.hasOwn(after, 'truncated')) {
    return after;
  }
  const content = (after as { content?: unknown }).content;
  const original = (before as { content?: unknown } | null)?.content;
  return sourceCut || content !== original ? { ...after, truncated: true } : after;
}

const filesCat: OpSpec<FilesCatResult> = {
  group: 'files',
  name: 'cat',
  summary: `Read a file (size-guarded at ${FILE_CAT_MAX_BYTES} bytes); .env-shaped files are masked unless --reveal names the key.`,
  args: [
    arg('path', 'positional', true, 'Remote file path — must be on files-allowlist.toml.'),
    arg(
      'reveal',
      'flag',
      false,
      'Comma-separated key names to unmask (env files only) — each must clear the hardcoded secret-pattern denylist and be on reveal-allowlist.toml.',
    ),
    LINES_ARG,
  ],
  mutating: false,
  exposes: 'content',
  exposeStderr: false,
  timeoutSec: FILE_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [
    { kind: 'path', scope: 'files', argName: 'path' },
    { kind: 'reveal-keys', argName: 'reveal' },
  ],
  recount: recountCat,
  buildRemote: (ctx) => {
    const path = reqStr(ctx, 'path');
    const read =
      lineRangeOf(ctx) === null
        ? 'cat "$p"'
        : `m=$(${pemMembershipScript('"$p"')}); printf '%s\\0' "$m"; cat "$p"`;
    const script = [
      `p=${shq(path)}`,
      'if [ ! -f "$p" ]; then echo __NOT_FOUND__; exit 0; fi',
      'sz=$(wc -c < "$p")',
      `if [ "$sz" -gt ${FILE_CAT_MAX_BYTES} ]; then echo "__TOO_LARGE__:$sz"; else ${read}; fi`,
    ].join('; ');
    return shellJoin(['sh', '-c', script]);
  },
  shape: (parsed, ctx) => {
    const text = parsed as string;
    const trimmed = text.trim();
    if (trimmed === '__NOT_FOUND__') {
      return { found: false, truncated: false, size_bytes: null, masked: false, content: null };
    }
    const tooLarge = /^__TOO_LARGE__:(\d+)/.exec(trimmed);
    if (tooLarge) {
      const size = tooLarge[1];
      return {
        found: true,
        truncated: true,
        size_bytes: size !== undefined ? Number.parseInt(size, 10) : null,
        masked: false,
        content: null,
      };
    }
    const path = reqStr(ctx, 'path');
    const shouldMask = isEnvFile(path);
    const range = lineRangeOf(ctx);
    if (range !== null) {
      const split = splitMembership(text, 'first');
      const membership = parsePemMembership(split.membership);
      const lines = readLines(split.body);
      const shown = shouldMask ? maskEnvLines(lines, revealKeysOf(ctx, 'reveal')) : lines;
      const content = shown
        .slice(range.start - 1, range.end)
        .map((line, index) => (membership.isSecret(range.start + index) ? MASK : line))
        .join('\n');
      return {
        found: true,
        truncated: false,
        size_bytes: Buffer.byteLength(content, 'utf8'),
        masked: shouldMask,
        content,
      };
    }
    return {
      found: true,
      truncated: false,
      size_bytes: Buffer.byteLength(text, 'utf8'),
      masked: shouldMask,
      content: shouldMask ? maskEnvContent(text, revealKeysOf(ctx, 'reveal')) : text,
    };
  },
};

interface FilesTailResult {
  lines: string[];
  lines_returned: number;
}

/** The lines of a file read by `tail`/`head`, numbered as in the file: from line 1 (head, and any
 *  env-shaped `--lines` read), from A (a plain file's `--lines` on head), or back from the last line
 *  the read printed (tail, which the host stopped at `tailReadEnd`). Env-shaped files are masked
 *  as their whole file masks them (every line, should a front cut have taken their line 1), then
 *  every line the file's PEM membership calls secret. */
function shapeTextLines(
  text: string,
  path: string,
  range: LineRange | null,
  side: MembershipSide,
): Premasked<FilesTailResult> {
  const split = splitMembership(text, side);
  const membership = parsePemMembership(split.membership);
  const raw = readLines(split.body);
  const env = isEnvFile(path);
  const shown = !env
    ? raw
    : range === null
      ? readLines(maskEnvContent(split.body, new Set()))
      : maskEnvLines(raw, new Set());
  const first =
    side === 'last'
      ? tailReadEnd(range, membership.total) - raw.length + 1
      : range !== null && !env
        ? range.start
        : 1;
  const lostStart = env && range !== null && first !== 1;
  const lines: string[] = [];
  let masked = 0;
  shown.forEach((line, index) => {
    const n = first + index;
    const trimmed = line.trimEnd();
    if (trimmed.length === 0 || (range !== null && (n < range.start || n > range.end))) {
      return;
    }
    const out = lostStart || membership.isSecret(n) ? MASK : trimmed;
    masked += out === trimmed ? 0 : 1;
    lines.push(out);
  });
  return new Premasked({ lines, lines_returned: lines.length }, masked);
}

const filesTail: OpSpec<FilesTailResult> = {
  group: 'files',
  name: 'tail',
  summary: 'Tail N lines of a file.',
  args: [
    arg('path', 'positional', true, 'Remote file path — must be on files-allowlist.toml.'),
    arg('n', 'flag', false, `Number of lines (default ${DEFAULT_LOG_TAIL}).`),
    LINES_ARG,
  ],
  mutating: false,
  exposes: 'content',
  timeoutSec: FILE_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'path' }],
  truncateKeeps: 'tail',
  capLines,
  recount: recountLines,
  buildRemote: (ctx) => {
    const range = lineRangeOf(ctx);
    const count = range === null ? optStr(ctx, 'n', String(DEFAULT_LOG_TAIL)) : '';
    return textReadCommand(reqStr(ctx, 'path'), range, count, 'last');
  },
  shape: (parsed, ctx) =>
    shapeTextLines(parsed as string, reqStr(ctx, 'path'), lineRangeOf(ctx), 'last'),
};

function boundedLineCount(ctx: OpContext, name: string, fallback: number, max: number): number {
  const raw = optStrOrNull(ctx, name);
  if (raw === null) {
    return fallback;
  }
  const value = /^\d+$/.test(raw) ? Number.parseInt(raw, 10) : 0;
  if (value < 1 || value > max) {
    throw new OpError(
      'INVALID_ARGS',
      `--${name} must be a whole number from 1 to ${max} (got '${raw}')`,
    );
  }
  return value;
}

const filesHead: OpSpec<FilesTailResult> = {
  group: 'files',
  name: 'head',
  summary: `First N lines of a file (default ${DEFAULT_HEAD_LINES}, at most ${MAX_HEAD_LINES}); .env-shaped files are masked like files tail.`,
  args: [
    arg('path', 'positional', true, 'Remote file path — must be on files-allowlist.toml.'),
    arg('n', 'flag', false, `Number of lines (default ${DEFAULT_HEAD_LINES}).`),
    LINES_ARG,
  ],
  mutating: false,
  exposes: 'content',
  timeoutSec: FILE_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'path' }],
  capLines,
  recount: recountLines,
  buildRemote: (ctx) => {
    const range = lineRangeOf(ctx);
    const count =
      range === null ? String(boundedLineCount(ctx, 'n', DEFAULT_HEAD_LINES, MAX_HEAD_LINES)) : '';
    return textReadCommand(reqStr(ctx, 'path'), range, count, 'first');
  },
  shape: (parsed, ctx) =>
    shapeTextLines(parsed as string, reqStr(ctx, 'path'), lineRangeOf(ctx), 'first'),
};

/** Private-key-shaped file names `files grep` never reads, however the pattern matches. */
const GREP_SKIPPED_NAMES = [
  '*.pem',
  '*.key',
  '*.p12',
  '*.pfx',
  'id_rsa*',
  'id_ed25519*',
  'id_ecdsa*',
];

const NOT_FOUND_MARKER = '__NOT_FOUND__';
const ESCAPE_MARKER = '__ESCAPE__';

/** A pattern or glob rides one quoted argv slot, so only what no quoting can carry is refused:
 *  NUL, and a line break (grep reads each line of a pattern as another pattern). */
function assertSearchText(op: string, flag: string, value: string, maxChars: number): void {
  if (/[\0\r\n]/.test(value)) {
    throw new OpError(
      'INVALID_ARGS',
      `${op}: ${flag} contains a NUL or line-break character (got ${JSON.stringify(value)})`,
      { hint: `Pass ${flag} on one line.` },
    );
  }
  if (value.length > maxChars) {
    throw new OpError(
      'INVALID_ARGS',
      `${op}: ${flag} is ${value.length} characters; the limit is ${maxChars}`,
      {
        hint: `Shorten ${flag} to at most ${maxChars} characters.`,
      },
    );
  }
}

/** Resolves the root on the host and refuses it unless it still lies under an allowlisted entry
 *  there: a symlink (the root itself or a parent) cannot lead a search out of the allowlist. The
 *  search then runs on the resolved path, and `find` never follows a link below it. */
function searchRootScript(path: string, alias: string): string {
  const entries = (loadFilesAllowlist()[alias] ?? []).filter((entry) => entry !== '/');
  return [
    `p=${shq(path)}`,
    `if [ ! -e "$p" ]; then echo ${NOT_FOUND_MARKER}; exit 0; fi`,
    `r=$(realpath -- "$p") || { echo ${NOT_FOUND_MARKER}; exit 0; }`,
    'ok=0',
    `for a in ${entries.map(shq).join(' ') || "''"}; do ra=$(realpath -- "$a" 2>/dev/null) || continue; case "$r" in "$ra"|"$ra"/*) ok=1;; esac; done`,
    `if [ "$ok" != 1 ]; then echo ${ESCAPE_MARKER}; exit 0; fi`,
  ].join('; ');
}

interface FilesGrepResult {
  found: boolean;
  lines: string[];
  lines_returned: number;
  truncated: boolean;
}

/** Env-shaped basenames, the shell twin of `isEnvFile` (matched on the lower-cased basename). */
const ENV_FILE_CASE = '*.env*|*.vars|*.secrets|credentials*|*.pem|id_*';

/** Run per file, so every block of grep output arrives behind the path it came from (`path NUL
 *  lines NUL whole NUL membership NUL`) and nothing has to split a path out of a line: `$1` is the
 *  pattern, the rest are files. `whole` is empty except for an env-shaped file, where it is the file
 *  itself (its first `FILE_CAT_MAX_BYTES`, base64 on one line): a matched line inside a multi-line
 *  value can only be masked knowing every line above it. `membership` is the whole file's PEM
 *  membership (`pemMembershipScript`), so a matched key body line is masked whether or not its BEGIN
 *  matched too. A file holding a NUL is skipped as binary, as GNU grep's -I already does: busybox
 *  grep reads past -I and counts a NUL as a line break, so its line numbers would drift from the
 *  membership's. A NUL never occurs in a path or in a text line. */
function grepPerFileScript(flags: string[]): string {
  return [
    'p=$1',
    'shift',
    [
      `for f do out=$(grep ${shellJoin(flags)} -e "$p" -- "$f" | head -n ${MAX_GREP_MATCH_LINES + 1})`,
      '[ -n "$out" ] || continue',
      `case $(tr -dc '\\000' < "$f" | wc -c) in *[1-9]*) continue ;; esac`,
      `case "$(printf '%s' "\${f##*/}" | tr 'A-Z' 'a-z')" in ${ENV_FILE_CASE}) whole=$(head -c ${FILE_CAT_MAX_BYTES} -- "$f" | base64 | tr -d '\\n') ;; *) whole='' ;; esac`,
      `pem=$(${pemMembershipScript('"$f"')})`,
      `printf '%s\\0%s\\n\\0%s\\0%s\\n\\0' "$f" "$out" "$whole" "$pem"`,
      'done',
    ].join('; '),
  ].join('; ');
}

/** `12:text` (a match), `12-text` (context) or `--` (between context groups) of one file. */
const GREP_FILE_LINE = /^(\d+)([:-])(.*)$/s;

/** One file's grep lines, parsed (null for a `--` separator). */
function grepBlockLines(block: string): (RegExpExecArray | null)[] {
  return block
    .split('\n')
    .filter((line) => line.length > 0)
    .map((line) => GREP_FILE_LINE.exec(line));
}

/** One file's lines back in `path:12:text` form, masked: an env-shaped file line by line as
 *  `maskEnvLines` masks the whole file (a line past what arrived of it is masked whole), then every
 *  line that file's own PEM membership calls secret. */
function maskGrepGroup(path: string, block: string, whole: string, membership: string): string[] {
  const parsed = grepBlockLines(block);
  const envLines = isEnvFile(path)
    ? maskEnvLines(Buffer.from(whole, 'base64').toString('utf8').split('\n'), new Set())
    : null;
  const texts = parsed.map((match) => {
    const text = match?.[3] ?? '';
    if (envLines === null || match === null) {
      return text;
    }
    return envLines[Number(match[1]) - 1] ?? MASK;
  });
  const pem = parsePemMembership(membership);
  return parsed.map((match, index) => {
    if (match === null) {
      return '--';
    }
    const text = pem.isSecret(Number(match[1])) ? MASK : texts[index];
    return `${path}${match[2]}${match[1]}${match[2]}${text}`;
  });
}

/** The whole answer as grep's own `path:12:text` lines, each file's block masked as one group, and
 *  the same lines unmasked (to count what masking changed). */
function grepLines(text: string): { lines: string[]; unmasked: string[] } {
  const parts = text.split('\0');
  const lines: string[] = [];
  const unmasked: string[] = [];
  for (let i = 0; i + 1 < parts.length; i += 4) {
    const path = parts[i] ?? '';
    const block = parts[i + 1] ?? '';
    lines.push(...maskGrepGroup(path, block, parts[i + 2] ?? '', parts[i + 3] ?? ''));
    unmasked.push(
      ...grepBlockLines(block).map((match) =>
        match === null ? '--' : `${path}${match[2]}${match[1]}${match[2]}${match[3]}`,
      ),
    );
  }
  return { lines, unmasked };
}

function refusedSearchRoot(op: string, ctx: OpContext): OpError {
  return new OpError(
    'VALIDATION_ERROR',
    `${op}: '${reqStr(ctx, 'path')}' resolves outside every files-allowlist.toml root for alias '${ctx.alias}' (a symlink leads out of it), so nothing was read`,
    {
      hint: 'Search the real directory, and have a human declare it with setup files-allowlist scaffold if it is meant to be searchable.',
    },
  );
}

const filesGrep: OpSpec<FilesGrepResult> = {
  group: 'files',
  name: 'grep',
  summary: `Search text files under an allowlisted root for an extended regex (at most ${MAX_GREP_MATCH_LINES} lines; binary and private-key files skipped); env-file lines are masked.`,
  args: [
    arg(
      'path',
      'positional',
      true,
      'Remote directory or file — must be on, or under, a files-allowlist.toml entry.',
    ),
    arg(
      'pattern',
      'positional',
      true,
      `Extended regex, at most ${MAX_FILES_GREP_PATTERN_CHARS} characters, one line.`,
    ),
    arg(
      'context',
      'flag',
      false,
      `Lines of context either side of a match (0 to ${MAX_GREP_CONTEXT_LINES}).`,
    ),
  ],
  mutating: false,
  exposes: 'content',
  timeoutSec: FILE_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'path', within: true }],
  capLines,
  recount: recountLines,
  buildRemote: (ctx) => {
    const pattern = reqStr(ctx, 'pattern');
    assertSearchText('files grep', 'pattern', pattern, MAX_FILES_GREP_PATTERN_CHARS);
    const rawContext = optStrOrNull(ctx, 'context');
    const context = rawContext === null ? 0 : Number(rawContext);
    if (!Number.isInteger(context) || context < 0 || context > MAX_GREP_CONTEXT_LINES) {
      throw new OpError(
        'INVALID_ARGS',
        `--context must be a whole number from 0 to ${MAX_GREP_CONTEXT_LINES} (got '${rawContext}')`,
      );
    }
    const skipped = GREP_SKIPPED_NAMES.flatMap((name) => ['!', '-name', name]);
    const grepFlags = context > 0 ? ['-InE', '-C', String(context)] : ['-InE'];
    const search = `find "$r" -type f ${shellJoin(skipped)} -exec sh -c ${shq(grepPerFileScript(grepFlags))} sh ${shq(pattern)} {} +`;
    return niced(
      shellJoin([
        'sh',
        '-c',
        [
          searchRootScript(reqStr(ctx, 'path'), ctx.alias),
          `${search} | head -n ${MAX_GREP_MATCH_LINES + 1}`,
        ].join('; '),
      ]),
    );
  },
  shape: (parsed, ctx) => {
    const text = parsed as string;
    const marker = text.trim();
    if (marker === NOT_FOUND_MARKER) {
      return { found: false, lines: [], lines_returned: 0, truncated: false };
    }
    if (marker === ESCAPE_MARKER) {
      throw refusedSearchRoot('files grep', ctx);
    }
    const all = grepLines(text);
    const lines = all.lines.slice(0, MAX_GREP_MATCH_LINES);
    return new Premasked(
      {
        found: true,
        lines,
        lines_returned: lines.length,
        truncated: all.lines.length > MAX_GREP_MATCH_LINES,
      },
      lines.filter((line, index) => line !== all.unmasked[index]).length,
    );
  },
};

interface FilesFindResult {
  found: boolean;
  paths: string[];
  paths_returned: number;
  truncated: boolean;
}

const filesFind: OpSpec<FilesFindResult> = {
  group: 'files',
  name: 'find',
  summary: `List paths under an allowlisted root, optionally only those whose name matches a glob (at most ${MAX_FIND_RESULTS} paths; symlinks are not followed).`,
  args: [
    arg(
      'path',
      'positional',
      true,
      'Remote directory — must be on, or under, a files-allowlist.toml entry.',
    ),
    arg(
      'name',
      'flag',
      false,
      `Glob for the file name, at most ${MAX_FIND_NAME_CHARS} characters, one line.`,
    ),
  ],
  mutating: false,
  exposes: 'metadata',
  timeoutSec: FILE_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'path', within: true }],
  buildRemote: (ctx) => {
    const name = optStrOrNull(ctx, 'name');
    if (name !== null) {
      assertSearchText('files find', '--name', name, MAX_FIND_NAME_CHARS);
    }
    const nameTest = name === null ? '' : ` -name ${shq(name)}`;
    return niced(
      shellJoin([
        'sh',
        '-c',
        [
          searchRootScript(reqStr(ctx, 'path'), ctx.alias),
          `find "$r"${nameTest} | head -n ${MAX_FIND_RESULTS + 1}`,
        ].join('; '),
      ]),
    );
  },
  shape: (parsed, ctx) => {
    const text = parsed as string;
    const marker = text.trim();
    if (marker === NOT_FOUND_MARKER) {
      return { found: false, paths: [], paths_returned: 0, truncated: false };
    }
    if (marker === ESCAPE_MARKER) {
      throw refusedSearchRoot('files find', ctx);
    }
    const all = text.split('\n').filter((line) => line.length > 0);
    const paths = all.slice(0, MAX_FIND_RESULTS);
    return {
      found: true,
      paths,
      paths_returned: paths.length,
      truncated: all.length > MAX_FIND_RESULTS,
    };
  },
};

interface FilesDownloadResult {
  found: boolean;
  truncated: boolean;
  size_bytes: number | null;
  written: boolean;
  masked: boolean;
  local_path: string | null;
}

const UTF8 = new TextDecoder('utf-8', { fatal: true });

function decodeText(bytes: Buffer): string | null {
  try {
    const text = UTF8.decode(bytes);
    return text.includes('\u0000') ? null : text;
  } catch {
    return null;
  }
}

/** What `files download` writes: a text file gets the same masking `files cat` shows (whole-file
 *  for env-shaped paths, then the scrubber), with `--reveal` keys left as they are; a binary file
 *  (invalid UTF-8 or a NUL byte) is written byte for byte, since rewriting it would corrupt it —
 *  except on an env-shaped path, where its `KEY=` lines are masked on the bytes (read as latin1,
 *  one char per byte, so every other byte is written back unchanged). */
function downloadBytes(
  raw: Buffer,
  path: string,
  alias: string,
  revealKeys: Set<string>,
): { bytes: Buffer; masked: boolean } {
  const text = decodeText(raw);
  if (text === null) {
    if (!isEnvFile(path)) {
      return { bytes: raw, masked: false };
    }
    const latin1 = raw.toString('latin1');
    const envMasked = maskEnvContent(latin1, revealKeys);
    return { bytes: Buffer.from(envMasked, 'latin1'), masked: envMasked !== latin1 };
  }
  const envMasked = isEnvFile(path) ? maskEnvContent(text, revealKeys) : text;
  const scrubbed = scrubText(envMasked, {
    revealKeys,
    extraPatterns: loadScrubExtraPatterns(alias),
  }).value;
  return { bytes: Buffer.from(scrubbed, 'utf8'), masked: scrubbed !== text };
}

/** Writes the decoded bytes straight to local disk and never returns them — this is the
 *  zero-knowledge boundary for `files download`. Earlier versions inlined the whole file
 *  as `content_base64` in the JSON envelope (the caller's tool-result/context), which
 *  defeated `files cat`'s masking for any file downloaded this way, `.env`-shaped or not
 *  (see references/incidents.md §10). Base64 still transits the ssh channel and briefly lives in
 *  this process's memory to decode — that's the same local-process exposure `files cat`
 *  already has before masking runs, not a new one; the fix is that raw content never
 *  crosses back into the envelope that reaches the agent. */
function writeDownloadedFile(localPath: string, bytes: Buffer): void {
  try {
    writeFileSync(localPath, bytes);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new OpError(
      'VALIDATION_ERROR',
      `files download: could not write local file '${localPath}': ${reason}`,
    );
  }
}

const filesDownload: OpSpec<FilesDownloadResult> = {
  group: 'files',
  name: 'download',
  summary: `Read a file as base64 over the existing ssh channel (size-guarded at ${DOWNLOAD_MAX_BYTES} bytes) and write it straight to a local path — no separate scp/sftp process, and the raw content never enters the JSON envelope.`,
  args: [
    arg('path', 'positional', true, 'Remote file path — must be on files-allowlist.toml.'),
    arg('local_path', 'positional', true, 'Local destination path to write the file to.'),
    arg(
      'reveal',
      'flag',
      false,
      'Comma-separated key names written unmasked — same denylist + reveal-allowlist.toml gate as files cat.',
    ),
  ],
  mutating: false,
  exposes: 'content',
  timeoutSec: DOWNLOAD_TIMEOUT_SEC,
  maxStdoutBytes: DOWNLOAD_MAX_STDOUT_BYTES,
  output: 'raw',
  allowlist: [
    { kind: 'path', scope: 'files', argName: 'path' },
    { kind: 'reveal-keys', argName: 'reveal' },
  ],
  buildRemote: (ctx) => {
    const path = reqStr(ctx, 'path');
    const script = [
      `p=${shq(path)}`,
      'if [ ! -f "$p" ]; then echo __NOT_FOUND__; exit 0; fi',
      'sz=$(wc -c < "$p")',
      `if [ "$sz" -gt ${DOWNLOAD_MAX_BYTES} ]; then echo "__TOO_LARGE__:$sz"; else echo "__OK__:$sz"; base64 "$p" | tr -d '\\n'; fi`,
    ].join('; ');
    return shellJoin(['sh', '-c', script]);
  },
  shapeError: (raw) =>
    raw.stdout.length === 0
      ? undefined
      : { written: false, bytes_received: Buffer.byteLength(raw.stdout, 'utf8') },
  shape: (parsed, ctx) => {
    const text = parsed as string;
    const localPath = reqStr(ctx, 'local_path');
    const newlineIndex = text.indexOf('\n');
    const firstLine = newlineIndex === -1 ? text : text.slice(0, newlineIndex);

    if (firstLine === '__NOT_FOUND__') {
      return {
        found: false,
        truncated: false,
        size_bytes: null,
        written: false,
        masked: false,
        local_path: null,
      };
    }
    const tooLarge = DOWNLOAD_HEADER_TOO_LARGE.exec(firstLine);
    if (tooLarge) {
      return {
        found: true,
        truncated: true,
        size_bytes: Number.parseInt(tooLarge[1] ?? '', 10),
        written: false,
        masked: false,
        local_path: null,
      };
    }
    const ok = DOWNLOAD_HEADER_OK.exec(firstLine);
    if (ok?.[1] === undefined) {
      throw new OpError(
        'PARSE_ERROR',
        `files download: the answer for '${reqStr(ctx, 'path')}' does not open with a canonical size header, so nothing was written to '${localPath}'`,
        {
          hint: 'The header must be exactly __OK__:<bytes> with no padding or leading zeros; run it again, and use files tail if the host keeps answering this way.',
        },
      );
    }
    const size = Number.parseInt(ok[1], 10);
    const contentBase64 = newlineIndex === -1 ? '' : text.slice(newlineIndex + 1).trim();
    const raw = Buffer.from(contentBase64, 'base64');
    if (raw.length !== size) {
      throw new OpError(
        'OUTPUT_TOO_LARGE',
        `files download: the host reported ${size} bytes for '${reqStr(ctx, 'path')}' but ${raw.length} arrived, so nothing was written to '${localPath}'`,
        {
          hint: `The read stopped before the whole file arrived (the ceiling is ${DOWNLOAD_MAX_STDOUT_BYTES} bytes of base64, enough for a ${DOWNLOAD_MAX_BYTES}-byte file), or the file changed while it was read; run it again, and use files tail for a file that is still being written.`,
        },
      );
    }
    const { bytes, masked } = downloadBytes(
      raw,
      reqStr(ctx, 'path'),
      ctx.alias,
      revealKeysOf(ctx, 'reveal'),
    );
    writeDownloadedFile(localPath, bytes);
    return {
      found: true,
      truncated: false,
      size_bytes: size,
      written: true,
      masked,
      local_path: localPath,
    };
  },
};

interface FilesDiskUsageResult {
  path: string;
  size_bytes: number | null;
}

const filesDiskUsage: OpSpec<FilesDiskUsageResult> = {
  group: 'files',
  name: 'disk-usage',
  summary: 'Total size in bytes of a remote path (du -sb).',
  args: [arg('path', 'positional', true, 'Remote path — must be on files-allowlist.toml.')],
  mutating: false,
  exposes: 'metadata',
  timeoutSec: FILE_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'path' }],
  buildRemote: (ctx) => niced(shellJoin(['du', '-sb', '--', reqStr(ctx, 'path')])),
  shape: (parsed, ctx) => {
    const entries = parseDu(parsed as string);
    const first = entries[0];
    return { path: reqStr(ctx, 'path'), size_bytes: first ? first.size_bytes : null };
  },
};

// files (mutating)

const DOT_GIT = '__DOT_GIT__';
const DOT_GIT_HINT =
  "A repository's .git holds the config git runs commands from, so no files op writes inside it; change a repository with the git ops, or have a human edit it on the host.";

/** Every files write refuses a destination with a `.git` segment at any depth, in any case. */
function refuseDotGit(op: string, path: string): void {
  if (path.split('/').some((segment) => segment.toLowerCase() === '.git')) {
    throw new OpError(
      'VALIDATION_ERROR',
      `${op}: '${path}' is inside a .git directory; nothing was sent`,
      { hint: DOT_GIT_HINT },
    );
  }
}

/** The same refusal on the host, for a destination that reaches a `.git` directory through a
 *  symlink: `$1` is the resolved path. */
const DOT_GIT_CASE = `case "$1/" in */.[Gg][Ii][Tt]/*) echo ${DOT_GIT}; exit 0 ;; esac`;

/** No `.bak` (this is a general upload, not an in-place config overwrite — unlike `config put`). */
function buildFilesUploadScript(remotePath: string, contentBase64: string): string {
  refuseDotGit('files upload', remotePath);
  const script = [
    `p=${shq(remotePath)}`,
    'q=$(realpath -- "$(dirname -- "$p")" 2>/dev/null) || q=$(dirname -- "$p")',
    `if [ -L "$p" ]; then t=$(realpath -- "$p" 2>/dev/null) || { echo __LINK_UNRESOLVED__; exit 0; }; else t="$q/\${p##*/}"; fi`,
    `set -- "$t"; ${DOT_GIT_CASE}`,
    `printf '%s' ${shq(contentBase64)} | base64 -d > "$p"`,
  ].join('\n');
  return shellJoin(['sh', '-c', script]);
}

function readUploadSource(localPath: string): Buffer {
  try {
    return readFileSync(localPath);
  } catch {
    throw new OpError(
      'VALIDATION_ERROR',
      `files upload: local file '${localPath}' not found or unreadable`,
    );
  }
}

interface FilesUploadResult {
  written: boolean;
  remote_path: string;
}

const filesUpload: OpSpec<FilesUploadResult> = {
  group: 'files',
  name: 'upload',
  summary:
    'Upload a local file to a remote path over the existing ssh channel (base64, no scp/sftp) — destination must be on files-allowlist.toml, no backup, gated by --yes like every other mutating op.',
  args: [
    arg('local_path', 'positional', true, 'Local file path to read and upload.'),
    arg(
      'remote_path',
      'positional',
      true,
      'Destination path on the remote — must be on files-allowlist.toml.',
    ),
    DRY_RUN_ARG,
  ],
  mutating: true,
  exposes: 'none',
  timeoutSec: FILE_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'remote_path' }],
  buildRemote: (ctx) =>
    buildFilesUploadScript(
      reqStr(ctx, 'remote_path'),
      readUploadSource(reqStr(ctx, 'local_path')).toString('base64'),
    ),
  shape: (parsed, ctx) => {
    const marker = (parsed as string).trim();
    if (marker === DOT_GIT) {
      throw new OpError(
        'VALIDATION_ERROR',
        `files upload: '${reqStr(ctx, 'remote_path')}' resolves into a .git directory on the host; nothing was written`,
        { hint: DOT_GIT_HINT },
      );
    }
    if (marker === '__LINK_UNRESOLVED__') {
      throw new OpError(
        'VALIDATION_ERROR',
        `files upload: '${reqStr(ctx, 'remote_path')}' is a symlink the host cannot resolve; nothing was written`,
        { hint: 'Upload to the real path, or have a human remove the dangling link.' },
      );
    }
    return { written: true, remote_path: reqStr(ctx, 'remote_path') };
  },
  plan: (ctx) => {
    const remotePath = reqStr(ctx, 'remote_path');
    return {
      remote_command: buildFilesUploadScript(
        remotePath,
        maskedPayload(readUploadSource(reqStr(ctx, 'local_path'))),
      ),
      undo: `${remotePath} is overwritten in place with no backup; fetch the current file first with sshepherd files download ${ctx.alias} ${remotePath} <local path> if it may be needed again.`,
    };
  },
};

// files sync

interface SyncFile {
  rel: string;
  abs: string;
  size: number;
  /** Octal permission bits of the source file (mode & 0777): setuid, setgid and sticky never travel. */
  mode: string;
}

interface SyncSource {
  root: string;
  dirs: string[];
  files: SyncFile[];
  bytes: number;
}

/** A name that crosses the manifest's `read -r` line intact: no control character, and no blank at
 *  either end (the shell's field splitting would trim it). */
function syncNameCarried(rel: string): boolean {
  for (const char of rel) {
    const code = char.charCodeAt(0);
    if (code < 0x20 || code === 0x7f) {
      return false;
    }
  }
  return rel.trim() === rel;
}

function syncRefusal(message: string, hint: string): OpError {
  return new OpError('VALIDATION_ERROR', `files sync: ${message}; nothing was sent`, { hint });
}

function syncMaxBytes(ctx: OpContext): number {
  const raw = optStrOrNull(ctx, 'max-size');
  if (raw === null) {
    return FILES_SYNC_DEFAULT_MAX_BYTES;
  }
  const value = /^\d{1,12}$/.test(raw) ? Number(raw) : Number.NaN;
  if (!Number.isInteger(value) || value < 1 || value > FILES_SYNC_MAX_BYTES_CEILING) {
    throw new OpError(
      'INVALID_ARGS',
      `files sync: --max-size must be a whole number of bytes from 1 to ${FILES_SYNC_MAX_BYTES_CEILING} (got '${raw}')`,
    );
  }
  return value;
}

/** Walks the local source: directories parent first, regular files, and symlinks that resolve
 *  inside the source (a file link is sent as the file it names, a directory link is walked once).
 *  A link leading out of the source, a dangling link, a device, socket or pipe is refused, as is a
 *  name the manifest cannot carry; the walk stops at the entry and byte limits. */
function walkSyncSource(localPath: string, maxBytes: number): SyncSource {
  let root: string;
  try {
    root = realpathSync(localPath);
  } catch {
    throw syncRefusal(
      `local directory '${localPath}' not found or unreadable`,
      'Pass an existing local directory.',
    );
  }
  if (!statSync(root).isDirectory()) {
    throw syncRefusal(
      `'${localPath}' is not a directory`,
      'Pass a directory; files upload sends one file.',
    );
  }
  const source: SyncSource = { root, dirs: [], files: [], bytes: 0 };
  const visited = new Set<string>([root]);
  const inside = (real: string): boolean => real === root || real.startsWith(`${root}${sep}`);
  const walk = (dir: string, prefix: string): void => {
    for (const name of readdirSync(dir).sort()) {
      const rel = prefix === '' ? name : `${prefix}/${name}`;
      if (!syncNameCarried(rel)) {
        throw syncRefusal(
          `the source holds a name the manifest cannot carry (${JSON.stringify(rel)})`,
          'Rename it: control characters and blanks at either end of a path are refused.',
        );
      }
      if (name.toLowerCase() === '.git') {
        throw syncRefusal(
          `the source holds a .git directory ('${rel}')`,
          `${DOT_GIT_HINT} Sync a tree without it.`,
        );
      }
      const path = join(dir, name);
      let real = path;
      if (lstatSync(path).isSymbolicLink()) {
        try {
          real = realpathSync(path);
        } catch {
          throw syncRefusal(
            `'${rel}' is a symlink that leads nowhere`,
            'Remove the dangling link or point it inside the source.',
          );
        }
        if (!inside(real)) {
          throw syncRefusal(
            `'${rel}' is a symlink that leads outside the source directory`,
            'Copy what it names into the source, or remove the link; a link out of the source is never followed.',
          );
        }
      }
      const stat = statSync(real);
      if (stat.isDirectory()) {
        if (visited.has(real)) {
          throw syncRefusal(
            `'${rel}' links back to a directory already in the source`,
            'Remove the looping symlink.',
          );
        }
        visited.add(real);
        source.dirs.push(rel);
        walk(real, rel);
      } else if (stat.isFile()) {
        source.files.push({
          rel,
          abs: real,
          size: stat.size,
          mode: (stat.mode & 0o777).toString(8),
        });
        source.bytes += stat.size;
        if (source.bytes > maxBytes) {
          throw syncRefusal(
            `the source is over ${maxBytes} bytes`,
            `Sync a smaller directory, or raise --max-size (at most ${FILES_SYNC_MAX_BYTES_CEILING}).`,
          );
        }
      } else {
        throw syncRefusal(
          `'${rel}' is not a regular file or directory`,
          'Remove the device, socket or pipe from the source.',
        );
      }
      if (source.dirs.length + source.files.length > FILES_SYNC_MAX_ENTRIES) {
        throw syncRefusal(
          `the source holds more than ${FILES_SYNC_MAX_ENTRIES} files and directories`,
          'Sync its subdirectories one at a time.',
        );
      }
    }
  };
  walk(root, '');
  return source;
}

function sha256File(path: string): string {
  const hasher = new Bun.CryptoHasher('sha256');
  const fd = openSync(path, 'r');
  try {
    const buffer = Buffer.alloc(FILES_SYNC_CHUNK_BYTES);
    for (let read = readSync(fd, buffer); read > 0; read = readSync(fd, buffer)) {
      hasher.update(buffer.subarray(0, read));
    }
  } finally {
    closeSync(fd);
  }
  return hasher.digest('hex');
}

/** One line per directory (`d <index> - - <rel>`) then per file (`f <index> <sha256> <mode> <rel>`):
 *  the path is the last field, so `read -r k i h m p` keeps any blank inside it, and the apply step
 *  reports an entry by `<k><index>` (`f12`, `d3`), never by its path. */
function syncManifest(source: SyncSource, hashes: string[]): string {
  return [
    ...source.dirs.map((rel, index) => `d ${index} - - ${rel}`),
    ...source.files.map((file, index) => `f ${index} ${hashes[index]} ${file.mode} ${file.rel}`),
  ]
    .map((line) => `${line}\n`)
    .join('');
}

const SYNC_MARKERS: Record<string, [string, string]> = {
  __NOT_DIR__: [
    'the destination exists and is not a directory',
    'Pass a directory path on the host.',
  ],
  __NO_PARENT__: [
    "the destination's parent directory does not exist on the host",
    'Create the parent first, or sync into an existing directory.',
  ],
  __ESCAPE__: [
    'the destination resolves outside every files-allowlist.toml root for the alias (a symlink leads out of it)',
    'Sync into the real directory, and have a human declare it with setup files-allowlist scaffold.',
  ],
  [DOT_GIT]: ['the destination resolves into a .git directory on the host', DOT_GIT_HINT],
  __UNSAFE_UNCHECKED__: [
    'the host could not check who else can write the directories the sync writes through (find or xargs -0 failed there), so nothing was written',
    'Read the directories with files ls; the host needs find and xargs with -0 (GNU findutils or BusyBox).',
  ],
  __STAGE_GONE__: [
    'the staged files vanished from the host before they were applied',
    'Run it again; something on the host cleared its /tmp.',
  ],
};

/** Resolves the destination on the host (its parent, when it does not exist yet) and refuses it
 *  unless it lies under an allowlisted root there; leaves `$r` (resolved) and `$new`. */
function syncDestLines(dest: string, alias: string): string[] {
  const entries = (loadFilesAllowlist()[alias] ?? []).filter((entry) => entry !== '/');
  return [
    `d=${shq(dest)}`,
    'if [ -e "$d" ] || [ -L "$d" ]; then [ -d "$d" ] || { echo __NOT_DIR__; exit 0; }; r=$(realpath -- "$d") || { echo __ESCAPE__; exit 0; }; new=0',
    'else q=$(dirname "$d"); [ -d "$q" ] || { echo __NO_PARENT__; exit 0; }; r=$(realpath -- "$q") || { echo __ESCAPE__; exit 0; }; case $r in */) ;; *) r="$r/" ;; esac; r="$r$(basename "$d")"; new=1; fi',
    'ok=0',
    `for a in ${entries.map(shq).join(' ') || "''"}; do ra=$(realpath -- "$a" 2>/dev/null) || continue; case "$r" in "$ra"|"$ra"/*) ok=1;; esac; done`,
    '[ "$ok" = 1 ] || { echo __ESCAPE__; exit 0; }',
    `set -- "$r"; ${DOT_GIT_CASE}`,
  ];
}

function syncStageDir(runId: string): string {
  return `/tmp/sshepherd-sync-${runId}`;
}

/** Prints `same <index>` for every manifest file the destination already holds byte for byte. */
function syncCompareScript(stage: string, dest: string, alias: string): string {
  return shellJoin([
    'sh',
    '-c',
    [
      `S=${shq(stage)}`,
      '[ -f "$S/m" ] || { echo __STAGE_GONE__; exit 0; }',
      ...syncDestLines(dest, alias),
      '[ "$new" = 0 ] || exit 0',
      'while IFS=" " read -r k i h m p; do',
      '[ "$k" = f ] || continue',
      't="$r/$p"',
      'if [ -f "$t" ] && [ ! -L "$t" ]; then set -- $(sha256sum < "$t"); if [ "$1" = "$h" ]; then printf "same %s\\n" "$i"; fi; fi',
      'done < "$S/m"',
      'exit 0',
    ].join('\n'),
  ]);
}

/** Directories the apply step writes through that a user other than the ssh login (or root) could
 *  swap for a symlink, or plant an entry in, mid-run. The destination and every manifest directory
 *  that already exists are written INTO, so any group or other write bit makes them unsafe, sticky
 *  or not (a sticky bit stops a rename of another's entry, never a new entry under a name the sync
 *  is about to use). The ancestors are only walked through, so there a sticky bit is enough: the
 *  next component down is itself checked to belong to the login or root, and sticky keeps anyone
 *  else from renaming it. Owned by another uid is unsafe everywhere. One `find` per list; prints
 *  `unsafes <count>` and the first `FILES_SYNC_MAX_LISTED_PATHS` as `unsafe <path>`. */
const SYNC_UNSAFE_DIRS = [
  'me=$(id -u)',
  `{ a=\${r%/*}; [ -n "$a" ] || a=/`,
  `while :; do printf "%s\\n" "$a"; [ "$a" = / ] && break; a=\${a%/*}; [ -n "$a" ] || a=/; done`,
  `} | tr '\\n' '\\000' | xargs -0 sh -c 'find "$@" -maxdepth 0 -type d \\( \\( ! -user "$0" ! -user 0 \\) -o \\( -perm -0002 ! -perm -1000 \\) -o \\( -perm -0020 ! -perm -1000 \\) \\) -print' "$me" > "$S/u" || { echo __UNSAFE_UNCHECKED__; exit 0; }`,
  'if [ "$new" = 0 ]; then',
  '{ printf "%s\\n" "$r"; while IFS=" " read -r k i h m p; do if [ "$k" = d ] && [ -d "$r/$p" ]; then printf "%s\\n" "$r/$p"; fi; done < "$S/m"',
  `} | tr '\\n' '\\000' | xargs -0 sh -c 'find "$@" -maxdepth 0 -type d \\( \\( ! -user "$0" ! -user 0 \\) -o -perm -0002 -o -perm -0020 \\) -print' "$me" >> "$S/u" || { echo __UNSAFE_UNCHECKED__; exit 0; }`,
  'fi',
  `if [ -s "$S/u" ]; then echo "unsafes $(wc -l < "$S/u")"; head -n ${FILES_SYNC_MAX_LISTED_PATHS} "$S/u" | sed "s/^/unsafe /"; exit 0; fi`,
];

/** Resolves `$t`'s directory physically (`cd -P`, a builtin) into `$x`, the path to write or read,
 *  and prints `outside <ref>` (status 1) when it is not under the destination's real path. */
const SYNC_PHYSICAL = [
  `phys() { cd -P "\${t%/*}" 2>/dev/null || return 2; x="$PWD/\${t##*/}"; cd /`,
  'case "$x" in "$rp"*) [ ! -L "$x" ] && return 0 ;; esac; printf "outside %s\\n" "$f"; return 1; }',
];

/** The change itself, run under the alias's remote lock: every staged file's sha256 checked (one
 *  `sha256sum` over the stage), every destination entry checked for a symlink or a type conflict,
 *  every directory it writes through checked for another writer (`SYNC_UNSAFE_DIRS`), all before
 *  anything is written. Then each directory made (under the login's umask) and each staged file
 *  written into a fresh temp file that `mktemp` created exclusively (O_EXCL, a random name) beside
 *  its target, under umask 077, and renamed over it; the temp is written only while it is still a
 *  regular file and never a symlink, so nothing planted under a predictable name is followed. A new
 *  file takes the source's permission bits, an overwritten one keeps its owner, group and
 *  permission bits (read with `stat`, set on the temp with `chown -h` + chmod before the rename).
 *  Every write and the final sha256 pass go through the physical path and refuse one outside the
 *  destination's real path. Every entry is reported by its manifest ref, never its path, so the
 *  report stays a few bytes per file: `add|over|fail|mismatch|conflict|outside <ref>`,
 *  `badstage <index>`, `unsafes`/`unsafe`, then `__DONE__`. The stage and an unrenamed temp are
 *  removed on exit, a hangup, an interrupt, a TERM or a broken pipe included. */
function syncApplyScript(stage: string, dest: string, alias: string): string {
  return shellJoin([
    'sh',
    '-c',
    [
      `S=${shq(stage)}`,
      'n=',
      `trap 'rm -rf "$S"; [ -z "$n" ] || rm -f -- "$n"' EXIT`,
      "trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 141' PIPE",
      '[ -f "$S/m" ] || { echo __STAGE_GONE__; exit 0; }',
      ...syncDestLines(dest, alias),
      'cd / || exit 70',
      'u0=$(umask); umask 077',
      `rp=\${r%/}/`,
      'bad=0',
      'hs=$(cd "$S" && sha256sum -- [0-9]* 2>/dev/null)',
      `printf '%s\\n' "$hs" | awk 'NR == FNR { got[$2] = $1; next } $1 == "f" && ($2 in got) && got[$2] != $3 { print "badstage " $2; bad = 1 } END { exit bad }' - "$S/m" || exit 0`,
      'if [ "$new" = 0 ]; then',
      'while IFS=" " read -r k i h m p; do',
      't="$r/$p"; f="$k$i"',
      'if [ -L "$t" ]; then printf "conflict %s\\n" "$f"; bad=1',
      'elif [ "$k" = d ] && [ -e "$t" ] && [ ! -d "$t" ]; then printf "conflict %s\\n" "$f"; bad=1',
      'elif [ "$k" = f ] && [ -d "$t" ]; then printf "conflict %s\\n" "$f"; bad=1; fi',
      'done < "$S/m"',
      'fi',
      '[ "$bad" = 0 ] || exit 0',
      ...SYNC_UNSAFE_DIRS,
      ...SYNC_PHYSICAL,
      '[ "$new" = 0 ] || { umask "$u0"; mkdir "$r" || { printf "fail %s\\n" .; exit 0; }; umask 077; }',
      'while IFS=" " read -r k i h m p; do',
      't="$r/$p"; f="$k$i"',
      'if [ "$k" = d ]; then [ -d "$t" ] || { umask "$u0"; mkdir "$t" || printf "fail %s\\n" "$f"; umask 077; }; continue; fi',
      '[ -f "$S/$i" ] || continue',
      'phys; c=$?; [ "$c" = 1 ] && continue; [ "$c" = 0 ] || { printf "fail %s\\n" "$f"; continue; }',
      '[ -d "$x" ] && { printf "fail %s\\n" "$f"; continue; }',
      `n=$(mktemp "\${x%/*}/.sshepherd-XXXXXXXX") || { n=; printf "fail %s\\n" "$f"; continue; }`,
      'y=0',
      'if [ -f "$n" ] && [ ! -L "$n" ] && cat -- "$S/$i" > "$n"; then',
      'if [ -e "$x" ]; then',
      `w=over; set -- $(stat -c "%a %u %g" -- "$x"); a=00$1; a=\${a#\${a%???}}`,
      'chown -h -- "$2:$3" "$n" && chmod -- "$a" "$n" && y=1',
      'else w=add; chmod -- "$m" "$n" && y=1; fi',
      'fi',
      'if [ "$y" = 1 ] && [ -f "$n" ] && [ ! -L "$n" ] && mv -f -- "$n" "$x"; then n=; printf "%s %s\\n" "$w" "$f"; else rm -f -- "$n"; n=; printf "fail %s\\n" "$f"; fi',
      'done < "$S/m"',
      'while IFS=" " read -r k i h m p; do',
      '[ "$k" = f ] || continue',
      't="$r/$p"; f="$k$i"',
      'phys; c=$?; [ "$c" = 1 ] && continue; [ "$c" = 0 ] || { printf "mismatch %s\\n" "$f"; continue; }',
      'set -- $(sha256sum < "$x" 2>/dev/null) -; [ "$1" = "$h" ] || printf "mismatch %s\\n" "$f"',
      'done < "$S/m"',
      'echo __DONE__',
    ].join('\n'),
  ]);
}

function syncStageHeader(stage: string, first: boolean): string[] {
  return [`S=${shq(stage)}`, first ? 'umask 077; mkdir "$S" || exit 70' : '[ -d "$S" ] || exit 70'];
}

function syncStageLine(name: string, base64: string): string {
  return `printf '%s' ${shq(base64)} | base64 -d >> "$S/${name}" || exit 70`;
}

/** One staging call: its pieces appended, base64 on the command line, to the stage's files. */
export function syncStageScript(
  stage: string,
  first: boolean,
  pieces: Array<[string, Buffer]>,
): string {
  return shellJoin([
    'sh',
    '-c',
    [
      ...syncStageHeader(stage, first),
      ...pieces.map(([name, bytes]) => syncStageLine(name, bytes.toString('base64'))),
    ].join('\n'),
  ]);
}

/** Bytes a script line costs inside `shellJoin`'s quoting (each `'` becomes `'\\''`), newline included. */
function quotedBytes(line: string): number {
  return line.length + 3 * line.split("'").length - 2;
}

interface SyncStream {
  name: string;
  size: number;
  read: (offset: number, length: number) => Buffer;
}

/** Up to `length` bytes of a file from `offset`: one piece of a staging call. */
export function readStagePiece(abs: string, offset: number, length: number): Buffer {
  const fd = openSync(abs, 'r');
  try {
    const buffer = Buffer.alloc(length);
    const read = readSync(fd, buffer, 0, length, offset);
    return buffer.subarray(0, read);
  } finally {
    closeSync(fd);
  }
}

function fileStream(name: string, file: SyncFile): SyncStream {
  return {
    name,
    size: file.size,
    read: (offset, length) => readStagePiece(file.abs, offset, length),
  };
}

/** Packs the streams into calls of at most `FILES_SYNC_CALL_MAX_BYTES` of command, the script
 *  around every piece counted, and at most `FILES_SYNC_CHUNK_BYTES` raw bytes per piece: a big file
 *  across several calls and many small ones into one; an empty file still gets its (empty) piece. */
function syncCalls(stage: string, streams: SyncStream[]): Array<Array<[string, Buffer]>> {
  const budget =
    FILES_SYNC_CALL_MAX_BYTES -
    quotedBytes(syncStageHeader(stage, true).join('\n')) -
    quotedBytes("sh -c ''");
  const calls: Array<Array<[string, Buffer]>> = [];
  let current: Array<[string, Buffer]> = [];
  let room = budget;
  for (const stream of streams) {
    const overhead = quotedBytes(syncStageLine(stream.name, ''));
    let offset = 0;
    do {
      const left = stream.size - offset;
      if (room - overhead < (left === 0 ? 0 : 4)) {
        if (current.length === 0) {
          throw new Error(
            `files sync: one staging piece of '${stream.name}' exceeds the call budget`,
          );
        }
        calls.push(current);
        current = [];
        room = budget;
      }
      const fits = Math.floor((room - overhead) / 4) * 3;
      const length = Math.min(left, fits, FILES_SYNC_CHUNK_BYTES);
      current.push([stream.name, stream.read(offset, length)]);
      offset += length;
      room -= overhead + Math.ceil(length / 3) * 4;
    } while (offset < stream.size);
  }
  if (current.length > 0) {
    calls.push(current);
  }
  return calls;
}

interface FilesSyncResult {
  source: string;
  destination: string;
  files: number;
  directories: number;
  bytes: number;
  transferred_files: number;
  transferred_bytes: number;
  added: number;
  overwritten: number;
  unchanged: number;
  verified: boolean;
  added_paths: string[];
  overwritten_paths: string[];
  paths_truncated: boolean;
  undo: string;
}

function syncUndo(added: number, overwritten: number): string {
  return `files sync adds and updates, it never deletes: undo the ${added} added path(s) by removing them (added_paths), and know that the ${overwritten} overwritten file(s) (overwritten_paths) kept no previous copy on the host.`;
}

function listed(paths: string[]): string[] {
  return paths.slice(0, FILES_SYNC_MAX_LISTED_PATHS);
}

/** The last 20 whole lines of a failed step's stderr, at most 2 KiB; a single longer line is
 *  withheld rather than cut, so the envelope's scrub pass never sees half of a `KEY=value` pair. */
function syncStderrTail(stderr: string): string {
  const lines = stderr.trimEnd().split('\n').slice(-20);
  while (lines.length > 1 && Buffer.byteLength(lines.join('\n'), 'utf8') > 2_048) {
    lines.shift();
  }
  const tail = lines.join('\n');
  return Buffer.byteLength(tail, 'utf8') > 2_048
    ? `[one stderr line of ${Buffer.byteLength(tail, 'utf8')} bytes withheld]`
    : tail;
}

/** A failed step with the remote exit and stderr tail it ended with (top-level `error.remote_exit` and `error.stderr_tail`, scrubbed with
 *  the rest of the envelope). A non-zero exit well inside the budget is a kill or a lost connection,
 *  not a timeout, whatever its exit code (137 reads as one to the transport). */
function syncStepError(
  step: string,
  result: TransportResult,
  elapsedMs: number,
  budgetSec: number,
  hint: string | undefined,
): OpError {
  const error = result.error;
  if (error === null) {
    throw new Error('syncStepError: the step did not fail');
  }
  const raw = result.raw;
  const ended = {
    remote_exit: error.remote_exit ?? raw.code,
    stderr_tail: syncStderrTail(raw.commandStderr),
  };
  const cutShort =
    error.code === 'COMMAND_TIMEOUT' &&
    !raw.timedOut &&
    raw.code !== 124 &&
    elapsedMs < budgetSec * 1_000;
  if (cutShort || (error.code === 'SSH_TRANSPORT_ERROR' && step === 'apply')) {
    return new OpError(
      cutShort ? 'COMMAND_FAILED' : 'SSH_TRANSPORT_ERROR',
      `files sync: the ${step} step ended after ${elapsedMs} ms with exit ${raw.code}, inside its ${budgetSec} s budget, before it reported back: the ssh connection was lost or the remote session was killed (not a timeout); files up to that point may be in place`,
      {
        hint:
          hint ??
          'Run it again once the host is reachable; nothing past the staging area was written.',
        ...ended,
      },
    );
  }
  return new OpError(error.code, `files sync: the ${step} step failed: ${error.message}`, {
    hint:
      hint ??
      'The step exited non-zero: read error.remote_exit and error.stderr_tail, fix the cause, and run it again.',
    ...ended,
  });
}

async function syncCall(
  step: string,
  alias: string,
  command: string,
  timeoutSec: number,
  transport: TransportDeps | undefined,
): Promise<string> {
  const startedAtMs = Date.now();
  const result = await run(alias, command, timeoutSec, transport);
  if (result.error !== null) {
    throw syncStepError(step, result, Date.now() - startedAtMs, timeoutSec, undefined);
  }
  return result.raw.stdout;
}

function refuseSyncMarker(stdout: string): void {
  const marker = stdout.trim().split('\n')[0] ?? '';
  const refusal = SYNC_MARKERS[marker];
  if (refusal !== undefined) {
    throw new OpError('VALIDATION_ERROR', `files sync: ${refusal[0]}`, { hint: refusal[1] });
  }
}

function linesOf(stdout: string, kind: string): string[] {
  return stdout
    .split('\n')
    .filter((line) => line.startsWith(`${kind} `))
    .map((line) => line.slice(kind.length + 1));
}

/** The apply step's `<kind> <ref>` lines as paths: `f<index>` a manifest file, `d<index>` a manifest
 *  directory, `.` the destination itself. */
function refsOf(stdout: string, kind: string, source: SyncSource): string[] {
  return linesOf(stdout, kind).map((ref) => {
    const index = Number(ref.slice(1));
    const rel = ref.startsWith('f')
      ? source.files[index]?.rel
      : ref.startsWith('d')
        ? source.dirs[index]
        : undefined;
    return rel ?? ref;
  });
}

async function runFilesSync(
  ctx: OpContext,
  sshConfigPath: string,
  transportDeps: TransportDeps | undefined,
  lock: RemoteLockHandle | undefined,
): Promise<FilesSyncResult> {
  if (lock === undefined) {
    throw new Error('files sync: the apply step runs only under the remote lock executeOp takes');
  }
  const localPath = reqStr(ctx, 'local_path');
  const dest = reqStr(ctx, 'remote_path');
  refuseDotGit('files sync', dest);
  const source = walkSyncSource(localPath, syncMaxBytes(ctx));
  const hashes = source.files.map((file) => sha256File(file.abs));
  const manifest = Buffer.from(syncManifest(source, hashes), 'utf8');
  const transport = transportDeps && { ...transportDeps, sshConfigPath };
  const stage = syncStageDir(lock.runId);
  const stageStreams = async (streams: SyncStream[], first: boolean): Promise<void> => {
    for (const [index, pieces] of syncCalls(stage, streams).entries()) {
      await syncCall(
        'staging',
        ctx.alias,
        syncStageScript(stage, first && index === 0, pieces),
        FILES_SYNC_STEP_TIMEOUT_SEC,
        transport,
      );
    }
  };
  /** Set once the apply script ran to its own exit, whose trap removes the stage. */
  let stageRemoved = false;
  try {
    await stageStreams(
      [
        {
          name: 'm',
          size: manifest.length,
          read: (offset, length) => manifest.subarray(offset, offset + length),
        },
      ],
      true,
    );
    const compared = await syncCall(
      'compare',
      ctx.alias,
      syncCompareScript(stage, dest, ctx.alias),
      FILES_SYNC_STEP_TIMEOUT_SEC,
      transport,
    );
    refuseSyncMarker(compared);
    const same = new Set(linesOf(compared, 'same').map(Number));
    const changed = source.files.flatMap((file, index) =>
      same.has(index) ? [] : [fileStream(String(index), file)],
    );
    await stageStreams(changed, false);
    const applyStartedAtMs = Date.now();
    const result = await run(
      ctx.alias,
      lock.wrap(syncApplyScript(stage, dest, ctx.alias), FILES_SYNC_APPLY_TIMEOUT_SEC),
      FILES_SYNC_APPLY_TIMEOUT_SEC,
      transport,
    );
    const settled = lock.settle(result.raw.commandStderr);
    stageRemoved =
      settled.held === null && result.error === null && result.raw.stdout.includes('__DONE__');
    if (settled.held !== null) {
      throw new OpError('LOCK_HELD', settled.held.message, {
        hint: settled.held.hint,
        retryable: settled.held.retryable,
        ...(settled.held.data === undefined ? {} : { data: settled.held.data }),
      });
    }
    if (result.error !== null) {
      throw syncStepError(
        'apply',
        result,
        Date.now() - applyStartedAtMs,
        FILES_SYNC_APPLY_TIMEOUT_SEC,
        'Some files may already be in place; read error.remote_exit and error.stderr_tail, run it again (unchanged files are skipped), and read the host with files ls.',
      );
    }
    const stdout = result.raw.stdout;
    refuseSyncMarker(stdout);
    const badStage = linesOf(stdout, 'badstage');
    if (badStage.length > 0) {
      throw new OpError(
        'VALIDATION_ERROR',
        `files sync: ${badStage.length} staged file(s) arrived with a different sha256 than sent; nothing was written`,
        {
          hint: 'Run it again; the transfer was corrupted on the way.',
        },
      );
    }
    const conflicts = refsOf(stdout, 'conflict', source);
    if (conflicts.length > 0) {
      throw new OpError(
        'VALIDATION_ERROR',
        `files sync: ${conflicts.length} destination path(s) are a symlink or the wrong type; nothing was written`,
        {
          hint: 'A symlink inside the destination is never written through; read the listed paths with files ls and resolve them on the host.',
          data: { conflicts: listed(conflicts) },
        },
      );
    }
    const unsafe = linesOf(stdout, 'unsafe');
    if (unsafe.length > 0) {
      const unsafeCount = Number(linesOf(stdout, 'unsafes')[0] ?? unsafe.length) || unsafe.length;
      throw new OpError(
        'VALIDATION_ERROR',
        `files sync: ${unsafeCount} directory(ies) the sync writes through can be changed by a user other than the ssh login (owned by another user, or group- or other-writable: the destination and its directories sticky or not, an ancestor only without the sticky bit), so one could be swapped for a symlink or have a name planted in it mid-run (first: ${unsafe[0]}); nothing was written`,
        {
          hint: "Sync as that directory's owner (an alias that logs in as it), or have a human tighten its owner or permissions on the host.",
          data: { unsafe_directories: listed(unsafe) },
        },
      );
    }
    const added = refsOf(stdout, 'add', source);
    const overwritten = refsOf(stdout, 'over', source);
    const failed = refsOf(stdout, 'fail', source);
    const mismatched = refsOf(stdout, 'mismatch', source);
    const outside = [...new Set(refsOf(stdout, 'outside', source))];
    const undo = syncUndo(added.length, overwritten.length);
    if (!stdout.includes('__DONE__')) {
      const reported = new Set(
        ['add', 'over', 'fail', 'outside'].flatMap((kind) =>
          linesOf(stdout, kind).filter((ref) => ref.startsWith('f')),
        ),
      );
      const unknown = Math.max(changed.length - reported.size, 0);
      throw new OpError(
        'COMMAND_FAILED',
        `files sync: the apply step stopped before it reported every file (${result.raw.outputTruncated === true ? 'its output was cut at the read ceiling' : 'it ended without its closing line'}): ${added.length + overwritten.length} of ${changed.length} changed file(s) written, ${failed.length} failed, ${outside.length} outside, and ${unknown} unknown — not verified`,
        {
          hint: 'The unknown files may or may not be in place; run it again (identical files are skipped) and read the host with files ls.',
          data: {
            verified: false,
            unknown,
            failed: listed(failed),
            outside: listed(outside),
            added_paths: listed(added),
            overwritten_paths: listed(overwritten),
            undo,
          },
        },
      );
    }
    if (failed.length > 0 || mismatched.length > 0 || outside.length > 0) {
      throw new OpError(
        'VALIDATION_ERROR',
        `files sync: ${failed.length} path(s) could not be written, ${outside.length} resolve outside the destination's real path, and ${mismatched.length} file(s) on the host do not match the sha256 manifest after the transfer`,
        {
          hint: 'The listed paths differ from the source; a path listed in outside was redirected by a symlink on the host and is not trusted. Check the host and run it again. What was already added or overwritten is listed too.',
          data: {
            verified: false,
            failed: listed(failed),
            outside: listed(outside),
            mismatched: listed(mismatched),
            added_paths: listed(added),
            overwritten_paths: listed(overwritten),
            undo,
          },
        },
      );
    }
    return {
      source: localPath,
      destination: dest,
      files: source.files.length,
      directories: source.dirs.length,
      bytes: source.bytes,
      transferred_files: changed.length,
      transferred_bytes: changed.reduce((sum, stream) => sum + stream.size, 0),
      added: added.length,
      overwritten: overwritten.length,
      unchanged: source.files.length - changed.length,
      verified: true,
      added_paths: listed(added),
      overwritten_paths: listed(overwritten),
      paths_truncated:
        added.length > FILES_SYNC_MAX_LISTED_PATHS ||
        overwritten.length > FILES_SYNC_MAX_LISTED_PATHS,
      undo,
    };
  } finally {
    if (!stageRemoved) {
      await run(
        ctx.alias,
        shellJoin(['rm', '-rf', '--', stage]),
        FILES_SYNC_STEP_TIMEOUT_SEC,
        transport,
      ).catch(() => undefined);
    }
  }
}

const filesSync: OpSpec<FilesSyncResult> = {
  group: 'files',
  name: 'sync',
  summary: `Copy a local directory into an allowlisted remote directory: adds and updates only (never deletes), skips files already identical, refuses symlinks out of the source, verifies every file by sha256 on the host; at most ${FILES_SYNC_DEFAULT_MAX_BYTES} bytes unless --max-size. Counts and paths only, never content.`,
  args: [
    arg('local_path', 'positional', true, 'Local source directory.'),
    arg(
      'remote_path',
      'positional',
      true,
      'Destination directory on the remote — on, or under, a files-allowlist.toml entry.',
    ),
    arg(
      'max-size',
      'flag',
      false,
      `Largest total in bytes the source may hold (default ${FILES_SYNC_DEFAULT_MAX_BYTES}, at most ${FILES_SYNC_MAX_BYTES_CEILING}).`,
    ),
    DRY_RUN_ARG,
  ],
  mutating: true,
  exposes: 'metadata',
  timeoutSec: FILES_SYNC_APPLY_TIMEOUT_SEC,
  output: 'raw',
  allowlist: [{ kind: 'path', scope: 'files', argName: 'remote_path', within: true }],
  buildRemote: () => null,
  shape: (parsed) => parsed as FilesSyncResult,
  runLocal: runFilesSync,
  plan: (ctx) => {
    refuseDotGit('files sync', reqStr(ctx, 'remote_path'));
    const source = walkSyncSource(reqStr(ctx, 'local_path'), syncMaxBytes(ctx));
    return {
      remote_command: syncApplyScript(
        syncStageDir('<run_id>'),
        reqStr(ctx, 'remote_path'),
        ctx.alias,
      ),
      undo: 'files sync adds and updates, it never deletes: the real run lists every path it added (remove them to undo) and every file it overwrote, of which it keeps no previous copy; fetch any you may need first with files download.',
      counts: { files: source.files.length, directories: source.dirs.length, bytes: source.bytes },
    };
  },
};

export const filesOps = [
  filesLs,
  filesCat,
  filesTail,
  filesHead,
  filesGrep,
  filesFind,
  filesDownload,
  filesDiskUsage,
  filesUpload,
  filesSync,
] as OpSpec[];
