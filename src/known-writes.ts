/**
 * The one answer to "does this command write?", for a `mutating = false` exec definition (an argv)
 * and a probe or lint step (shell text) alike. A form listed in KNOWN_WRITE_FORMS unmistakably
 * writes and is refused; anything else that cannot be vouched for runs with a warning. Forms are
 * judged, not programs. It reads the command only, so it catches mistakes, never a script built to
 * hide what it does.
 *
 * Three rules keep shell parsing from opening a way round it. Where bash, dash and busybox ash read
 * text differently it is judged under every reading, and a write found under any of them counts. A
 * script handed to a shell or another program is judged as a script. A report is empty only when
 * every word was read with certainty; anything else is at least `unverified`.
 */
import { PROBE_GUARD_MAX_DEPTH, PROBE_GUARD_MAX_SCRIPTS } from './limits.ts';
import { CARRIERS, COMMAND_VARIABLES, type Input, shellScript } from './script-carriers.ts';
import { type ShellCommand, type ShellWord, scanShell, shellReadings } from './shell-scan.ts';

/** Every shell: what one is handed is a script, judged here and gated by `exec`. */
export const SHELL_PROGRAMS: ReadonlySet<string> = new Set(
  'sh bash dash ash zsh ksh ksh93 mksh lksh pdksh oksh rbash rksh posh yash hush fish csh tcsh'.split(
    ' ',
  ),
);

/** A short-option cluster (`-xIf`) holding one of `letters`. */
export function shortOptionIn(item: string, letters: string): boolean {
  return /^-[A-Za-z]/.test(item) && [...item.slice(1)].some((char) => letters.includes(char));
}

/** `--name[=v]` as GNU getopt_long reads it: `option` itself, or a prefix of it unless that prefix
 *  is spelled exactly as another of the program's options (`exacts`), which getopt prefers. */
export function abbreviates(item: string, option: string, exacts: readonly string[] = []): boolean {
  if (!item.startsWith('--') || item.length < 3) {
    return false;
  }
  const name = item.slice(2).split('=')[0] ?? '';
  return (
    name.length > 0 && (name === option || (option.startsWith(name) && !exacts.includes(name)))
  );
}

/** What a GNU sed script does beyond editing its input: `e` runs a command (the `e` command or an
 *  `s///e` flag), `r` reads a file (`r` `R`), `w` writes one (`w` `W`, `s///w`). Read command by
 *  command so a `;` inside an `s` expression is not mistaken for a separator. A `b` `t` `T` `:`
 *  label ends at whitespace or `;`, and in GNU sed also at `}` or `#`, so the script is read both
 *  ways and what either reading finds counts. */
export function sedScriptCommands(script: string): Set<'e' | 'r' | 'w'> {
  const found = new Set<'e' | 'r' | 'w'>();
  let at = 0;
  const skipDelimited = (delimiter: string): void => {
    while (at < script.length && script[at] !== delimiter) {
      at += script[at] === '\\' ? 2 : 1;
    }
    at += 1;
  };
  for (const labelEnd of [/[\s;}#]/, /[\s;]/]) {
    at = 0;
    while (at < script.length) {
      const char = script[at] ?? '';
      if (/[\s;{}!,~$0-9+]/.test(char)) {
        at += 1;
        continue;
      }
      if (char === '#') {
        while (at < script.length && script[at] !== '\n') {
          at += 1;
        }
        continue;
      }
      if (char === '/' || char === '\\') {
        at += char === '\\' ? 2 : 1;
        skipDelimited(char === '\\' ? (script[at - 1] ?? '') : '/');
        continue;
      }
      at += 1;
      if (char === 'e') {
        found.add('e');
      } else if ('rR'.includes(char)) {
        found.add('r');
      } else if ('wW'.includes(char)) {
        found.add('w');
      }
      if (char === 's' || char === 'y') {
        const delimiter = script[at] ?? '';
        at += 1;
        skipDelimited(delimiter);
        skipDelimited(delimiter);
        const flags = /^[A-Za-z0-9]*/.exec(script.slice(at))?.[0] ?? '';
        at += flags.length;
        if (char === 's' && flags.includes('e')) {
          found.add('e');
        }
        if (char === 's' && flags.includes('w')) {
          found.add('w');
          while (at < script.length && script[at] !== '\n') {
            at += 1;
          }
        }
      } else if ('btT:'.includes(char)) {
        while (script[at] === ' ' || script[at] === '\t') {
          at += 1;
        }
        while (at < script.length && !labelEnd.test(script[at] ?? '')) {
          at += 1;
        }
      } else if ('aicerRwW'.includes(char)) {
        while (
          at < script.length &&
          script[at] !== '\n' &&
          !(!'aice'.includes(char) && script[at] === ';')
        ) {
          at += 1;
        }
      }
    }
  }
  return found;
}

const set = (words: string): Set<string> => new Set(words.split(' '));

/** A program whose first non-option word says what it does. */
interface Verbs {
  /** Global options whose value is the next word, so it is not read as the verb. */
  values: readonly string[];
  writes: ReadonlySet<string>;
  reads: ReadonlySet<string>;
}

/** What one call of a listed program is: a write (`runs <program> <write>`), something that cannot
 *  be vouched for (`unverified`), or, when both are absent, a read. */
interface Finding {
  write?: string;
  unverified?: string;
}

export interface WriteForm {
  /** Every run writes, whatever the arguments. */
  every?: 'writes files' | 'signals processes' | 'changes the host';
  /** The program exists to do this, so a call `judge` finds writing is named like an `every` one,
   *  also when another program is handed it. */
  writer?: 'writes files' | 'signals processes';
  /** The verbs that write; one in neither set cannot be vouched for. */
  verbs?: Verbs;
  /** The arguments (and stdin, for a SQL client) decide. */
  judge?: (args: readonly string[], stdin: readonly string[], program: string) => Finding;
  /** Options of a wrapper that make the wrapper itself the writer. */
  wrapperOptions?: { short: string; long: readonly string[] };
  /** A shell redirection into anything but `/dev/null`, stdout or stderr. */
  redirect?: true;
}

const GIT_WRITE_SUBCOMMANDS: ReadonlySet<string> = set(
  'push pull fetch commit reset checkout switch restore merge rebase clean add rm mv apply am clone init gc prune revert cherry-pick',
);

const GIT: Verbs = {
  values: [
    '-C',
    '-c',
    '--git-dir',
    '--work-tree',
    '--namespace',
    '--super-prefix',
    '--config-env',
    '--list-cmds',
  ],
  writes: GIT_WRITE_SUBCOMMANDS,
  reads: set('status log diff show rev-parse describe ls-files ls-remote ls-tree rev-list blame'),
};

const DOCKER: Verbs = {
  values: ['--config', '-c', '--context', '-H', '--host', '-l', '--log-level'],
  writes: set(
    'run cp rm rmi restart stop start kill pause unpause pull push build create commit load import tag rename update prune up down',
  ),
  reads: set('ps logs inspect images stats top port version info events history diff'),
};

const COMPOSE: Verbs = {
  values: ['-f', '--file', '-p', '--project-name', '--env-file', '--profile', '--ansi'],
  writes: set(
    'up down restart start stop kill rm pull push build create run pause unpause scale cp watch',
  ),
  reads: set('ps logs config images top port ls version events'),
};

const DOCKER_OBJECTS = set('system volume network image container builder buildx secret stack');
const DOCKER_OBJECT_WRITES = set(
  'prune rm remove create connect disconnect pull push tag build load restart stop start kill update deploy',
);
const DOCKER_OBJECT_READS = set('ls list inspect df ps logs top stats history');
const DOCKER_EXEC_VALUES = [
  '-e',
  '--env',
  '-u',
  '--user',
  '-w',
  '--workdir',
  '--env-file',
  '--index',
  '--detach-keys',
];

const SYSTEMCTL: Verbs = {
  values: [
    ...['-n', '-o', '-p', '-t', '-H', '-M', '-P'],
    ...`lines output property type state job-mode host machine root image signal kill-whom
        kill-value message boot-loader-entry boot-loader-menu reboot-argument drop-in what timestamp
        preset-mode`
      .split(/\s+/)
      .map((name) => `--${name}`),
  ],
  writes: set(
    'start stop restart reload try-restart reload-or-restart enable disable reenable mask unmask daemon-reload daemon-reexec kill reboot poweroff halt edit set-property set-default reset-failed isolate link revert',
  ),
  reads: set(
    'status is-active is-enabled is-failed is-system-running show cat list-units list-unit-files list-timers list-sockets list-dependencies',
  ),
};

const KUBECTL: Verbs = {
  values: ['-n', '--namespace', '--context', '--kubeconfig'],
  writes: set(
    'apply delete patch scale edit create replace cp drain cordon uncordon label annotate set',
  ),
  reads: set('get describe logs top version explain api-resources'),
};

const PACKAGES: Verbs = {
  values: [],
  writes: set(
    'install remove purge update upgrade dist-upgrade autoremove add del uninstall ci publish require',
  ),
  reads: set('list show search info policy ls outdated view'),
};

const PM2: Verbs = {
  values: [],
  writes: set('start stop restart reload delete kill save startup flush'),
  reads: set('list ls status show describe jlist'),
};

const SUPERVISOR: Verbs = {
  values: ['-c'],
  writes: set('start stop restart reload update add remove shutdown signal'),
  reads: set('status avail pid version'),
};

const isOperand = (item: string): boolean => !item.startsWith('-');

/** The index of the first word of `args` that is not an option or an option's value. */
function verbAt(args: readonly string[], values: readonly string[]): number {
  let at = 0;
  while (at < args.length && (args[at] ?? '').startsWith('-')) {
    at += values.includes(args[at] ?? '') ? 2 : 1;
  }
  return at;
}

/** `program verb` for a message, the verb only when it is shaped like one: a reason names programs
 *  and verbs, never an argument's value (an inline script, a URL). */
const named = (program: string, verb: string): string =>
  /^[a-z][\w:-]{0,31}$/i.test(verb) ? `${program} ${verb}` : program;

function judgeVerb(label: string, verbs: Verbs, args: readonly string[]): Finding {
  const verb = args[verbAt(args, verbs.values)] ?? '';
  if (verbs.writes.has(verb)) {
    return { write: `${verb}, which changes something` };
  }
  return verbs.reads.has(verb) ? {} : { unverified: named(label, verb) };
}

/** The option letters of a short cluster, up to the first one that takes a value, and that value
 *  (glued, or the next item). */
function cluster(
  item: string,
  next: string,
  valueLetters: string,
): { flags: string; letter: string; value: string } {
  const letters = item.slice(1);
  const at = [...letters].findIndex((letter) => valueLetters.includes(letter));
  if (at === -1) {
    return { flags: letters, letter: '', value: '' };
  }
  const glued = letters.slice(at + 1);
  return {
    flags: letters.slice(0, at + 1),
    letter: letters[at] ?? '',
    value: glued === '' ? next : glued,
  };
}

const isCluster = (item: string): boolean => /^-[A-Za-z0-9#]/.test(item);

/** The first of `args` that is one of the short letters `short` (in a cluster, read up to a value
 *  letter) or abbreviates one of `long`. */
function optionAmong(
  args: readonly string[],
  short: string,
  valueLetters: string,
  long: readonly string[],
  exacts: readonly string[] = [],
): string | null {
  for (const item of args) {
    if (item === '--') {
      return null;
    }
    if (long.some((name) => abbreviates(item, name, exacts))) {
      return item.split('=')[0] ?? item;
    }
    if (isCluster(item)) {
      const found = [...cluster(item, '', valueLetters).flags].find((l) => short.includes(l));
      if (found !== undefined) {
        return `-${found}`;
      }
    }
  }
  return null;
}

const discards = (target: string): boolean => /^(?:-|\/dev\/(?:null|stdout|stderr))$/.test(target);

/** sed's literal scripts: every `-e` value, or the first operand when there is none and no `-f`. */
function sedScriptsIn(args: readonly string[]): string[] {
  const scripts: string[] = [];
  let operand: string | undefined;
  let fromFile = false;
  for (let at = 0; at < args.length; at += 1) {
    const item = args[at] ?? '';
    const next = args[at + 1] ?? '';
    if (item.startsWith('--')) {
      const [name = '', ...glued] = item.split('=');
      if (abbreviates(name, 'expression')) {
        scripts.push(glued.length > 0 ? glued.join('=') : next);
        at += glued.length > 0 ? 0 : 1;
      } else if (abbreviates(name, 'file')) {
        fromFile = true;
        at += glued.length > 0 ? 0 : 1;
      }
    } else if (isCluster(item)) {
      const { letter, value } = cluster(item, next, 'efli');
      if (letter === 'e' || letter === 'f' || letter === 'l') {
        at += value === next && item.endsWith(letter) ? 1 : 0;
        fromFile ||= letter === 'f';
        if (letter === 'e') {
          scripts.push(value);
        }
      }
    } else {
      operand ??= item;
    }
  }
  return scripts.length === 0 && !fromFile && operand !== undefined ? [operand] : scripts;
}

function judgeSed(args: readonly string[]): Finding {
  if (optionAmong(args, 'i', 'efl', ['in-place']) !== null) {
    return { write: '-i, which edits files in place' };
  }
  const writes = sedScriptsIn(args).some((script) => {
    const found = sedScriptCommands(script);
    return found.has('w') || found.has('e');
  });
  if (writes) {
    return { write: 'with a script that writes a file or runs a command' };
  }
  const prints = args[0] === '-n' && /^[\d$,]+p$/.test(args[1] ?? '');
  return prints ? {} : { unverified: 'sed (a script can write files)' };
}

/** perl reads switches until the first plain word; `-i` in a cluster (`-pi`, `-i.bak`) edits the
 *  files in place, unless an earlier letter took the rest of the cluster as its value. */
function judgePerl(args: readonly string[]): Finding {
  for (let at = 0; at < args.length; at += 1) {
    const item = args[at] ?? '';
    if (item === '--' || item === '-' || !item.startsWith('-')) {
      break;
    }
    const letters = item.startsWith('--') ? '' : item.slice(1);
    for (const [position, letter] of [...letters].entries()) {
      if (letter === 'i') {
        return { write: '-i, which edits files in place' };
      }
      if ('eEIMm'.includes(letter)) {
        at += position === letters.length - 1 ? 1 : 0;
        break;
      }
      if ('CdDFVx'.includes(letter)) {
        break;
      }
    }
  }
  return { unverified: 'perl' };
}

const CURL_SEND = ['data', 'data-ascii', 'data-binary', 'data-raw', 'data-urlencode'];
const CURL_SENDS = [...CURL_SEND, 'form', 'form-string', 'json', 'upload-file'];
const CURL_TO_FILE = [
  'output',
  'cookie-jar',
  'dump-header',
  'trace',
  'trace-ascii',
  'stderr',
  'etag-save',
  'libcurl',
];
const CURL_WRITES = [
  'output-dir',
  'remote-name',
  'remote-name-all',
  'create-dirs',
  'hsts',
  'alt-svc',
  'ssl-sessions',
];
/** Real curl options that are also the start of a listed one. */
const CURL_EXACT = ['cookie', 'output', 'ssl'];
const CURL_READ_METHOD = /^(?:GET|HEAD|OPTIONS)$/i;

function judgeCurl(args: readonly string[]): Finding {
  let unverified: string | undefined;
  for (const [index, item] of args.entries()) {
    const next = args[index + 1] ?? '';
    if (item === '--') {
      break;
    }
    if (item.includes('%output{')) {
      return { write: 'with a %output{ format, which writes a file' };
    }
    if (item.startsWith('--')) {
      const [head = '', ...glued] = item.split('=');
      const option = head.replace(/^--expand-/, '--');
      const value = glued.length > 0 ? glued.join('=') : next;
      const is = (names: readonly string[]): boolean =>
        names.some((name) => abbreviates(option, name, CURL_EXACT));
      if (is(CURL_SENDS)) {
        return { write: `${head}, which sends data` };
      }
      if (is(['quote'])) {
        return { write: `${head}, which sends a command` };
      }
      if (is(['request']) && !CURL_READ_METHOD.test(value)) {
        return { write: `--request ${value}, which changes something` };
      }
      if (is(CURL_WRITES) || (is(CURL_TO_FILE) && !discards(value))) {
        return { write: `${head}, which writes a file` };
      }
      if (head !== option || is(['config'])) {
        unverified = `curl ${head}`;
      }
    } else if (isCluster(item)) {
      const { flags, letter, value } = cluster(item, next, 'oXDcdFTKHAebmuwxrCQ');
      if (flags.includes('O')) {
        return { write: '-O, which writes a file' };
      }
      if (letter !== '' && 'dFT'.includes(letter)) {
        return { write: `-${letter}, which sends data` };
      }
      if (letter === 'Q') {
        return { write: '-Q, which sends a command' };
      }
      if (letter === 'X' && !CURL_READ_METHOD.test(value)) {
        return { write: `-X ${value}, which changes something` };
      }
      if (letter !== '' && 'oDc'.includes(letter) && !discards(value)) {
        return { write: `-${letter}, which writes a file` };
      }
      if (letter === 'K') {
        unverified = 'curl -K';
      }
    }
  }
  return unverified === undefined ? {} : { unverified };
}

const TAR_MODES: Record<string, string> = {
  c: 'create',
  x: 'extract',
  r: 'append',
  u: 'update',
  A: 'catenate',
};
const TAR_LONG_MODES = [
  'create',
  'extract',
  'get',
  'append',
  'update',
  'catenate',
  'concatenate',
  'delete',
];

/** tar writes when it unpacks (unless to stdout) or builds or edits an archive that is a file. */
function judgeTar(args: readonly string[]): Finding {
  const modes = new Set<string>();
  let archive = '-';
  let toStdout = false;
  for (let at = 0; at < args.length; at += 1) {
    const item = args[at] ?? '';
    const next = args[at + 1] ?? '';
    const bare = at === 0 && !item.startsWith('-');
    if (item.startsWith('--')) {
      const [name = '', ...glued] = item.split('=');
      if (abbreviates(name, 'index-file')) {
        return { write: '--index-file, which writes a file' };
      }
      const mode = TAR_LONG_MODES.find((long) => abbreviates(name, long));
      if (mode !== undefined) {
        modes.add(mode === 'get' ? 'extract' : mode);
      } else if (abbreviates(name, 'file')) {
        archive = glued.length > 0 ? glued.join('=') : next;
        at += glued.length > 0 ? 0 : 1;
      } else if (abbreviates(name, 'to-stdout')) {
        toStdout = true;
      }
      continue;
    }
    if (!bare && !isCluster(item)) {
      continue;
    }
    const letters = bare ? item : item.slice(1);
    for (const [index, letter] of [...letters].entries()) {
      const mode = TAR_MODES[letter];
      if (mode !== undefined) {
        modes.add(mode);
      } else if (letter === 'O') {
        toStdout = true;
      } else if ('fbCFHIKLNTVXg'.includes(letter)) {
        const glued = bare ? '' : letters.slice(index + 1);
        if (letter === 'f') {
          archive = glued === '' ? next : glued;
        }
        if (!bare) {
          at += glued === '' ? 1 : 0;
          break;
        }
      }
    }
  }
  const writes = [...modes].find((mode) => (mode === 'extract' ? !toStdout : !discards(archive)));
  return writes === undefined
    ? { unverified: 'tar' }
    : { write: `to ${writes} files, which writes them` };
}

const STREAM_ONLY = ['stdout', 'to-stdout', 'list', 'test', 'help', 'version', 'license'];

/** A (de)compressor rewrites the files it is named unless it streams, lists or tests them. */
function compressor(valueLetters: string): NonNullable<WriteForm['judge']> {
  return (args, _stdin, program) => {
    let streams = false;
    let files = 0;
    for (let at = 0; at < args.length; at += 1) {
      const item = args[at] ?? '';
      const next = args[at + 1] ?? '';
      if (item.startsWith('--')) {
        if (abbreviates(item, 'train')) {
          return { write: '--train, which writes a dictionary file' };
        }
        if (program.endsWith('zstd') && abbreviates(item, 'output-dir-flat')) {
          return { write: `${item.split('=')[0]}, which writes files` };
        }
        streams ||= STREAM_ONLY.some((name) => abbreviates(item, name));
      } else if (isCluster(item)) {
        const { flags, letter, value } = cluster(item, next, valueLetters);
        if (letter === 'o' && !discards(value)) {
          return { write: '-o, which writes a file' };
        }
        streams ||= /[cltVhL]/.test(flags) || (program.endsWith('zstd') && flags.includes('b'));
        at += letter !== '' && item.endsWith(letter) ? 1 : 0;
      } else if (item !== '-') {
        files += 1;
      }
    }
    const reads = streams || files === 0 || /^[a-z]*cat$/.test(program);
    return reads
      ? { unverified: program }
      : { write: 'without -c, which writes files beside or over its input' };
  };
}

const SQL_WRITE =
  /\b(?:insert\s+into|update\s+[\w."`]+\s+set|delete\s+from|drop\s+(?:table|database|schema|view|index|role|user|function|sequence|type)|truncate\s+|alter\s+(?:table|database|schema|role|user|system|sequence|index)|create\s+(?:or\s+replace\s+)?(?:table|database|schema|view|index|role|user|function|sequence|type|extension)|grant\s+[\w, ]+\s+on|revoke\s+[\w, ]+\s+on|vacuum\s+full)\b/i;

/** Comments and string literals, matched together so a quote inside a comment opens nothing. */
const SQL_OPAQUE = /--[^\n]*|\/\*[\s\S]*?\*\/|'(?:''|[^'])*'/g;
/** A client command or statement that writes a file on the machine the client or server runs on. */
const SQL_TO_FILE =
  /\bcopy\b[^;]*\bto\s+(?:program\s+)?''|\binto\s+(?:outfile|dumpfile)\b|(?:^|\n)\s*\\(?:o|out)\s+\S|(?:^|\n)\s*\\copy\b[^\n]*\bto\s+(?!stdout)|(?:^|\n)\s*\.(?:output|once|backup|save|clone)\s+(?!stdout)\S/i;

const sqlClient: WriteForm = {
  judge: (args, stdin, program) => {
    const texts = [...args, ...stdin].map((text) =>
      text.replace(SQL_OPAQUE, (found) => (found.startsWith("'") ? "''" : ' ')),
    );
    const sql = texts.join('\n');
    if (SQL_WRITE.test(sql)) {
      return { write: 'with SQL that writes' };
    }
    const toFile =
      SQL_TO_FILE.test(sql) ||
      (program === 'psql' &&
        optionAmong(args, 'oL', 'cdfhpUvPFRT', ['output', 'log-file']) !== null);
    return toFile
      ? { write: 'with a command that writes a file' }
      : { unverified: `${program} (SQL is not run read-only here)` };
  },
};

const ARTISAN_WRITES =
  /^(?:migrate(?::(?!status).*)?|db:(?:seed|wipe)|down|up|queue:(?:restart|flush|clear|retry|forget)|[\w-]+:(?:clear|cache|prune))$/;

/** uniq's options whose value is the next item, not a file. */
const UNIQ_VALUE = /^(?:-[cduDiz]*[fsw]|--(?:skip-fields|skip-chars|check-chars))$/;

const when = (found: boolean, write: string): Finding => (found ? { write } : {});

const teeForm: WriteForm = {
  writer: 'writes files',
  judge: (args) =>
    when(
      args.some((item) => isOperand(item) && !discards(item)),
      'writes files',
    ),
};

const killForm: WriteForm = {
  writer: 'signals processes',
  judge: (args) => {
    const probes = args.some(
      (item, at) =>
        /^-(?:0|l|L|V)$|^--(?:list|table|help|version)\b/.test(item) ||
        (item === '0' && /^(?:-s|-n|--signal)$/.test(args[at - 1] ?? '')),
    );
    return when(!probes, 'signals processes');
  },
};

/** wget writes the page it fetches unless it only asks (`--spider`) or prints it (`-O -`). */
const wgetForm: WriteForm = {
  writer: 'writes files',
  judge: (args) => {
    let discarded = false;
    let spider = false;
    let writes = false;
    for (let at = 0; at < args.length; at += 1) {
      const item = args[at] ?? '';
      const next = args[at + 1] ?? '';
      if (item.startsWith('--')) {
        const [name = '', ...glued] = item.split('=');
        const value = glued.length > 0 ? glued.join('=') : next;
        spider ||= name === '--spider';
        if (name === '--output-document') {
          discarded ||= discards(value);
          writes ||= !discards(value);
        }
        writes ||=
          /^--(?:output-file|append-output|save-cookies|post-data|post-file|method|body-data|body-file|warc-file|background|input-metalink)$/.test(
            name,
          );
      } else if (isCluster(item)) {
        const { flags, letter, value } = cluster(item, next, 'OoaPtTwQUeiBADIRXl');
        writes ||= flags.includes('b');
        if (letter !== '' && 'Ooa'.includes(letter)) {
          discarded ||= letter === 'O' && discards(value);
          writes ||= !discards(value);
        }
        at += letter !== '' && item.endsWith(letter) ? 1 : 0;
      }
    }
    return when(writes || !(spider || discarded), 'writes files');
  },
};

/** A tool whose subcommand says whether it changes the host; with none it prints. */
function subcommands(writes: string, reads: string): WriteForm {
  const verbs: Verbs = { values: [], writes: set(writes), reads: set(reads) };
  return {
    judge: (args, _stdin, program) => {
      const words = args.flatMap((item) => item.split(' '));
      return words.every((item) => item.startsWith('-')) ? {} : judgeVerb(program, verbs, words);
    },
  };
}

/** A tool with one dry-run or listing option; any other call changes something. */
function unless(reading: RegExp, write: string): WriteForm {
  return {
    judge: (args, _stdin, program) =>
      args.some((item) => reading.test(item)) ? { unverified: program } : { write },
  };
}

const iptablesForm: WriteForm = {
  judge: (args, _stdin, program) => {
    const changes =
      /^--(?:append|delete|insert|replace|flush|zero|new-chain|delete-chain|policy|rename-chain)\b/;
    if (args.some((item) => changes.test(item) || shortOptionIn(item, 'ADIRFZXNPE'))) {
      return { write: 'with a rule change' };
    }
    return args.some((item) => shortOptionIn(item, 'LSC')) ? {} : { unverified: program };
  },
};

const dumpTo = (short: string, long: string): WriteForm => ({
  judge: (args, _stdin, program) =>
    optionAmong(args, short, 'hpUPdtnNTSeE', [long]) !== null
      ? { write: `-${short}, which writes a file` }
      : { unverified: program },
});

const FILE_WRITER: WriteForm = { every: 'writes files' };
const SIGNALLER: WriteForm = { every: 'signals processes' };
const HOST_CHANGER: WriteForm = { every: 'changes the host' };
const packages: WriteForm = { verbs: PACKAGES };

const forms = (names: string, form: WriteForm): Record<string, WriteForm> =>
  Object.fromEntries(names.split(/\s+/).map((name) => [name, form]));

const GIT_CONFIG_CHANGES =
  /^(?:--unset|--unset-all|--add|--replace-all|--rename-section|--remove-section|--edit|-e)$/;
const GIT_CONFIG_VALUES = /^(?:-f|--file|--blob|--type|--default|--comment|--value|--url)$/;

/** The subcommands that change the repository only in some forms. */
function gitChanges(sub: string, items: readonly string[]): boolean {
  const first = items.find(isOperand) ?? '';
  if (sub === 'config') {
    if (['set', 'unset', 'edit', 'rename-section', 'remove-section'].includes(first)) {
      return true;
    }
    if (items.some((item) => GIT_CONFIG_CHANGES.test(item))) {
      return true;
    }
    const asks = items.some((item) => /^(?:--get.*|--list|-l|get|list)$/.test(item));
    const operands = items.filter(
      (item, at) => isOperand(item) && !GIT_CONFIG_VALUES.test(items[at - 1] ?? ''),
    );
    return !asks && operands.length > 1;
  }
  if (sub === 'remote') {
    return /^(?:add|remove|rm|rename|set-url|set-head|set-branches|prune|update)$/.test(first);
  }
  if (sub === 'worktree') {
    return /^(?:add|remove|move|prune|lock|unlock|repair)$/.test(first);
  }
  if (sub === 'archive') {
    return items.some((item) => shortOptionIn(item, 'o'));
  }
  return sub === 'update-ref';
}

/** Every form known to write, by program (`>` stands for a shell redirection). */
export const KNOWN_WRITE_FORMS: Readonly<Record<string, WriteForm>> = {
  ...forms(
    'rm rmdir unlink mv cp ln link dd sponge truncate touch mkdir mknod mkfifo chmod chown chgrp install shred split csplit patch logrotate sudoedit',
    FILE_WRITER,
  ),
  tee: teeForm,
  wget: wgetForm,
  kill: killForm,
  ...forms('pkill killall killall5', SIGNALLER),
  ...forms(
    'reboot shutdown poweroff halt useradd userdel usermod groupadd groupdel passwd chpasswd mkfs mkswap swapon swapoff rsync scp umount',
    HOST_CHANGER,
  ),
  '>': { redirect: true },
  ...forms('iptables ip6tables', iptablesForm),
  ...forms(
    'iptables-restore ip6tables-restore',
    unless(/^(?:-t|--test)$/, 'which changes the rules'),
  ),
  nft: {
    judge: (args) => {
      const words = args.flatMap((item) => item.split(/[\s;]+/));
      if (words.some((item) => /^(?:-c|--check)$/.test(item))) {
        return { unverified: 'nft -c' };
      }
      const changes = /^(?:add|create|delete|destroy|flush|insert|replace|rename|reset|-f|--file)$/;
      if (words.some((item) => changes.test(item))) {
        return { write: 'with a rule change' };
      }
      return words.includes('list') ? {} : { unverified: 'nft' };
    },
  },
  ufw: subcommands(
    'enable disable reset reload default allow deny reject limit delete insert prepend route logging',
    'status show version',
  ),
  mount: {
    judge: (args) =>
      when(
        args.some((item) => isOperand(item) || shortOptionIn(item, 'aoBMR')) &&
          !args.every((item, at) => /^(?:-l|-t|--types)$/.test(item) || args[at - 1] === '-t'),
        'with a target, which changes the mounts',
      ),
  },
  timedatectl: subcommands(
    'set-time set-timezone set-local-rtc set-ntp',
    'status show list-timezones timesync-status show-timesync',
  ),
  hostnamectl: subcommands(
    'set-hostname set-icon-name set-chassis set-deployment set-location',
    'status',
  ),
  fuser: {
    judge: (args) =>
      when(
        args.some((item) => item === '--kill' || /^-[a-z]*k/.test(item)),
        '-k, which signals processes',
      ),
  },
  modprobe: unless(
    /^(?:-n|--dry-run|--show-depends|-c|--showconfig|--show-config|-V|--version)$/,
    'which loads or removes a kernel module',
  ),
  unzip: unless(/^-[a-zA-Z]*[lvtpcZ]/, 'without -l or -p, which writes files'),
  ...forms('7z 7za 7zr', subcommands('x e a d u rn', 'l t i b h')),
  ...forms('pg_dump pg_dumpall', dumpTo('f', 'file')),
  ...forms('mysqldump mariadb-dump', dumpTo('r', 'result-file')),
  sudo: { wrapperOptions: { short: 'e', long: ['edit'] } },
  git: {
    judge: (args) => {
      if (args.some((item) => abbreviates(item, 'output'))) {
        return { write: '--output, which writes a file' };
      }
      const at = verbAt(args, GIT.values);
      const sub = args[at] ?? '';
      const items = args.slice(at + 1);
      const writes = (what: string): Finding => ({ write: `${what}, which changes something` });
      if (gitChanges(sub, items)) {
        return writes(sub);
      }
      if (sub === 'stash' && !['list', 'show'].includes(items[0] ?? '')) {
        return writes('stash');
      }
      if (sub === 'describe') {
        return items.some((item) => abbreviates(item, 'dirty') || abbreviates(item, 'broken'))
          ? writes('describe --dirty')
          : {};
      }
      if (
        (sub === 'branch' || sub === 'tag') &&
        (isOperand(items[0] ?? '-') ||
          items.some(
            (item) =>
              shortOptionIn(item, 'dDmMcCfu') ||
              ['delete', 'move', 'copy', 'force', 'set-upstream-to', 'unset-upstream'].some(
                (name) => abbreviates(item, name),
              ),
          ))
      ) {
        return writes(sub);
      }
      return judgeVerb('git', GIT, args);
    },
  },
  docker: { verbs: DOCKER },
  'docker-compose': { verbs: COMPOSE },
  systemctl: { verbs: SYSTEMCTL },
  kubectl: { verbs: KUBECTL },
  ...forms('apt apt-get dnf yum apk npm pnpm yarn bun pip pip3 composer', packages),
  pm2: { verbs: PM2 },
  supervisorctl: { verbs: SUPERVISOR },
  sed: { judge: judgeSed },
  perl: { judge: judgePerl },
  sort: {
    judge: (args) =>
      when(
        optionAmong(args, 'o', 'ktST', ['output', 'compress-program']) !== null,
        '-o or --compress-program, which writes a file or runs a program',
      ),
  },
  uniq: {
    judge: (args) =>
      when(
        args.filter((item, at) => isOperand(item) && !UNIQ_VALUE.test(args[at - 1] ?? '')).length >
          1,
        'with an output file',
      ),
  },
  find: {
    judge: (args) => {
      const action = args.find(
        (item) => item === '-delete' || /^-f(?:print0?|printf|ls)$/.test(item),
      );
      return when(action !== undefined, `${action}, which changes files`);
    },
  },
  curl: { judge: judgeCurl },
  tar: { judge: judgeTar },
  ...forms('gzip gunzip', { judge: compressor('S') }),
  ...forms('bzip2 bunzip2', { judge: compressor('') }),
  ...forms('xz unxz lzma unlzma', { judge: compressor('SCFTM') }),
  ...forms('zstd unzstd', { judge: compressor('DoM') }),
  date: {
    judge: (args) =>
      when(
        optionAmong(args, 's', 'dfIr', ['set']) !== null ||
          args.some(
            (item, at) => /^\d{4}/.test(item) && !/^(?:-d|--date)$/.test(args[at - 1] ?? ''),
          ),
        '-s or a time, which sets the clock',
      ),
  },
  hostname: {
    judge: (args) =>
      when(
        optionAmong(args, 'Fb', '', ['file', 'boot']) !== null || args.some(isOperand),
        'with a name, which renames the host',
      ),
  },
  ss: {
    judge: (args) =>
      when(
        optionAmong(args, 'KD', 'fAFND', ['kill', 'diag']) !== null,
        '-K or -D, which closes sockets or writes a file',
      ),
  },
  journalctl: {
    judge: (args) =>
      when(
        optionAmong(
          args,
          '',
          '',
          [
            'vacuum-size',
            'vacuum-time',
            'vacuum-files',
            'rotate',
            'flush',
            'sync',
            'setup-keys',
            'update-catalog',
            'relinquish-var',
            'smart-relinquish-var',
            'cursor-file',
          ],
          ['cursor'],
        ) !== null,
        'with an option that changes the journal or writes a file',
      ),
  },
  dmesg: {
    judge: (args) =>
      when(
        optionAmong(args, 'CcnDE', 'Ffls', [
          'clear',
          'read-clear',
          'console-level',
          'console-off',
          'console-on',
        ]) !== null,
        'with an option that clears or reconfigures the kernel log',
      ),
  },
  sysctl: {
    judge: (args) =>
      when(
        optionAmong(args, 'wpf', 'r', ['write', 'load', 'system']) !== null ||
          args.some((item) => isOperand(item) && item.includes('=')),
        'with a setting, which changes the kernel',
      ),
  },
  ip: {
    judge: (args) =>
      when(
        args.some((item) =>
          /^(?:add|del|delete|set|flush|replace|change|append|-b|--?batch)$/.test(item),
        ),
        'with a change verb',
      ),
  },
  crontab: {
    judge: (args) =>
      when(
        !args.includes('-l') || optionAmong(args, 'rei', 'u', []) !== null,
        'without only -l, which replaces, edits or removes a crontab',
      ),
  },
  service: {
    judge: (args) => {
      const action = args[1] ?? '';
      if (/^(?:start|stop|restart|reload|force-reload)$/.test(action)) {
        return { write: `${action}, which changes a service` };
      }
      return action === 'status' || args[0] === '--status-all'
        ? {}
        : { unverified: named('service', action) };
    },
  },
  nginx: {
    judge: (args) => {
      if (args.includes('-s')) {
        return { write: '-s, which signals the server' };
      }
      return when(
        !args.some((item) => /^-[tTvV]$/.test(item)),
        'without -t, which starts a server',
      );
    },
  },
  'redis-cli': {
    judge: (args) =>
      args.some((item) =>
        /^(?:del|unlink|set|flushall|flushdb|expire|rename|shutdown|save|bgsave|bgrewriteaof)$/i.test(
          item,
        ),
      )
        ? { write: 'with a command that changes data' }
        : { unverified: 'redis-cli' },
  },
  php: {
    judge: (args) => {
      const command = args[0] === 'artisan' ? (args[1] ?? '') : '';
      if (ARTISAN_WRITES.test(command)) {
        return { write: `artisan ${command}, which changes the application` };
      }
      return { unverified: args[0] === 'artisan' ? named('php artisan', command) : 'php' };
    },
  },
  ...forms('psql mysql mariadb sqlite3', sqlClient),
};

const formOf = (program: string): WriteForm | undefined => {
  const key = program.startsWith('mkfs.') ? 'mkfs' : program;
  return Object.hasOwn(KNOWN_WRITE_FORMS, key) ? KNOWN_WRITE_FORMS[key] : undefined;
};

/** Builtins and programs that cannot write whatever their arguments; a redirection beside one is
 *  judged on its own. */
const PURE = set(
  ': [ [[ true false cd pwd echo printf test exit return read local export unset shift break continue wait set umask ulimit shopt sync sleep seq which type basename dirname readlink realpath ls cat head tail wc stat du df free uptime uname id whoami nproc lscpu lsblk ps pgrep netstat vmstat iostat mpstat lsof grep egrep fgrep zgrep zcat cut tr nl rev column paste comm diff cmp md5sum sha1sum sha256sum getent printenv jq',
);

/** Programs whose arguments are data to them, never a program they start, so an argument spelled
 *  like a writer (`grep rm`, `systemctl status install`) is not read as one. Every other program
 *  may start what it is handed (`nsenter -t 1 -m rm x`). */
const ITEMS_ARE_DATA = new Set([
  ...PURE,
  ...set(
    'tac sed sort uniq find journalctl systemctl docker docker-compose git curl ss date hostname ip sysctl crontab',
  ),
]);

/** Words that open or close a compound command and are followed by the command itself. */
const LEAD_WORDS = set('! { } if then else elif fi do done while until');
/** Compound headers whose words are data, not a program to run. */
const HEADERS = set('for case select');
/** A program that starts another one. */
interface Wrapper {
  /** Options whose value is the next word. */
  values: readonly string[];
  /** Plain words before the program (`timeout`'s duration, `flock`'s lock file). */
  operands: number;
  /** The wrapper does something of its own that cannot be vouched for. */
  unverified?: true;
}

const WRAPPERS: Record<string, Wrapper> = {
  sudo: { values: ['-u', '-g', '-h', '-p', '-C', '-D', '-r', '-t', '-T', '-U'], operands: 0 },
  doas: { values: ['-u', '-C'], operands: 0 },
  nice: { values: ['-n', '--adjustment'], operands: 0 },
  ionice: { values: ['-c', '-n', '-p'], operands: 0, unverified: true },
  timeout: { values: ['-s', '--signal', '-k', '--kill-after'], operands: 1 },
  nohup: { values: [], operands: 0 },
  setsid: { values: [], operands: 0 },
  stdbuf: { values: ['-i', '-o', '-e'], operands: 0 },
  env: { values: ['-u', '--unset', '-C', '--chdir'], operands: 0 },
  xargs: { values: ['-n', '-P', '-I', '-d', '-E', '-L', '-s', '-a'], operands: 0 },
  flock: { values: ['-w', '--timeout', '-E'], operands: 1, unverified: true },
  chroot: { values: [], operands: 1, unverified: true },
  time: { values: [], operands: 0 },
  exec: { values: ['-a'], operands: 0 },
  command: { values: [], operands: 0 },
  builtin: { values: [], operands: 0 },
  busybox: { values: [], operands: 0 },
};

/** `env -S`/`--split-string` holds a whole command line in one word: that word, or null. */
function splitString(item: string, next: string): string | null {
  if (item.startsWith('--')) {
    const [name = '', ...glued] = item.split('=');
    if (!abbreviates(name, 'split-string')) {
      return null;
    }
    return glued.length > 0 ? glued.join('=') : next;
  }
  const found = /^-[i0v]*S(.*)$/s.exec(item);
  return found === null ? null : found[1] || next;
}

/** A value bash runs when it reads it as a variable name or in arithmetic: an array subscript
 *  holding a substitution, spelled as text. */
const LATENT_SUBSCRIPT = /(?<![$\w{])[A-Za-z_]\w*\[[^\]]*(?:\$\(|`)/;

/** A word that may turn into any number of words, options included, when the shell fills it. */
const mayBeAnything = (word: ShellWord): boolean =>
  (word.dynamic && /^[$`]/.test(word.text)) || /\{[^{}]*,[^{}]*\}/.test(word.text);

/** How many words a wrapper's option takes: itself, and the next one when it, or the last letter
 *  of its cluster (`sudo -nu <user>`), takes a value. */
function optionWidth(item: string, values: readonly string[]): number {
  if (item.startsWith('--')) {
    return values.includes(item) ? 2 : 1;
  }
  const letters = [...item.slice(1)];
  const at = letters.findIndex((letter) => values.includes(`-${letter}`));
  return at !== -1 && at === letters.length - 1 ? 2 : 1;
}

const programName = (word: string): string => word.slice(word.lastIndexOf('/') + 1);

const wordsOf = (words: readonly string[]): ShellWord[] =>
  words.map((text) => ({ text, dynamic: false }));

/** `writes` are the forms known to change something, `unverified` what cannot be vouched for. */
export interface GuardReport {
  writes: string[];
  unverified: string[];
}

class Guard {
  /** Each known write, and whether its program writes on every run. */
  readonly writes = new Map<string, boolean>();
  readonly unverified = new Set<string>();

  private write(reason: string, everyRun = false): void {
    this.writes.set(reason, everyRun || (this.writes.get(reason) ?? false));
  }

  private readonly judged = new Set<string>();

  script(source: string, depth: number): void {
    if (depth > PROBE_GUARD_MAX_DEPTH) {
      this.unverified.add('shell nested too deeply to read');
      return;
    }
    if (this.judged.has(source)) {
      return;
    }
    if (this.judged.size >= PROBE_GUARD_MAX_SCRIPTS) {
      this.unverified.add('more nested scripts than sshepherd reads');
      return;
    }
    this.judged.add(source);
    for (const reading of shellReadings(source)) {
      const scan = scanShell(source, PROBE_GUARD_MAX_DEPTH, reading);
      if (!scan.complete) {
        this.unverified.add('a quote, substitution or heredoc that never closes');
      }
      for (const command of scan.commands) {
        this.command(command, depth);
      }
    }
  }

  private command(command: ShellCommand, depth: number): void {
    for (const { op, target, compares } of command.redirects) {
      const duplicates = op === '>&' && /^(?:\d+|-)$/.test(target.text);
      const reads = op.startsWith('<') && op !== '<>';
      const discarded = /^\/dev\/(?:null|stdout|stderr)$/.test(target.text);
      if (!reads && !duplicates && !discarded && formOf('>')?.redirect === true) {
        // A target with a slash is a path no arithmetic or comparison would name.
        if (compares && !target.text.includes('/')) {
          this.unverified.add(`${op} that sh reads as a redirect and bash as a comparison`);
        } else {
          this.write(`redirects output into a file (${op})`);
        }
      }
    }
    this.argv(command.words, command, depth);
  }

  argv(words: readonly ShellWord[], input: Input, depth: number): void {
    if (words.some((word) => !word.dynamic && LATENT_SUBSCRIPT.test(word.text))) {
      this.unverified.add('a value bash would run as an array subscript');
    }
    let at = 0;
    for (;;) {
      const word = words[at]?.text;
      if (word === undefined || HEADERS.has(word)) {
        return;
      }
      if (word === 'function') {
        // `function name { body`: the name is skipped, the body is judged.
        at += 2;
        continue;
      }
      if (!LEAD_WORDS.has(word) && !/^[A-Za-z_]\w*\+?=/.test(word)) {
        break;
      }
      this.assignment(word, depth);
      at += 1;
    }
    const head = words[at] as ShellWord;
    if (head.dynamic) {
      this.unverified.add('a program named at run time');
      return;
    }
    const program = programName(head.text);
    const rest = words.slice(at + 1);
    const wrapper = Object.hasOwn(WRAPPERS, program) ? WRAPPERS[program] : undefined;
    if (wrapper !== undefined) {
      this.wrapped(program, wrapper, rest, input, depth);
      return;
    }
    this.program(program, rest, input, depth);
  }

  private assignment(word: string, depth: number): void {
    const found = /^([A-Za-z_]\w*)\+?=([\s\S]*)$/.exec(word);
    if (found !== null && COMMAND_VARIABLES.has(found[1] ?? '')) {
      this.script(found[2] ?? '', depth + 1);
    }
  }

  private wrapped(
    name: string,
    wrapper: Wrapper,
    rest: readonly ShellWord[],
    input: Input,
    depth: number,
  ): void {
    if (name === 'command' && /^-[vV]$/.test(rest[0]?.text ?? '')) {
      return;
    }
    if (wrapper.unverified === true) {
      this.unverified.add(name);
    }
    const own = formOf(name)?.wrapperOptions;
    let at = 0;
    let operands = wrapper.operands;
    let shell = false;
    let replaces = false;
    while (at < rest.length) {
      const item = rest[at]?.text ?? '';
      if (name === 'flock' && item === '-c') {
        this.script(rest[at + 1]?.text ?? '', depth + 1);
        return;
      }
      const split = name === 'env' ? splitString(item, rest[at + 1]?.text ?? '') : null;
      if (split !== null) {
        const after = item.includes('=') || !/S$|^--[a-z-]+$/.test(item) ? at + 1 : at + 2;
        const tail = rest.slice(after).map((word) => word.text);
        this.script([split, ...tail].join(' '), depth + 1);
        this.unverified.add('env -S');
        return;
      }
      if (item === '--') {
        at += 1 + operands;
        break;
      }
      if (item.startsWith('-')) {
        const letters = wrapper.values.map((value) => value.replace(/^-/, '')).join('');
        if (own !== undefined && optionAmong([item], own.short, letters, own.long, ['env'])) {
          this.write(`runs ${name} ${item}, which edits files`);
        }
        shell ||= name === 'sudo' && /^(?:-[A-Za-z]*[si]|--shell|--login)$/.test(item);
        replaces ||= name === 'xargs' && /^(?:-I|-i|--replace)/.test(item);
        at += optionWidth(item, wrapper.values);
      } else if (name === 'env' && item.includes('=')) {
        this.assignment(item, depth);
        at += 1;
      } else if (operands > 0) {
        operands -= 1;
        at += 1;
      } else {
        break;
      }
    }
    const inner = rest.slice(at);
    if (shell && inner.length === 1 && /\s/.test(inner[0]?.text ?? '')) {
      this.script(inner[0]?.text ?? '', depth + 1);
    }
    if (inner.length > 0) {
      // xargs adds what it reads to the end of the command unless `-I` places it.
      const fed = name === 'xargs' && !replaces ? wordsOf(['{}']) : [];
      this.argv([...inner, ...fed], name === 'xargs' ? { stdin: [] } : input, depth);
    }
  }

  /** Judges every script `program` is handed to run. */
  private carried(program: string, args: readonly ShellWord[], input: Input, depth: number): void {
    const carrier = Object.hasOwn(CARRIERS, program) ? CARRIERS[program] : undefined;
    if (carrier === undefined) {
      return;
    }
    const texts = args.map((word) => word.text);
    const found = carrier(args, texts, input);
    for (const script of found.scripts) {
      this.script(script, depth + 1);
    }
    if (found.write !== undefined) {
      this.write(`runs ${program} ${found.write}`);
    }
    if (found.unverified !== undefined) {
      this.unverified.add(found.unverified);
    }
  }

  private program(program: string, words: readonly ShellWord[], input: Input, depth: number): void {
    const args = words.map((word) => word.text);
    if (program === 'export') {
      for (const item of args) {
        this.assignment(item, depth);
      }
    }
    if (PURE.has(program)) {
      return;
    }
    if (SHELL_PROGRAMS.has(program)) {
      const script = shellScript(words, input, PROBE_GUARD_MAX_DEPTH);
      if (script === null) {
        this.unverified.add(`${program} running a script sshepherd does not read`);
      } else {
        this.script(script, depth + 1);
      }
      return;
    }
    this.carried(program, words, input, depth);
    if (program === 'eval' || program === 'trap' || program === 'alias') {
      return;
    }
    if (program === 'ip' && this.netnsRuns(words, input, depth)) {
      return;
    }
    const form = formOf(program);
    if (form?.every !== undefined) {
      this.write(`runs ${program}, which ${form.every}`, true);
      return;
    }
    if (!ITEMS_ARE_DATA.has(program) && this.handsOnWriter(program, words, input, depth)) {
      return;
    }
    if ((program === 'docker' || program === 'docker-compose') && form !== undefined) {
      this.docker(program, args, input, depth);
      return;
    }
    if (program === 'find') {
      this.findRuns(args, depth);
    }
    if (form === undefined) {
      this.unverified.add(program);
      return;
    }
    if (words.some(mayBeAnything)) {
      this.unverified.add(`${program} with arguments filled in at run time`);
    }
    const found =
      form.verbs !== undefined
        ? judgeVerb(program, form.verbs, args)
        : (form.judge?.(args, input.stdin, program) ?? { unverified: program });
    if (found.write !== undefined) {
      if (form.writer !== undefined) {
        this.write(`runs ${program}, which ${form.writer}`, true);
      } else {
        this.write(`runs ${program} ${found.write}`);
      }
    } else if (found.unverified !== undefined) {
      this.unverified.add(found.unverified);
    }
  }

  /** `ip netns exec <namespace> <command>` starts the command. */
  private netnsRuns(words: readonly ShellWord[], input: Input, depth: number): boolean {
    const at = words.findIndex(
      (word, index) =>
        /^net(?:ns?)?$/.test(word.text) && /^e(?:x(?:ec?)?)?$/.test(words[index + 1]?.text ?? ''),
    );
    if (at === -1) {
      return false;
    }
    this.unverified.add('ip netns exec');
    this.argv(words.slice(at + 3), input, depth + 1);
    return true;
  }

  /** A program not known to treat its arguments as data may start a writer or a shell it is
   *  handed (`nsenter -t 1 -m rm x`, `chrt 1 sh -c '...'`). */
  private handsOnWriter(
    program: string,
    words: readonly ShellWord[],
    input: Input,
    depth: number,
  ): boolean {
    for (const [at, word] of words.entries()) {
      const name = programName(word.text);
      if (SHELL_PROGRAMS.has(name)) {
        this.argv(words.slice(at), input, depth + 1);
        continue;
      }
      const form = formOf(name);
      const after = words.slice(at + 1).map((item) => item.text);
      const does =
        form?.writer !== undefined
          ? form.judge?.(after, [], name).write
          : form?.every === 'changes the host'
            ? undefined
            : form?.every;
      if (does !== undefined) {
        this.write(
          `runs ${program}, which may start the ${name} it is handed, and ${name} ${does}`,
          true,
        );
        return true;
      }
    }
    return false;
  }

  private docker(program: string, args: readonly string[], input: Input, depth: number): void {
    let verbs = program === 'docker' ? DOCKER : COMPOSE;
    let label = program;
    let rest = args.slice(verbAt(args, verbs.values));
    if (label === 'docker' && rest[0] === 'compose') {
      verbs = COMPOSE;
      label = 'docker compose';
      rest = rest.slice(1);
      rest = rest.slice(verbAt(rest, verbs.values));
    } else if (label === 'docker' && DOCKER_OBJECTS.has(rest[0] ?? '')) {
      const object = rest[0] as string;
      const verb = rest[1] ?? '';
      if (object === 'container' && !DOCKER_OBJECT_READS.has(verb)) {
        rest = rest.slice(1);
      } else {
        if (DOCKER_OBJECT_WRITES.has(verb)) {
          this.write(`runs docker ${object} ${verb}, which changes something`);
        } else if (!DOCKER_OBJECT_READS.has(verb)) {
          this.unverified.add(named(`docker ${object}`, verb));
        }
        return;
      }
    }
    if (rest[0] === 'exec') {
      const inner = rest.slice(1);
      const target = verbAt(inner, DOCKER_EXEC_VALUES);
      this.argv(wordsOf(inner.slice(target + 1)), input, depth + 1);
      return;
    }
    if (rest[0] === 'cp' && /^(?:-|\/dev\/stdout)$/.test(rest.at(-1) ?? '')) {
      return;
    }
    if (
      verbs === DOCKER &&
      (rest[0] === 'save' || rest[0] === 'export') &&
      optionAmong(rest.slice(1), 'o', '', ['output']) !== null
    ) {
      this.write(`runs ${label} ${rest[0]} -o, which writes a file`);
      return;
    }
    if (verbs === COMPOSE && rest[0] === 'config') {
      if (optionAmong(rest, 'o', '', ['output']) !== null) {
        this.write(`runs ${label} config -o, which writes a file`);
        return;
      }
    }
    const found = judgeVerb(label, verbs, rest);
    if (found.write !== undefined) {
      this.write(`runs ${label} ${found.write}`);
    } else if (found.unverified !== undefined) {
      this.unverified.add(found.unverified);
    }
  }

  /** The commands `find -exec` starts are judged like any other. */
  private findRuns(args: readonly string[], depth: number): void {
    for (let at = 0; at < args.length; at += 1) {
      if (/^-(?:exec|execdir|ok|okdir)$/.test(args[at] ?? '')) {
        const end = args.findIndex((word, index) => index > at && (word === ';' || word === '+'));
        const inner = args.slice(at + 1, end === -1 ? args.length : end);
        this.argv(wordsOf(inner), { stdin: [] }, depth + 1);
        at = end === -1 ? args.length : end;
      }
    }
  }
}

/** Judges shell text: a probe step, or a recipe step the lint reads. */
export function judgeScript(source: string): GuardReport {
  const guard = new Guard();
  guard.script(source, 0);
  return { writes: [...guard.writes.keys()], unverified: [...guard.unverified] };
}

/** The first known write in an argv, or `null`. `everyRun`: its program writes whatever it is
 *  told. */
export function knownWrite(argv: readonly string[]): { reason: string; everyRun: boolean } | null {
  const guard = new Guard();
  guard.argv(wordsOf(argv), { stdin: [] }, 0);
  const found = [...guard.writes].sort(([, a], [, b]) => Number(b) - Number(a))[0];
  return found === undefined ? null : { reason: found[0], everyRun: found[1] };
}
