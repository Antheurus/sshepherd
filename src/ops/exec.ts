import { closeSync, constants, fstatSync, openSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, join } from 'node:path';
import { describeError, execReadOnlyWarning } from '../errors.ts';
import {
  GIT_READ_OVERRIDES,
  GIT_SIGNER_OVERRIDES,
  gitConfigWords,
  gitDriverAwk,
  gitReadExport,
} from '../git-safety.ts';
import {
  EXEC_DEF_MAX_TIMEOUT_SEC,
  EXEC_MAX_ARGV_ITEMS,
  EXEC_MAX_DEF_FILE_BYTES,
  EXEC_MAX_DEFS,
  EXEC_MAX_PARAM_BYTES,
  EXEC_MAX_PARAMS,
  EXEC_MAX_PATH_PARAMS,
  EXEC_TIMEOUT_SEC,
} from '../limits.ts';
import { arg, DRY_RUN_ARG, optStrOrNull, reqStr } from '../op-args.ts';
import { capLines, recountLines } from '../parsers/logs-shape.ts';
import { shellJoinExact, shq } from '../quote.ts';
import { maskPemBodyChunks, maskPemLines } from '../scrub.ts';
import {
  hasControlChar,
  insideRoot,
  ownerWalkHelpers,
  pathUnderRoot,
  realpathRead,
  SHELL_METACHARS,
} from '../shell-values.ts';
import { didYouMean } from '../suggest.ts';
import { declaredContainers } from '../targets.ts';
import { parseTomlFile } from '../toml-parse.ts';
import {
  type EnvelopeWarning,
  type ErrorInfo,
  type OpContext,
  OpError,
  type OpSpec,
  Premasked,
} from '../types.ts';

/**
 * Named exec: the only way sshepherd runs a command the registry does not know, and only one a
 * human declared in `~/.config/sshepherd/exec/<alias>.toml` (0600, owned by the user). A definition
 * is an argv array, never a shell string; each `{param}` fills one whole argv element after its
 * value passed the universal gates (length, control characters, leading `-`, shell metacharacters,
 * a shell name) and its declared type. A `path` param is resolved by `realpath` on the host and must
 * still lie under its `under` root there, so a symlink cannot lead it out. Free text and scripts are
 * not accepted (plan assumption A2); `allow_shell = true` is the human's explicit opt-in for a def
 * whose argv runs a shell or another program that executes code it is handed.
 *
 * Two ops instead of one because a def's `mutating` decides the gate: `exec run` takes read-only
 * defs at the `read` profile with no `--yes`, `exec change` takes any def at `deploy` with `--yes`.
 * The CLI's `exec <alias> <name>` picks one from the def; `exec run` re-reads it and refuses a
 * mutating def, so a def edited between the two reads can only fail closed.
 */

type ParamType =
  | { type: 'enum'; values: string[] }
  | { type: 'int'; min: number; max: number }
  | { type: 'path'; under: string }
  | { type: 'regex'; pattern: RegExp; source: string }
  | { type: 'container' };

interface ParamDef {
  name: string;
  spec: ParamType;
  default: string | null;
}

export interface ExecDef {
  name: string;
  summary: string | null;
  argv: string[];
  mutating: boolean;
  container: string | null;
  allowShell: boolean;
  sudoStrictWriters: boolean;
  strictReadonly: boolean;
  timeoutSec: number | null;
  params: ParamDef[];
}

const DEF_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const PARAM_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,31}$/;
const CONTAINER_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;
const SLOT = /^\{([A-Za-z_][A-Za-z0-9_]{0,31})\}$/;
const DEF_KEYS = new Set([
  'summary',
  'argv',
  'mutating',
  'container',
  'allow_shell',
  'sudo_strict_writers',
  'strict_readonly',
  'timeout',
  'params',
]);
const PARAM_KEYS: Record<ParamType['type'], string[]> = {
  enum: ['values'],
  int: ['min', 'max'],
  path: ['under'],
  regex: ['pattern'],
  container: [],
};

/** Shells: argv naming one anywhere, or a value naming one, needs `allow_shell`. `su` runs the
 *  target user's shell, so it is one. */
const SHELLS = new Set([
  'sh',
  'bash',
  'dash',
  'zsh',
  'ksh',
  'mksh',
  'ash',
  'yash',
  'fish',
  'csh',
  'tcsh',
  'busybox',
  'su',
]);
/** General-purpose interpreters: each runs text it is handed as code, so they are treated exactly
 *  like a shell. `ssh` runs its command in the remote user's shell; `script -c` and `watch` run
 *  theirs through `sh -c`. */
const INTERPRETERS = new Set([
  'perl',
  'python',
  'pypy',
  'ruby',
  'irb',
  'node',
  'nodejs',
  'deno',
  'bun',
  'lua',
  'tclsh',
  'wish',
  'expect',
  'awk',
  'gawk',
  'mawk',
  'nawk',
  'pwsh',
  'powershell',
  'Rscript',
  'script',
  'watch',
  'ssh',
]);

/** A program's name as the code-runner lists match it: the basename, case-sensitive, with a
 *  version suffix dropped (`/usr/bin/python3.11` is `python`, `php8.2` is `php`). */
function programName(item: string): string {
  return basename(item).replace(/[\d.]+$/, '');
}

function runsCodeByName(item: string): boolean {
  const name = programName(item);
  return SHELLS.has(name) || INTERPRETERS.has(name);
}

/** `--name[=v]` names one of `options`, abbreviations included (GNU tools accept any unambiguous
 *  prefix, so `--use` is `--use-compress-program`). */
function longOptionIn(item: string, options: readonly string[]): boolean {
  if (!item.startsWith('--') || item.length < 4) {
    return false;
  }
  const name = item.slice(2).split('=')[0] ?? '';
  return options.some((option) => option.startsWith(name));
}

/** A short-option cluster (`-xIf`) holding one of `letters`. */
function shortOptionIn(item: string, letters: string): boolean {
  return /^-[A-Za-z]/.test(item) && [...item.slice(1)].some((char) => letters.includes(char));
}

/** `--name[=v]` as GNU getopt_long reads it: `option` itself, or a prefix of it unless that prefix
 *  is spelled exactly as another of the program's options (`exacts`), which getopt prefers. */
function abbreviates(item: string, option: string, exacts: readonly string[] = []): boolean {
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
function sedScriptCommands(script: string): Set<'e' | 'r' | 'w'> {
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

/** sed's scripts in `mode`, read by the same exact-spelling option reader rule A7 uses: every
 *  `-e`/`--expression` value, or the first operand when there is none (a `-f` file counts as an
 *  empty script, its content being out of reach). `problem` is set when the options cannot be read
 *  exactly, so the scripts cannot be found. */
function sedScripts(rest: readonly string[], mode: ParseMode): DataArgv {
  const read = readOptions('sed', rest, SED_OPTIONS, mode);
  return { ...read, code: read.code.length > 0 ? read.code : read.operands.slice(0, 1) };
}

/** Whether sed, followed by `rest`, runs code: a script that is a param (the caller would write
 *  the sed program), a literal one holding `e`, a script or script file filled by a param, or
 *  options sshepherd cannot read by exact spelling (it could then not say which item is the
 *  script). Read both ways sed parses: GNU getopt moving options past operands, and option parsing
 *  stopping at the first operand (POSIXLY_CORRECT from an `env` prefix or the host's login
 *  environment, busybox, BSD). */
function sedRunsCode(rest: readonly string[]): boolean | string {
  for (const mode of ['permute', 'stop'] as const) {
    const read = sedScripts(rest, mode);
    if (read.problem !== null) {
      return read.problem.includes('reads code')
        ? true
        : `runs sed with options sshepherd cannot read by exact spelling, so it cannot tell which item is the script (${read.problem})`;
    }
    if (read.code.some((script) => SLOT.test(script) || sedScriptCommands(script).has('e'))) {
      return true;
    }
  }
  return false;
}

/** The options before a program's first operand (its script, or a git subcommand), skipping the
 *  value of each option in `valueShort`; an option in `stopShort` ends them after its value. */
function leadingOptions(rest: readonly string[], valueShort: string, stopShort = ''): string[] {
  const options: string[] = [];
  for (let index = 0; index < rest.length; index += 1) {
    const item = rest[index] ?? '';
    if (item === '--' || !item.startsWith('-')) {
      break;
    }
    options.push(item);
    const letter = item.length === 2 ? (item[1] ?? '') : '';
    if (letter !== '' && valueShort.includes(letter)) {
      index += 1;
      if (stopShort.includes(letter)) {
        break;
      }
    }
  }
  return options;
}

/** Programs that run code only through certain options: each names, for the items after it,
 *  whether they make it a code runner. */
const RUNS_CODE_WITH: Record<string, (rest: readonly string[]) => boolean | string> = {
  php: (rest) =>
    leadingOptions(rest, 'cdzfrBRFE', 'f').some(
      (item) =>
        (!item.startsWith('--') && /^-[rBRE]/.test(item)) ||
        longOptionIn(item, ['run', 'process-begin', 'process-code', 'process-end']),
    ),
  find: (rest) =>
    rest.some((item) => ['-exec', '-execdir', '-ok', '-okdir', '-delete'].includes(item)),
  git: (rest) =>
    leadingOptions(rest, 'cC').some(
      (item) => item === '-c' || longOptionIn(item, ['exec-path', 'config-env']),
    ) ||
    rest.some(
      (item) =>
        item.startsWith('core.') ||
        longOptionIn(item, ['upload-pack', 'receive-pack', 'exec', 'open-files-in-pager']) ||
        (rest[gitSubcommandAt(rest)] === 'grep' && /^-O/.test(item)),
    ),
  tar: (rest) =>
    rest.some(
      (item, index) =>
        longOptionIn(item, [
          'to-command',
          'use-compress-program',
          'checkpoint-action',
          'info-script',
          'new-volume-script',
          'rsh-command',
          'rmt-command',
        ]) ||
        (!item.startsWith('--') && shortOptionIn(item, 'IF')) ||
        (index === 0 && /^[A-Za-z]+$/.test(item) && /[IF]/.test(item)),
    ),
  rsync: (rest) =>
    rest.some(
      (item) =>
        longOptionIn(item, ['rsh', 'rsync-path']) ||
        (!item.startsWith('--') && shortOptionIn(item, 'e')),
    ),
  scp: (rest) => rest.some((item) => !item.startsWith('--') && shortOptionIn(item, 'SoF')),
  sed: sedRunsCode,
  env: (rest) => rest.some((item) => item === '-S' || longOptionIn(item, ['split-string'])),
  sort: (rest) => rest.some((item) => longOptionIn(item, ['compress-program'])),
};

/** Programs that start another program: per wrapper, its options that take a value and those
 *  that make it start a shell (short letters, long names), and how many operands come before the
 *  program it runs. */
interface Wrapper {
  valueShort: string;
  valueLong: string[];
  shellShort?: string;
  shellLong?: string[];
  operands: number;
  assignments?: true;
  /** Run with no program, it starts a shell (`chroot /jail`). */
  bareIsShell?: true;
}
const WRAPPERS: Record<string, Wrapper> = {
  env: {
    valueShort: 'auCSP',
    valueLong: ['argv0', 'unset', 'chdir', 'split-string'],
    operands: 0,
    assignments: true,
  },
  nice: { valueShort: 'n', valueLong: ['adjustment'], operands: 0 },
  timeout: { valueShort: 'ks', valueLong: ['kill-after', 'signal'], operands: 1 },
  stdbuf: {
    valueShort: 'ioe',
    valueLong: ['input', 'output', 'error'],
    operands: 0,
  },
  nohup: { valueShort: '', valueLong: [], operands: 0 },
  xargs: {
    valueShort: 'adEILnPs',
    valueLong: ['arg-file', 'delimiter', 'max-args', 'max-procs', 'max-chars', 'process-slot-var'],
    operands: 0,
  },
  setsid: { valueShort: '', valueLong: [], operands: 0 },
  sudo: {
    valueShort: 'ughpCDrtTUR',
    valueLong: [
      'user',
      'group',
      'host',
      'prompt',
      'close-from',
      'chdir',
      'role',
      'type',
      'command-timeout',
      'other-user',
      'chroot',
    ],
    shellShort: 'si',
    shellLong: ['shell', 'login'],
    operands: 0,
    assignments: true,
  },
  doas: { valueShort: 'uC', valueLong: [], shellShort: 's', operands: 0 },
  chroot: {
    valueShort: '',
    valueLong: ['userspec', 'groups'],
    operands: 1,
    bareIsShell: true,
  },
};

/** The program `argv`'s wrappers start and its index (`argv.length` when they start none), the
 *  `NAME=value` items the wrappers set on the way, or why the chain runs code: the program is a
 *  param (the caller would pick it), or a wrapper starts a shell. */
function wrappedProgram(argv: readonly string[]): {
  at: number;
  problem: string | null;
  assignments: string[];
} {
  let at = 0;
  const assignments: string[] = [];
  for (;;) {
    const program = programName(argv[at] ?? '');
    const wrapper = Object.hasOwn(WRAPPERS, program) ? WRAPPERS[program] : undefined;
    if (wrapper === undefined) {
      return {
        at,
        problem: SLOT.test(argv[at] ?? '') ? 'the program it runs is a param' : null,
        assignments,
      };
    }
    const name = program;
    at += 1;
    let operands = wrapper.operands;
    while (at < argv.length) {
      const item = argv[at] ?? '';
      if (item === '--') {
        at += 1;
        break;
      }
      if (item.startsWith('--')) {
        if (longOptionIn(item, wrapper.shellLong ?? [])) {
          return { at, problem: `${name} ${item} starts a shell`, assignments };
        }
        at += longOptionIn(item, wrapper.valueLong) && !item.includes('=') ? 2 : 1;
        continue;
      }
      if (/^-./.test(item)) {
        let step = 1;
        for (const [index, letter] of [...item.slice(1)].entries()) {
          if ((wrapper.shellShort ?? '').includes(letter)) {
            return { at, problem: `${name} -${letter} starts a shell`, assignments };
          }
          if (wrapper.valueShort.includes(letter)) {
            step = index === item.length - 2 ? 2 : 1;
            break;
          }
        }
        at += step;
        continue;
      }
      if (wrapper.assignments === true && /^[A-Za-z_][A-Za-z0-9_]*=/.test(item)) {
        assignments.push(item);
        at += 1;
        continue;
      }
      if (operands > 0) {
        operands -= 1;
        at += 1;
        continue;
      }
      break;
    }
    if (at >= argv.length) {
      return {
        at,
        problem: wrapper.bareIsShell === true ? `${name} with no program starts a shell` : null,
        assignments,
      };
    }
  }
}

/** How a data-only program reads one of its options: `flag` takes no value, `value` takes the
 *  next item or a glued one, `optional` only a glued one (`sed -i.bak`, `tail --follow=name`),
 *  `code` a value the program runs or reads as a script, which a param may never fill, `write` a
 *  value naming a file the program writes (a param may fill it; the def must then be mutating,
 *  `writerProblem`), and `refused` an option the program's table names only to refuse it: it runs a
 *  program or writes a file (`git log --output`, `git diff --ext-diff`). */
type OptionKind = 'flag' | 'value' | 'optional' | 'code' | 'write' | 'refused';

interface OptionTable {
  short: Record<string, OptionKind>;
  long: Record<string, OptionKind>;
}

/** One table from its spellings: short letters per kind, long names (without `--`) per kind,
 *  space-separated. Only these exact spellings pass: no GNU abbreviation, no unknown option. */
function options(spec: {
  flags?: string;
  values?: string;
  optional?: string;
  code?: string;
  write?: string;
  refused?: string;
  long?: string;
  longValues?: string;
  longOptional?: string;
  longCode?: string;
  longWrite?: string;
  longRefused?: string;
}): OptionTable {
  const short: Record<string, OptionKind> = {};
  const long: Record<string, OptionKind> = {};
  const shortKinds: [string | undefined, OptionKind][] = [
    [spec.flags, 'flag'],
    [spec.values, 'value'],
    [spec.optional, 'optional'],
    [spec.code, 'code'],
    [spec.write, 'write'],
    [spec.refused, 'refused'],
  ];
  for (const [letters, kind] of shortKinds) {
    for (const letter of letters ?? '') {
      short[letter] = kind;
    }
  }
  const longKinds: [string | undefined, OptionKind][] = [
    [spec.long, 'flag'],
    [spec.longValues, 'value'],
    [spec.longOptional, 'optional'],
    [spec.longCode, 'code'],
    [spec.longWrite, 'write'],
    [spec.longRefused, 'refused'],
  ];
  for (const [names, kind] of longKinds) {
    for (const name of (names ?? '').split(' ').filter((word) => word.length > 0)) {
      long[name] = kind;
    }
  }
  return { short, long };
}

const GREP_OPTIONS = options({
  flags: 'EFGPiywxzsvcLloqbHhnTZUarR',
  values: 'efmABCdD',
  long: 'extended-regexp fixed-strings basic-regexp perl-regexp ignore-case no-ignore-case word-regexp line-regexp null-data no-messages invert-match count files-without-match files-with-matches only-matching quiet silent byte-offset with-filename no-filename line-number line-buffered initial-tab null binary text recursive dereference-recursive',
  longValues:
    'regexp file max-count after-context before-context context label binary-files devices directories exclude exclude-from exclude-dir include',
  longOptional: 'color colour',
});
const SUM_OPTIONS = options({
  flags: 'bctwz',
  long: 'binary check tag text zero ignore-missing quiet status strict warn',
});
const DOCKER_STOP_OPTIONS = options({ values: 'st', longValues: 'signal time' });
const NO_OPTIONS = options({});
const SED_OPTIONS = options({
  flags: 'nErsuzb',
  values: 'l',
  optional: 'i',
  code: 'ef',
  long: 'quiet silent debug posix regexp-extended separate sandbox unbuffered null-data follow-symlinks binary',
  longValues: 'line-length',
  longOptional: 'in-place',
  longCode: 'expression file',
});
const SYSTEMCTL_OPTIONS = options({
  flags: 'aql',
  values: 'noptP',
  long: 'all quiet full no-pager no-legend plain value now no-block no-ask-password system user failed show-types',
  longValues: 'lines output property type state job-mode',
});

/** git's read-only subcommands and, per subcommand, its options by exact spelling (each one read
 *  in that subcommand's manual for git 2.39). Left out on purpose, so refused: anything that runs a
 *  program or writes (`--output`, `--ext-diff`, `--textconv`, `-O<orderfile>`, `--show-signature`,
 *  `cat-file --filters`, `--no-index`), reads stdin (`cat-file --batch*`), enters submodules
 *  (`--recurse-submodules`) or refreshes the index (`describe --dirty`/`--broken`, `ls-files -m`),
 *  and every branch or tag option that creates, moves, copies, deletes, signs or verifies. */
const GIT_LOG_OPTIONS = options({
  long: 'all branches tags remotes reverse no-merges merges first-parent date-order topo-order author-date-order oneline graph no-decorate abbrev-commit no-abbrev-commit shortstat numstat name-only name-status summary raw patch no-patch full-diff follow no-renames full-history simplify-merges ancestry-path left-right cherry-pick cherry-mark boundary source use-mailmap no-color minimal patience histogram ignore-all-space ignore-space-change ignore-blank-lines function-context regexp-ignore-case extended-regexp fixed-strings perl-regexp basic-regexp all-match invert-grep relative-date parents children no-notes',
  longValues:
    'max-count skip since after until before author committer grep format date encoding diff-filter max-parents min-parents unified',
  longOptional: 'abbrev decorate color pretty find-renames stat word-diff relative',
  longRefused: 'output ext-diff textconv show-signature no-index',
  flags: 'psuziEFPw',
  values: 'nGS',
  optional: 'UMC',
  refused: 'O',
});
const GIT_SUBCOMMANDS: Record<string, OptionTable> = {
  log: GIT_LOG_OPTIONS,
  show: GIT_LOG_OPTIONS,
  diff: options({
    flags: 'psuzaRwbq',
    optional: 'UMC',
    refused: 'O',
    long: 'cached staged numstat shortstat name-only name-status raw patch no-patch summary minimal patience histogram ignore-all-space ignore-space-change ignore-blank-lines function-context no-renames no-color exit-code quiet text',
    longValues: 'diff-filter unified',
    longOptional: 'stat find-renames word-diff relative abbrev color',
    longRefused: 'output ext-diff textconv no-index',
  }),
  status: options({
    flags: 'sbz',
    optional: 'u',
    long: 'short branch long null show-stash ahead-behind no-ahead-behind no-renames',
    longOptional: 'porcelain untracked-files ignored',
  }),
  'rev-parse': options({
    flags: 'q',
    long: 'verify quiet symbolic symbolic-full-name show-toplevel show-prefix show-cdup git-dir absolute-git-dir git-common-dir is-inside-work-tree is-inside-git-dir is-bare-repository is-shallow-repository all',
    longOptional: 'short abbrev-ref branches tags remotes',
  }),
  'ls-files': options({
    flags: 'ztvcdoisu',
    values: 'x',
    long: 'cached deleted others ignored stage unmerged directory no-empty-directory exclude-standard full-name error-unmatch deduplicate',
    longValues: 'exclude format',
    longOptional: 'abbrev',
  }),
  'ls-tree': options({
    flags: 'drtzl',
    long: 'long name-only name-status object-only full-name full-tree',
    longValues: 'format',
    longOptional: 'abbrev',
  }),
  'cat-file': options({
    flags: 'epts',
    long: 'allow-unknown-type use-mailmap mailmap',
    longRefused: 'textconv filters',
  }),
  blame: options({
    flags: 'bfnpctlsew',
    values: 'LS',
    optional: 'CM',
    long: 'incremental root show-stats show-name show-number porcelain line-porcelain show-email minimal',
    longValues: 'ignore-rev ignore-revs-file contents',
    longOptional: 'abbrev',
    longRefused: 'textconv',
  }),
  branch: options({
    flags: 'vqrali',
    refused: 'dDmMcCfut',
    long: 'verbose quiet remotes all list show-current ignore-case',
    longValues: 'contains no-contains merged no-merged sort points-at format',
    longOptional: 'abbrev color column',
    longRefused:
      'delete move copy force set-upstream-to unset-upstream edit-description track no-track create-reflog recurse-submodules',
  }),
  tag: options({
    flags: 'li',
    optional: 'n',
    refused: 'dvamFesuf',
    long: 'list ignore-case',
    longValues: 'contains no-contains merged no-merged sort points-at format',
    longOptional: 'column color',
    longRefused:
      'delete verify annotate message file edit sign local-user force create-reflog cleanup',
  }),
  describe: options({
    long: 'all tags long first-parent exact-match always contains debug',
    longValues: 'candidates match exclude',
    longOptional: 'abbrev',
    longRefused: 'dirty broken',
  }),
  shortlog: options({
    flags: 'cnse',
    optional: 'w',
    long: 'committer numbered summary email all branches tags remotes no-merges merges first-parent',
    longValues: 'group since after until before author committer grep max-count skip format',
  }),
};

/** git's global options that take the next item as their value when not written `--name=value`. */
const GIT_GLOBAL_VALUES = new Set([
  '-C',
  '-c',
  '--git-dir',
  '--work-tree',
  '--namespace',
  '--super-prefix',
  '--config-env',
  '--list-cmds',
]);

/** The index in `rest` (git's items) of its subcommand, past its global options. */
function gitSubcommandAt(rest: readonly string[]): number {
  let at = 0;
  while (at < rest.length) {
    const item = rest[at] ?? '';
    if (!item.startsWith('-')) {
      break;
    }
    at += GIT_GLOBAL_VALUES.has(item) ? 2 : 1;
  }
  return at;
}

/** A `git branch`/`git tag` whose options name `-l`/`--list` (alone or in a short cluster): only
 *  then are its operands patterns to list, not the name of one to create. */
function gitListsOnly(items: readonly string[], table: OptionTable): boolean {
  for (const item of items) {
    if (item === '--' || !item.startsWith('-')) {
      return false;
    }
    if (item === '--list') {
      return true;
    }
    if (item.startsWith('--')) {
      continue;
    }
    for (const letter of item.slice(1)) {
      if (letter === 'l') {
        return true;
      }
      if (table.short[letter] !== 'flag') {
        break;
      }
    }
  }
  return false;
}

/** git as a data-only program (decision D1): only `-C <literal directory>` before the subcommand,
 *  which is one of GIT_SUBCOMMANDS written literally, then that subcommand's options by exact
 *  spelling; a branch or tag only lists. The run itself switches off every command git's config
 *  can name (`gitPrelude`). */
function readGitArgv(rest: readonly string[], mode: ParseMode): DataArgv {
  const refuse = (problem: string): DataArgv => ({ problem, operands: [], code: [] });
  let at = 0;
  while (rest[at] === '-C') {
    const dir = rest[at + 1] ?? '';
    if (dir === '' || SLOT.test(dir) || dir.startsWith('-')) {
      return refuse(
        'hands git -C a param or no directory; with a param, git -C takes only a literal directory',
      );
    }
    at += 2;
  }
  const sub = rest[at] ?? '';
  if (sub.startsWith('-')) {
    return refuse(
      `puts git ${sub} before the subcommand; with a param only -C <literal directory> may come before it (no -c, --git-dir, --work-tree, --exec-path or --config-env)`,
    );
  }
  const table = Object.hasOwn(GIT_SUBCOMMANDS, sub) ? GIT_SUBCOMMANDS[sub] : undefined;
  if (table === undefined || SLOT.test(sub)) {
    return refuse(
      `hands a param to git ${sub}, which is not one of git's read-only subcommands (${Object.keys(GIT_SUBCOMMANDS).join(' ')}), written literally`,
    );
  }
  const items = rest.slice(at + 1);
  const read = readOptions(`git ${sub}`, items, table, mode);
  if (
    read.problem === null &&
    (sub === 'branch' || sub === 'tag') &&
    read.operands.length > 0 &&
    !gitListsOnly(items, table)
  ) {
    return refuse(
      `runs git ${sub} with an operand and no -l/--list, which creates a ${sub}; write --list before the pattern`,
    );
  }
  return read;
}

/** sudo as a param def may start it (decision D1): `sudo [-n] [-u <user>] <program> ...`, the
 *  user literal, no other sudo option, no `NAME=value`, no second sudo. `lead` is how many items
 *  the prefix takes; argv that is not sudo has lead 0. */
const SUDO_USER = /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/;
const SUDO_PARAM_TYPES: readonly ParamType['type'][] = ['path', 'int', 'enum'];
function sudoLead(argv: readonly string[]): { lead: number; problem: string | null } {
  if (programName(argv[0] ?? '') !== 'sudo') {
    return { lead: 0, problem: null };
  }
  const shapes =
    'with a param, sudo is allowed only as `sudo [-n] <program> ...` or `sudo [-n] -u <literal user> <program> ...`';
  let lead = 1;
  if (argv[lead] === '-n') {
    lead += 1;
  }
  if (argv[lead] === '-u') {
    if (!SUDO_USER.test(argv[lead + 1] ?? '')) {
      return { lead, problem: `runs sudo -u ${argv[lead + 1] ?? ''}: ${shapes}` };
    }
    lead += 2;
  }
  const next = argv[lead] ?? '';
  if (next === '' || next.startsWith('-')) {
    return { lead, problem: `runs sudo ${next || 'with no program'}: ${shapes}` };
  }
  if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(next)) {
    return { lead, problem: `sets ${next.split('=')[0]} through sudo: ${shapes}` };
  }
  if (programName(next) === 'sudo') {
    return { lead, problem: `runs sudo behind sudo: ${shapes}` };
  }
  return { lead, problem: null };
}

/** The data-only programs (rule A7): a param may appear in argv only when argv[0] is one of these,
 *  each a program that reads its arguments as data and never starts a program one of them names.
 *  `date` and `hostname` are not here: given one operand, each tries to set the clock or the host
 *  name. Every literal option is checked against the program's table by exact spelling. No option
 *  may follow the first operand (`paramProblem`). `subcommands`: the first item after the
 *  program is one of these, written literally, and the options after it are that subcommand's.
 *  `find`, `sed` and `php` are read by their own rules in `paramProblem`, and `git` by its own
 *  grammar (`readGitArgv`). */
const DATA_PROGRAMS: Record<
  string,
  { options: OptionTable; subcommands?: Record<string, OptionTable> }
> = {
  cat: {
    options: options({
      flags: 'AbeEnstTuv',
      long: 'show-all number-nonblank show-ends number squeeze-blank show-tabs show-nonprinting',
    }),
  },
  tac: {
    options: options({ flags: 'br', values: 's', long: 'before regex', longValues: 'separator' }),
  },
  head: {
    options: options({
      flags: 'qvz',
      values: 'cn',
      long: 'quiet silent verbose zero-terminated',
      longValues: 'bytes lines',
    }),
  },
  tail: {
    options: options({
      flags: 'fFqvz',
      values: 'cns',
      long: 'retry quiet silent verbose zero-terminated',
      longValues: 'bytes lines max-unchanged-stats pid sleep-interval',
      longOptional: 'follow',
    }),
  },
  ls: {
    options: options({
      flags: 'aAbBcCdDfFgGhHiklLmnNopqQrRsStuUvxXZ1',
      values: 'ITw',
      long: 'all almost-all author escape ignore-backups directory dired file-type full-time group-directories-first no-group human-readable si dereference-command-line dereference-command-line-symlink-to-dir dereference hide-control-chars show-control-chars inode kibibytes literal numeric-uid-gid quote-name recursive reverse size zero context',
      longValues:
        'block-size format hide ignore indicator-style quoting-style sort time time-style tabsize width',
      longOptional: 'classify color hyperlink',
    }),
  },
  du: {
    options: options({
      flags: '0abcDHhklLmPSsx',
      values: 'BdtX',
      long: 'null all apparent-size bytes total dereference-args human-readable inodes count-links dereference no-dereference separate-dirs si summarize one-file-system',
      longValues: 'block-size max-depth files0-from threshold time-style exclude-from exclude',
      longOptional: 'time',
    }),
  },
  df: {
    options: options({
      flags: 'ahHiklPT',
      values: 'Btx',
      long: 'all human-readable si inodes local no-sync portability sync total print-type',
      longValues: 'block-size type exclude-type',
      longOptional: 'output',
    }),
  },
  stat: {
    options: options({
      flags: 'Lft',
      values: 'c',
      long: 'dereference file-system terse',
      longValues: 'format printf cached',
    }),
  },
  wc: {
    options: options({
      flags: 'cmlLw',
      long: 'bytes chars lines max-line-length words',
      longValues: 'files0-from total',
    }),
  },
  grep: { options: GREP_OPTIONS },
  egrep: { options: GREP_OPTIONS },
  fgrep: { options: GREP_OPTIONS },
  zcat: { options: options({ flags: 'flqtv', long: 'force list quiet test verbose' }) },
  md5sum: { options: SUM_OPTIONS },
  sha1sum: { options: SUM_OPTIONS },
  sha256sum: { options: SUM_OPTIONS },
  readlink: {
    options: options({
      flags: 'femnqsvz',
      long: 'canonicalize canonicalize-existing canonicalize-missing no-newline quiet silent verbose zero',
    }),
  },
  realpath: {
    options: options({
      flags: 'eLmPqsz',
      long: 'canonicalize-existing canonicalize-missing logical physical quiet strip no-symlinks zero',
      longValues: 'relative-to relative-base',
    }),
  },
  echo: { options: options({ flags: 'neE' }) },
  id: { options: options({ flags: 'aZgGnruz', long: 'context group groups name real user zero' }) },
  uname: {
    options: options({
      flags: 'asnrvmpio',
      long: 'all kernel-name nodename kernel-release kernel-version machine processor hardware-platform operating-system',
    }),
  },
  uptime: { options: options({ flags: 'ps', long: 'pretty since' }) },
  free: {
    options: options({
      flags: 'bkmghlwtv',
      values: 'cs',
      long: 'bytes kibi mebi gibi tebi pebi kilo mega giga tera peta human lohi wide total committed si',
      longValues: 'count seconds',
    }),
  },
  ps: {
    options: options({
      flags: 'AadeNTrfFljHwMyLcxZ',
      values: 'CGgpqstuUoOk',
      long: 'deselect forest headers no-headers cumulative',
      longValues:
        'pid ppid sid tty user User group Group format sort cols columns lines width rows',
    }),
  },
  touch: {
    options: options({
      flags: 'acfhm',
      values: 'dtr',
      long: 'no-create no-dereference',
      longValues: 'date reference time',
    }),
  },
  mkdir: {
    options: options({
      flags: 'pvZ',
      values: 'm',
      long: 'parents verbose',
      longValues: 'mode',
      longOptional: 'context',
    }),
  },
  rmdir: { options: options({ flags: 'pv', long: 'ignore-fail-on-non-empty parents verbose' }) },
  rm: {
    options: options({
      flags: 'fiIrRdv',
      long: 'force recursive dir verbose one-file-system no-preserve-root preserve-root',
      longOptional: 'interactive',
    }),
  },
  cp: {
    options: options({
      flags: 'aAbdfiHlLnPprRsTuvxZ',
      values: 'St',
      long: 'archive attributes-only copy-contents debug force interactive link dereference no-clobber no-dereference parents recursive remove-destination strip-trailing-slashes symbolic-link no-target-directory keep-directory-symlink verbose one-file-system',
      longValues: 'suffix target-directory sparse no-preserve',
      longOptional: 'backup preserve reflink update context',
    }),
  },
  mv: {
    options: options({
      flags: 'bfinTuvZ',
      values: 'St',
      long: 'force interactive no-clobber no-copy strip-trailing-slashes no-target-directory verbose exchange debug',
      longValues: 'suffix target-directory',
      longOptional: 'backup update context',
    }),
  },
  ln: {
    options: options({
      flags: 'bdFfinLPrsTv',
      values: 'St',
      long: 'directory force interactive logical no-dereference physical relative symbolic no-target-directory verbose',
      longValues: 'suffix target-directory',
      longOptional: 'backup',
    }),
  },
  chmod: {
    options: options({
      flags: 'cfvR',
      long: 'changes silent quiet verbose no-preserve-root preserve-root recursive',
      longValues: 'reference',
    }),
  },
  chown: {
    options: options({
      flags: 'cfvhRHLP',
      long: 'changes silent quiet verbose dereference no-dereference no-preserve-root preserve-root recursive',
      longValues: 'from reference',
    }),
  },
  journalctl: {
    options: options({
      flags: 'aefklmqrxN',
      values: 'cDFgnopSUtTu',
      optional: 'b',
      long: 'all pager-end follow dmesg full merge no-full no-pager no-tail quiet reverse catalog utc system user list-boots show-cursor no-hostname header disk-usage',
      longValues:
        'cursor after-cursor directory field file grep output output-fields priority since until identifier exclude-identifier unit user-unit facility root namespace',
      longOptional: 'boot lines case-sensitive',
      longWrite: 'cursor-file',
    }),
  },
  sed: { options: SED_OPTIONS },
  find: { options: NO_OPTIONS },
  php: { options: NO_OPTIONS },
  git: { options: NO_OPTIONS },
  docker: {
    options: NO_OPTIONS,
    subcommands: {
      logs: options({
        flags: 'ft',
        values: 'n',
        long: 'details follow timestamps',
        longValues: 'since tail until',
      }),
      inspect: options({ flags: 's', values: 'f', long: 'size', longValues: 'format type' }),
      ps: options({
        flags: 'alqs',
        values: 'fn',
        long: 'all latest no-trunc quiet size',
        longValues: 'filter format last',
      }),
      stats: options({ flags: 'a', long: 'all no-stream no-trunc', longValues: 'format' }),
      top: NO_OPTIONS,
      port: NO_OPTIONS,
      diff: NO_OPTIONS,
      history: options({ flags: 'Hq', long: 'human no-trunc quiet', longValues: 'format' }),
      images: options({
        flags: 'aq',
        values: 'f',
        long: 'all digests no-trunc quiet',
        longValues: 'filter format',
      }),
      restart: DOCKER_STOP_OPTIONS,
      start: options({ flags: 'ai', long: 'attach interactive', longValues: 'detach-keys' }),
      stop: DOCKER_STOP_OPTIONS,
      kill: options({ values: 's', longValues: 'signal' }),
      pause: NO_OPTIONS,
      unpause: NO_OPTIONS,
      wait: NO_OPTIONS,
    },
  },
  systemctl: {
    options: NO_OPTIONS,
    subcommands: Object.fromEntries(
      [
        'status',
        'show',
        'cat',
        'is-active',
        'is-enabled',
        'is-failed',
        'list-units',
        'list-timers',
        'start',
        'stop',
        'restart',
        'try-restart',
        'reload',
        'reload-or-restart',
      ].map((verb) => [verb, SYSTEMCTL_OPTIONS]),
    ),
  },
};

/** find's own words, by exact spelling: the leading options, then the tests and actions of its
 *  expression that take a value (which a param may fill) or none. Everything else, `-exec`,
 *  `-execdir`, `-ok`, `-okdir`, `-delete`, `-fprint`, `-fprint0`, `-fprintf` and `-fls` among it,
 *  is refused in a definition with a param. */
const FIND_LEADING = new Set(['-H', '-L', '-P', '-O0', '-O1', '-O2', '-O3']);
const FIND_VALUE_WORDS = new Set([
  '-name',
  '-iname',
  '-path',
  '-ipath',
  '-wholename',
  '-iwholename',
  '-regex',
  '-iregex',
  '-regextype',
  '-lname',
  '-ilname',
  '-type',
  '-xtype',
  '-size',
  '-perm',
  '-user',
  '-group',
  '-uid',
  '-gid',
  '-links',
  '-inum',
  '-samefile',
  '-newer',
  '-anewer',
  '-cnewer',
  '-atime',
  '-amin',
  '-ctime',
  '-cmin',
  '-mtime',
  '-mmin',
  '-used',
  '-fstype',
  '-maxdepth',
  '-mindepth',
  '-printf',
  '-files0-from',
  ...['a', 'B', 'c', 'm'].flatMap((x) => ['a', 'B', 'c', 'm', 't'].map((y) => `-newer${x}${y}`)),
]);
const FIND_FLAG_WORDS = new Set([
  '-print',
  '-print0',
  '-ls',
  '-prune',
  '-quit',
  '-true',
  '-false',
  '-empty',
  '-readable',
  '-writable',
  '-executable',
  '-nouser',
  '-nogroup',
  '-xdev',
  '-mount',
  '-depth',
  '-daystart',
  '-follow',
  '-noleaf',
  '-ignore_readdir_race',
  '-noignore_readdir_race',
  '-not',
  '-and',
  '-or',
  '-a',
  '-o',
  '(',
  ')',
  '!',
  ',',
]);

/** How getopt splits a program's items: `permute` is GNU's default, reading options anywhere;
 *  `stop` ends option parsing at the first operand, as GNU does under POSIXLY_CORRECT and busybox
 *  and BSD always do. */
export type ParseMode = 'permute' | 'stop';

export interface DataArgv {
  problem: string | null;
  operands: string[];
  code: string[];
}

/** Reads `items` the way getopt would with `table` in `mode`: every option checked by exact
 *  spelling, the value of each value-taking one consumed. Returns the operands and each `code`
 *  option's value, or why the items are refused (an unknown or abbreviated option, a param filling
 *  a `code` option). */
function readOptions(
  program: string,
  items: readonly string[],
  table: OptionTable,
  mode: ParseMode,
): DataArgv {
  const operands: string[] = [];
  const code: string[] = [];
  const refuse = (problem: string) => ({ problem, operands, code });
  let ended = false;
  for (let index = 0; index < items.length; index += 1) {
    const item = items[index] ?? '';
    if (mode === 'stop' && operands.length > 0) {
      ended = true;
    }
    if (ended || item === '-' || !item.startsWith('-')) {
      operands.push(item);
      continue;
    }
    if (item === '--') {
      ended = true;
      continue;
    }
    let spelled = item;
    let kind: OptionKind | undefined;
    let value: string | undefined;
    if (item.startsWith('--')) {
      const eq = item.indexOf('=');
      spelled = eq < 0 ? item : item.slice(0, eq);
      const name = spelled.slice(2);
      kind = Object.hasOwn(table.long, name) ? table.long[name] : undefined;
      if (kind === undefined) {
        return refuse(
          `${program} ${spelled} is not an option sshepherd knows by that exact spelling`,
        );
      }
      if (kind === 'refused') {
        return refuse(`${program} ${spelled} runs a program or writes a file`);
      }
      if (eq >= 0) {
        if (kind === 'flag') {
          return refuse(`${program} ${spelled} takes no value`);
        }
        value = item.slice(eq + 1);
      } else if (kind === 'value' || kind === 'code' || kind === 'write') {
        value = items[index + 1];
        index += 1;
      }
    } else {
      for (let at = 1; at < item.length; at += 1) {
        const letter = item[at] ?? '';
        spelled = `-${letter}`;
        kind = Object.hasOwn(table.short, letter) ? table.short[letter] : undefined;
        if (kind === undefined) {
          return refuse(`${program} ${spelled} is not an option sshepherd knows for ${program}`);
        }
        if (kind === 'refused') {
          return refuse(`${program} ${spelled} runs a program or writes a file`);
        }
        if (kind === 'flag') {
          continue;
        }
        const glued = item.slice(at + 1);
        if (glued.length > 0 || kind === 'optional') {
          value = glued;
        } else {
          value = items[index + 1];
          index += 1;
        }
        break;
      }
    }
    if (kind === 'code') {
      if (value === undefined || SLOT.test(value)) {
        return refuse(`${program} ${spelled} reads code, and its value is a param or missing`);
      }
      code.push(spelled === '-f' || spelled === '--file' ? '' : value);
    }
  }
  return { problem: null, operands, code };
}

/** find: leading options, start points (a param may be one), then an expression whose every word
 *  is a known test or action, a param filling only the value of a test that takes one. */
function findProblem(rest: readonly string[]): string | null {
  let index = 0;
  while (index < rest.length && FIND_LEADING.has(rest[index] ?? '')) {
    index += 1;
  }
  while (index < rest.length && !/^[-(!]/.test(rest[index] ?? '')) {
    index += 1;
  }
  for (; index < rest.length; index += 1) {
    const item = rest[index] ?? '';
    if (FIND_VALUE_WORDS.has(item)) {
      index += 1;
      continue;
    }
    if (FIND_FLAG_WORDS.has(item)) {
      continue;
    }
    return SLOT.test(item)
      ? `puts ${item} in find's expression, where only a start point or a test's value may be a param`
      : `uses find ${item}, which is not a find test sshepherd knows to read data only`;
  }
  return null;
}

/** How the getopt-parsed data-only program at argv[0] reads the rest of argv in `mode` (a
 *  subcommand's items by that subcommand's table), or why argv[0] or its subcommand is not one.
 *  `find` and `php` parse by their own grammar and are read in `paramProblem` instead. */
export function readDataArgv(argv: readonly string[], mode: ParseMode): DataArgv {
  const program = programName(argv[0] ?? '');
  const known = Object.hasOwn(DATA_PROGRAMS, program) ? DATA_PROGRAMS[program] : undefined;
  if (known === undefined) {
    return {
      problem: `hands a param to ${program}, which is not a program sshepherd knows to take its arguments only as data (a param may follow only a data-only program as argv[0], with no wrapper such as env before it)`,
      operands: [],
      code: [],
    };
  }
  const rest = argv.slice(1);
  if (program === 'git') {
    return readGitArgv(rest, mode);
  }
  if (known.subcommands === undefined) {
    return readOptions(program, rest, known.options, mode);
  }
  const sub = rest[0] ?? '';
  const subTable = Object.hasOwn(known.subcommands, sub) ? known.subcommands[sub] : undefined;
  if (subTable === undefined || SLOT.test(sub)) {
    return {
      problem: `hands a param to ${program} ${sub}, which is not one of its data-only subcommands (written right after ${program})`,
      operands: [],
      code: [],
    };
  }
  return readOptions(program, rest.slice(1), subTable, mode);
}

/** Why a param in `argv` could become code, or `null` (rule A7). A param may appear only when
 *  argv[0] is on DATA_PROGRAMS, with no wrapper before it: anything else (`env`, `nice`, `sudo`,
 *  `timeout`, `xargs`, `ionice`, `flock`, `docker exec`, a site's own script) may start a program
 *  one of its arguments names or change how the next program parses (`env POSIXLY_CORRECT=1`),
 *  and no list of such programs is ever complete. No option may follow the first operand, so the
 *  split comes out the same whether the program permutes options or stops at the first operand. */
function paramProblem(argv: readonly string[]): string | null {
  const program = programName(argv[0] ?? '');
  const rest = argv.slice(1);
  if (program === 'sudo') {
    const sudo = sudoLead(argv);
    return sudo.problem ?? paramProblem(argv.slice(sudo.lead));
  }
  if (program === 'find') {
    return findProblem(rest);
  }
  if (program === 'php') {
    const script = rest[0] ?? '';
    return script === '' || SLOT.test(script) || script.startsWith('-')
      ? 'hands a param to php without a literal script as its first item (php reads its options before the script and runs the script it is handed)'
      : null;
  }
  const read = readDataArgv(argv, 'permute');
  if (read.problem !== null) {
    return read.problem;
  }
  const stopped = readDataArgv(argv, 'stop');
  const moved = stopped.operands.find((item, index) => item !== read.operands[index]);
  if (moved !== undefined) {
    return `puts ${moved} after the first operand ${read.operands[0] ?? ''}: GNU getopt reads it as an option there, but under POSIXLY_CORRECT (an env prefix or the host's login environment) and in busybox and BSD tools option parsing stops at the first operand, so it would be an operand and the param's role could change (write every option before the first operand)`;
  }
  if (program === 'sed') {
    const scripts = read.code.length > 0 ? read.code : read.operands.slice(0, 1);
    if (read.code.length === 0 && SLOT.test(scripts[0] ?? '')) {
      return 'hands sed a param as its script (the first operand, with no -e or -f)';
    }
    if (scripts.some((script) => sedScriptCommands(script).size > 0)) {
      return 'runs a sed script that executes a command or reads or writes a file (e, r, R, w, W, s///e, s///w)';
    }
  }
  const bare = program === 'ps' ? read.operands.find((item) => SLOT.test(item)) : undefined;
  if (bare !== undefined) {
    return `hands ${bare} to ps as an operand, which procps reads as BSD options (\`e\` prints every process's environment); a ps param may only be the value of a data option (-p, -o, -u, -C, --pid, ...)`;
  }
  return null;
}

/** Why the def's argv runs code it is handed (a shell, an interpreter, a code-running option, a
 *  wrapper around one, a param a program could run), or `null`. Every literal element is checked,
 *  not only argv[0], so an interpreter behind a wrapper this list does not know (`docker exec app
 *  perl`) is still found. A def with a param is then held to rule A7 (`paramProblem`); one with
 *  none to the wrapper walk. */
function codeRunner(argv: readonly string[]): string | null {
  const units = systemctlUnits(argv);
  for (const [index, item] of argv.entries()) {
    if (SLOT.test(item) || units.has(index)) {
      continue;
    }
    if (runsCodeByName(item)) {
      return `runs ${programName(item)}`;
    }
    const program = programName(item);
    const check = Object.hasOwn(RUNS_CODE_WITH, program) ? RUNS_CODE_WITH[program] : undefined;
    const verdict = check?.(argv.slice(index + 1));
    if (verdict === true) {
      return `runs ${programName(item)} with an option that executes code`;
    }
    if (typeof verdict === 'string') {
      return verdict;
    }
  }
  const behind = gitBehindProgram(argv);
  if (behind !== null) {
    return behind;
  }
  if (argv.some((item) => SLOT.test(item))) {
    return paramProblem(argv);
  }
  return wrappedProgram(argv).problem;
}

/** A literal `git` that another program would start (`nice git`, `env GIT_DIR=... git`, `ionice
 *  git`): sshepherd's git guardrails (`gitPrelude`) are applied only where git itself is the
 *  program, alone or after the sudo lead, since a wrapper in between can change git's environment
 *  (`env -i`, `env GIT_ALLOW_PROTOCOL=...`) or the repository it reads. A data-only program that
 *  starts nothing (`grep git ...`) is not a wrapper here; docker and php are, since each may start
 *  what it is handed. */
function gitBehindProgram(argv: readonly string[]): string | null {
  const sudo = sudoLead(argv);
  const lead = sudo.problem === null ? sudo.lead : 0;
  const program = programName(argv[lead] ?? '');
  const startsNothing =
    Object.hasOwn(DATA_PROGRAMS, program) &&
    !Object.hasOwn(WRAPPERS, program) &&
    program !== 'docker' &&
    program !== 'php';
  if (program === 'git' || startsNothing) {
    return null;
  }
  const git = argv.slice(lead + 1).some((item) => !SLOT.test(item) && programName(item) === 'git');
  return git
    ? `starts git through ${program}, where sshepherd cannot apply its git guardrails (a wrapper can change git's environment or the repository it reads); write git as argv[0], or right after sudo [-n] [-u <user>]`
    : null;
}

/** Programs whose every run writes a file or changes one's metadata (decision D2), the
 *  redirection-like `tee`, `dd` and `sponge` among them. */
const WRITER_PROGRAMS = new Set([
  'rm',
  'rmdir',
  'unlink',
  'mv',
  'cp',
  'ln',
  'link',
  'tee',
  'dd',
  'sponge',
  'truncate',
  'touch',
  'mkdir',
  'mknod',
  'mkfifo',
  'chmod',
  'chown',
  'chgrp',
  'install',
  'shred',
  'split',
  'csplit',
  'patch',
  'wget',
  'logrotate',
]);
/** Programs whose every run changes the host without writing a file: each signals processes. */
const SIGNAL_PROGRAMS = new Set(['kill', 'pkill', 'killall']);

/** The first item of `rest` that is not an option or an option's value: a subcommand or verb. */
function firstWord(
  rest: readonly string[],
  valueShort: string,
  valueLong: readonly string[],
): number {
  let at = 0;
  while (at < rest.length) {
    const item = rest[at] ?? '';
    if (!item.startsWith('-') || item === '-') {
      break;
    }
    const takesNext = item.startsWith('--')
      ? !item.includes('=') && valueLong.includes(item.slice(2))
      : item.length === 2 && valueShort.includes(item[1] ?? '');
    at += takesNext ? 2 : 1;
  }
  return at;
}

/** systemctl's long options that take the next item as their value. */
const SYSTEMCTL_VALUE_LONG = [
  'lines',
  'output',
  'property',
  'type',
  'state',
  'job-mode',
  'host',
  'machine',
  'root',
  'image',
  'signal',
  'kill-whom',
  'kill-value',
  'message',
  'boot-loader-entry',
  'boot-loader-menu',
  'reboot-argument',
  'drop-in',
  'what',
  'timestamp',
  'preset-mode',
];

/** The indexes of the unit operands of the systemctl `argv`'s wrappers start: the items after its
 *  verb that are not options. systemctl names units with them and never starts one as a program,
 *  so a unit spelled like an interpreter (`systemctl status ssh`) is not read as one. */
function systemctlUnits(argv: readonly string[]): Set<number> {
  const units = new Set<number>();
  const at = wrappedProgram(argv).at;
  if (programName(argv[at] ?? '') !== 'systemctl') {
    return units;
  }
  const verb = at + 1 + firstWord(argv.slice(at + 1), 'noptPHM', SYSTEMCTL_VALUE_LONG);
  for (let index = verb + 1; index < argv.length; index += 1) {
    if (!(argv[index] ?? '').startsWith('-')) {
      units.add(index);
    }
  }
  return units;
}

/** How a read-only curl option reads its value: `flag` takes none, `value` the next item (a short
 *  one also a glued one), `header` a value not read from a file (`@file`), `method` GET, HEAD or
 *  OPTIONS, `format` a `--write-out` format with no `%name{` function (`%output{` writes a file)
 *  and not read from a file. A `header`, `method` or `format` value is written into the def, never
 *  a param. */
type CurlTakes = 'flag' | 'value' | 'header' | 'method' | 'format';

/** The only options curl takes in a mutating = false def (fix N): an allowlist, because each
 *  denylist of curl's writers missed one (curl 8.3 added `--expand-<option>` for every option).
 *  Long names as curl spells them, matched exactly: no abbreviation, no `--name=value`, no
 *  `--no-<name>`. `-q` itself is added right after curl by `buildExec`, since curl reads
 *  `~/.curlrc` (which can name `output`) unless `-q` is its first argument. */
const CURL_READ_OPTIONS: Record<string, { short?: string; takes: CurlTakes }> = {
  disable: { short: 'q', takes: 'flag' },
  silent: { short: 's', takes: 'flag' },
  'show-error': { short: 'S', takes: 'flag' },
  fail: { short: 'f', takes: 'flag' },
  'fail-with-body': { takes: 'flag' },
  location: { short: 'L', takes: 'flag' },
  'max-redirs': { takes: 'value' },
  'max-time': { short: 'm', takes: 'value' },
  'connect-timeout': { takes: 'value' },
  retry: { takes: 'value' },
  head: { short: 'I', takes: 'flag' },
  include: { short: 'i', takes: 'flag' },
  get: { short: 'G', takes: 'flag' },
  request: { short: 'X', takes: 'method' },
  header: { short: 'H', takes: 'header' },
  'expand-header': { takes: 'header' },
  'user-agent': { short: 'A', takes: 'value' },
  referer: { short: 'e', takes: 'value' },
  cookie: { short: 'b', takes: 'value' },
  compressed: { takes: 'flag' },
  insecure: { short: 'k', takes: 'flag' },
  ipv4: { short: '4', takes: 'flag' },
  ipv6: { short: '6', takes: 'flag' },
  resolve: { takes: 'value' },
  noproxy: { takes: 'value' },
  proxy: { short: 'x', takes: 'value' },
  url: { takes: 'value' },
  'expand-url': { takes: 'value' },
  'write-out': { short: 'w', takes: 'format' },
  verbose: { short: 'v', takes: 'flag' },
  'trace-time': { takes: 'flag' },
  ssl: { takes: 'flag' },
  version: { short: 'V', takes: 'flag' },
};
const CURL_READ_SHORT: Record<string, string> = Object.fromEntries(
  Object.entries(CURL_READ_OPTIONS).flatMap(([long, spec]) =>
    spec.short === undefined ? [] : [[spec.short, long]],
  ),
);
const CURL_READ_METHODS = ['GET', 'HEAD', 'OPTIONS'];

/** Why a read-only curl's items fall outside `CURL_READ_OPTIONS`, or `null`. Every item that is
 *  not an operand (a url, or a param) is an option on the list, read with its value. */
function curlReadProblem(rest: readonly string[]): string | null {
  const listed = Object.keys(CURL_READ_OPTIONS)
    .map((name) => `--${name}`)
    .join(' ');
  const off = (item: string): string =>
    `passes curl ${item}, which is not one of the options a read-only curl takes (${listed})`;
  const badValue = (item: string, takes: CurlTakes, value: string | undefined): string | null => {
    if (takes === 'flag' || takes === 'value') {
      return null;
    }
    if (value === undefined || SLOT.test(value)) {
      return `passes curl ${item} with ${value === undefined ? 'no value' : 'a param as its value'}; a read-only curl's ${item} value is written into the definition`;
    }
    if (takes === 'header' && value.startsWith('@')) {
      return `passes curl ${item} ${value}, which reads headers from a file`;
    }
    if (takes === 'method' && !CURL_READ_METHODS.includes(value)) {
      return `passes curl ${item} ${value}; a read-only curl requests only ${CURL_READ_METHODS.join(', ')}`;
    }
    if (takes === 'format' && (value.startsWith('@') || /%[A-Za-z]/.test(value))) {
      return `passes curl ${item} ${value}, a format read from a file or calling a %name{} function (%output{ writes a file)`;
    }
    return null;
  };
  for (let index = 0; index < rest.length; index += 1) {
    const item = rest[index] ?? '';
    if (item === '--') {
      return null;
    }
    if (!item.startsWith('-')) {
      continue;
    }
    if (item.startsWith('--')) {
      const name = item.slice(2);
      const spec = Object.hasOwn(CURL_READ_OPTIONS, name) ? CURL_READ_OPTIONS[name] : undefined;
      if (spec === undefined) {
        return off(item);
      }
      if (spec.takes !== 'flag') {
        index += 1;
      }
      const problem = badValue(item, spec.takes, spec.takes === 'flag' ? '' : rest[index]);
      if (problem !== null) {
        return problem;
      }
      continue;
    }
    if (item.length < 2) {
      return off(item);
    }
    for (let at = 1; at < item.length; at += 1) {
      const letter = item[at] ?? '';
      const long = Object.hasOwn(CURL_READ_SHORT, letter) ? CURL_READ_SHORT[letter] : undefined;
      const spec = long === undefined ? undefined : CURL_READ_OPTIONS[long];
      if (spec === undefined) {
        return off(`-${letter}`);
      }
      if (spec.takes === 'flag') {
        continue;
      }
      const glued = item.slice(at + 1);
      if (glued === '') {
        index += 1;
      }
      const problem = badValue(`-${letter}`, spec.takes, glued === '' ? rest[index] : glued);
      if (problem !== null) {
        return problem;
      }
      break;
    }
  }
  return null;
}

const NEVER_WRITES = (): null => null;

/** How an allowlisted option of a read-only program reads its value (fix Q). `next` takes the
 *  next item, which must fit the shape or be a param (the param's own type then holds it, and a
 *  param never starts with `-`); with `optional` the program takes it only when it fits, as
 *  journalctl's `-n` and `-b` do. `glued` takes the rest of the same item (`--since=...`, `-t,`).
 *  An option listed as `null` takes no value; only those may share a short-option cluster. */
interface AllowedOption {
  next?: WrapperValue;
  optional?: true;
  glued?: WrapperValue;
}

/** One level of a read-only program's grammar (fix Q): its options by exact spelling (no GNU
 *  abbreviation, no `--name=value` unless `--name=` is listed); `verbs`, when set, the only words
 *  its first operand may be, each read by its own level; the operands it takes; `anywhere` lets an
 *  option follow an operand, which every other level refuses, since under POSIXLY_CORRECT or in
 *  busybox that option would be an operand (`uniq IN -c` would write a file named `-c`);
 *  `noClusters` for a program that does not read `-ab` as `-a -b`; `check`, the program's own rule
 *  over what was read. */
interface ReadOnlyLevel {
  options: Readonly<Record<string, AllowedOption | null>>;
  anywhere?: true;
  noClusters?: true;
  verbs?: Readonly<Record<string, ReadOnlyLevel>>;
  operands?: { max?: number; shape?: WrapperValue };
  check?: (read: LevelRead) => string | null;
}

interface LevelRead {
  options: string[];
  values: { option: string; value: string; afterOperand: boolean }[];
  operands: string[];
}

function levelTakes(level: ReadOnlyLevel): string {
  const taken = Object.entries(level.options).map(([option, spec]) => {
    if (spec === null) {
      return option;
    }
    const parts = [
      spec.next === undefined
        ? ''
        : `${option} ${spec.optional ? '[' : '<'}${spec.next.name}${spec.optional ? ']' : '>'}`,
      spec.glued === undefined ? '' : `${option}<${spec.glued.name}>`,
    ];
    return parts.filter((part) => part !== '').join(' / ');
  });
  return taken.length === 0 ? 'no option' : taken.join(', ');
}

/** The option at `items[index]` as `level` lists it: how many more items it takes and its value,
 *  or why it is refused. */
function readAllowedOption(
  path: string,
  items: readonly string[],
  index: number,
  level: ReadOnlyLevel,
): { skip: number; option: string; value?: string } | string {
  const item = items[index] ?? '';
  const options = level.options;
  const exact = Object.hasOwn(options, item) ? options[item] : undefined;
  if (exact === null) {
    return { skip: 0, option: item };
  }
  if (exact?.next !== undefined) {
    const next = items[index + 1];
    if (next !== undefined && (SLOT.test(next) || exact.next.shape.test(next))) {
      return { skip: 1, option: item, value: next };
    }
    if (exact.optional === true) {
      return { skip: 0, option: item };
    }
    return `passes ${path} ${item} ${next ?? '(nothing)'}, which is not a ${exact.next.name} a read-only ${path} takes`;
  }
  const glued = Object.keys(options).find((key) => {
    const spec = options[key];
    return (
      spec !== null &&
      spec?.glued !== undefined &&
      item.startsWith(key) &&
      (item.length > key.length || spec.glued.shape.test(''))
    );
  });
  const gluedShape = glued === undefined ? undefined : options[glued]?.glued;
  if (glued !== undefined && gluedShape !== undefined) {
    const value = item.slice(glued.length);
    return gluedShape.shape.test(value)
      ? { skip: 0, option: glued, value }
      : `passes ${path} ${item}, whose ${gluedShape.name} ${value || '(nothing)'} is not one a read-only ${path} takes`;
  }
  if (level.noClusters !== true && /^-[A-Za-z0-9]{2,}$/.test(item)) {
    const letters = [...item.slice(1)];
    const spec = (letter: string): AllowedOption | null | undefined =>
      Object.hasOwn(options, `-${letter}`) ? options[`-${letter}`] : undefined;
    const lastLetter = letters[letters.length - 1] ?? '';
    const last = spec(lastLetter);
    if (letters.slice(0, -1).every((letter) => spec(letter) === null)) {
      if (last === null) {
        return { skip: 0, option: item };
      }
      if (last?.next !== undefined && last.optional !== true) {
        const next = items[index + 1];
        if (next !== undefined && (SLOT.test(next) || last.next.shape.test(next))) {
          return { skip: 1, option: `-${lastLetter}`, value: next };
        }
        return `passes ${path} ${item} ${next ?? '(nothing)'}, which is not a ${last.next.name} a read-only ${path} takes`;
      }
    }
  }
  return `passes ${path} ${item}, which is not one of the options a read-only ${path} takes (${levelTakes(level)}; exact spelling only, no abbreviation)`;
}

/** Why `items`, the words after `path` (a program, or a program and its verbs), fall outside
 *  `level`, or `null`. */
function readLevel(path: string, items: readonly string[], level: ReadOnlyLevel): string | null {
  const read: LevelRead = { options: [], values: [], operands: [] };
  let ended = false;
  for (let index = 0; index < items.length; index += 1) {
    const item = items[index] ?? '';
    if (ended || item.length < 2 || !item.startsWith('-')) {
      if (level.verbs !== undefined && read.operands.length === 0) {
        const verb =
          Object.hasOwn(level.verbs, item) && !SLOT.test(item) ? level.verbs[item] : undefined;
        if (verb === undefined) {
          return `runs ${path} ${item}, which is not one of the verbs a read-only ${path} takes (${Object.keys(level.verbs).join(' ')})`;
        }
        return readLevel(`${path} ${item}`, items.slice(index + 1), verb);
      }
      read.operands.push(item);
      continue;
    }
    if (item === '--') {
      ended = true;
      continue;
    }
    if (read.operands.length > 0 && level.anywhere !== true) {
      return `puts ${item} after the operand ${read.operands[0] ?? ''}; a read-only ${path} takes its options before its operands (under POSIXLY_CORRECT or in busybox an option there is an operand)`;
    }
    const step = readAllowedOption(path, items, index, level);
    if (typeof step === 'string') {
      return step;
    }
    index += step.skip;
    read.options.push(step.option);
    if (step.value !== undefined) {
      read.values.push({
        option: step.option,
        value: step.value,
        afterOperand: read.operands.length > 0,
      });
    }
  }
  const max = level.operands?.max;
  if (max !== undefined && read.operands.length > max) {
    return `passes ${path} ${read.operands.join(' ')}; a read-only ${path} takes ${max === 0 ? 'no operand' : `at most ${max} operand${max === 1 ? '' : 's'}`}`;
  }
  const shape = level.operands?.shape;
  const bad =
    shape === undefined ? undefined : read.operands.find((item) => !shape.shape.test(item));
  if (shape !== undefined && bad !== undefined) {
    return `passes ${path} ${bad}, which is not a ${shape.name} a read-only ${path} takes`;
  }
  return level.check?.(read) ?? null;
}

function allowlist(
  program: string,
  level: ReadOnlyLevel,
): (rest: readonly string[]) => string | null {
  return (rest) => readLevel(program, rest, level);
}

const RO_NUMBER: WrapperValue = { name: 'number', shape: /^\d{1,9}$/ };
const RO_TEXT: WrapperValue = { name: 'literal value', shape: /^[^\n]{1,1024}$/ };
const RO_TIME: WrapperValue = { name: 'time', shape: /^[A-Za-z0-9 :.+@-]{1,64}$/ };
const RO_UNIT: WrapperValue = { name: 'unit', shape: /^[A-Za-z0-9@:._\\*-]{1,256}$/ };
const RO_WORDS: WrapperValue = { name: 'word list', shape: /^[A-Za-z0-9,_-]{1,256}$/ };
const RO_LINES: WrapperValue = { name: 'line count', shape: /^(?:\+?\d{1,9}|all)$/ };
const RO_BOOT: WrapperValue = { name: 'boot', shape: /^(?:[+-]?\d{1,4}|[0-9a-f]{32})$/ };
const RO_PRIORITY: WrapperValue = {
  name: 'priority',
  shape:
    /^(?:emerg|alert|crit|err|warning|notice|info|debug|[0-7])(?:\.\.(?:emerg|alert|crit|err|warning|notice|info|debug|[0-7]))?$/,
};
const RO_JOURNAL_OUTPUT: WrapperValue = {
  name: 'journal output format',
  shape: /^(?:short|short-iso|short-precise|json|json-pretty|cat|verbose)$/,
};
const RO_KEYDEF: WrapperValue = {
  name: 'key',
  shape: /^\d{1,4}(?:\.\d{1,4})?[bdfghiMnrV]*(?:,\d{1,4}(?:\.\d{1,4})?[bdfghiMnrV]*)?$/,
};
const RO_SEPARATOR: WrapperValue = { name: 'separator', shape: /^(?:[^\n]|\\0)$/ };
const RO_TAIL: WrapperValue = { name: 'line count', shape: /^(?:\d{1,9}|all)$/ };
const RO_PATH: WrapperValue = { name: 'path', shape: /^[A-Za-z0-9_./@+-]{1,256}$/ };
const RO_NAME: WrapperValue = { name: 'name', shape: CONTAINER_NAME };
const RO_SCRIPT: WrapperValue = { name: 'script', shape: /^[\s\S]{1,4096}$/ };

const SYSTEMCTL_READ_OPTIONS: Record<string, AllowedOption | null> = {
  '--no-pager': null,
  '--no-legend': null,
  '--plain': null,
  '--full': null,
  '-l': null,
  '--all': null,
  '-a': null,
  '--quiet': null,
  '-q': null,
  '-n': { next: RO_NUMBER },
  '--lines': { next: RO_NUMBER },
  '--lines=': { glued: RO_NUMBER },
  '-t': { next: RO_WORDS },
  '--type': { next: RO_WORDS },
  '--type=': { glued: RO_WORDS },
  '--state': { next: RO_WORDS },
  '--state=': { glued: RO_WORDS },
  '-o': { next: RO_JOURNAL_OUTPUT },
  '--output': { next: RO_JOURNAL_OUTPUT },
  '--output=': { glued: RO_JOURNAL_OUTPUT },
  '-p': { next: RO_WORDS },
  '--property': { next: RO_WORDS },
  '--property=': { glued: RO_WORDS },
};
const SYSTEMCTL_READ_LEVEL: ReadOnlyLevel = { options: SYSTEMCTL_READ_OPTIONS, anywhere: true };

const DOCKER_FORMAT: Record<string, AllowedOption> = {
  '--format': { next: RO_TEXT },
  '--format=': { glued: RO_TEXT },
};
const DOCKER_LOGS_OPTIONS: Record<string, AllowedOption | null> = {
  '--tail': { next: RO_TAIL },
  '--tail=': { glued: RO_TAIL },
  '-n': { next: RO_TAIL },
  '--since': { next: RO_TIME },
  '--since=': { glued: RO_TIME },
  '--until': { next: RO_TIME },
  '--until=': { glued: RO_TIME },
  '-t': null,
  '--timestamps': null,
};
const DOCKER_PS_OPTIONS: Record<string, AllowedOption | null> = {
  ...DOCKER_FORMAT,
  '-a': null,
  '--all': null,
  '-q': null,
  '--quiet': null,
  '--no-trunc': null,
  '-f': { next: RO_TEXT },
  '--filter': { next: RO_TEXT },
  '--filter=': { glued: RO_TEXT },
};

const IP_READ_COMMANDS: ReadOnlyLevel = {
  options: {},
  verbs: Object.fromEntries(
    ['show', 'list', 'ls'].map((command) => [command, { options: {}, noClusters: true }]),
  ),
};

/** The only programs a `mutating = false` definition may run (fixes O and Q), of two kinds:
 *  `NEVER_WRITES`, a program no option of which writes a file or changes the host, and an
 *  allowlist of the verbs and options a read-only run takes, every other one refused (no writer
 *  denylist: six passes each found a writer the list had missed). git, curl and find keep their
 *  own allowlist readers. references/exec.md "What a read-only definition can run" lists them. */
const READ_ONLY_PROGRAMS: Record<string, (rest: readonly string[]) => string | null> = {
  ...Object.fromEntries(
    [
      'cat',
      'tac',
      'head',
      'tail',
      'ls',
      'du',
      'df',
      'stat',
      'wc',
      'grep',
      'egrep',
      'fgrep',
      'zcat',
      'md5sum',
      'sha1sum',
      'sha256sum',
      'readlink',
      'realpath',
      'echo',
      'id',
      'uname',
      'uptime',
      'free',
      'ps',
      'pgrep',
      'whoami',
      'nproc',
      'sleep',
      'true',
    ].map((program) => [program, NEVER_WRITES]),
  ),
  sed: allowlist('sed', {
    options: {
      '-n': null,
      '-E': null,
      '-r': null,
      '-s': null,
      '-u': null,
      '-z': null,
      '-e': { next: RO_SCRIPT },
      '--expression': { next: RO_SCRIPT },
      '--expression=': { glued: RO_SCRIPT },
      '-l': { next: RO_NUMBER },
      '--line-length': { next: RO_NUMBER },
      '--line-length=': { glued: RO_NUMBER },
    },
    anywhere: true,
    check: (read) => {
      const expressions = read.values.filter((entry) =>
        ['-e', '--expression', '--expression='].includes(entry.option),
      );
      const scripts = expressions.map((entry) => entry.value);
      if (expressions.every((entry) => entry.afterOperand) && read.operands.length > 0) {
        scripts.push(read.operands[0] ?? '');
      }
      const bad = scripts.find((entry) => SLOT.test(entry) || sedScriptCommands(entry).size > 0);
      return bad === undefined
        ? null
        : `runs the sed script ${bad}, which executes a command or reads or writes a file (e, r, R, w, W, s///e, s///w) or is a param`;
    },
  }),
  sort: allowlist('sort', {
    options: {
      ...Object.fromEntries([...'rnhufbVszM'].map((letter) => [`-${letter}`, null])),
      '-k': { next: RO_KEYDEF, glued: RO_KEYDEF },
      '-t': { next: RO_SEPARATOR, glued: RO_SEPARATOR },
    },
  }),
  uniq: allowlist('uniq', {
    options: {
      ...Object.fromEntries([...'cduiz'].map((letter) => [`-${letter}`, null])),
      '-f': { next: RO_NUMBER },
      '-s': { next: RO_NUMBER },
      '-w': { next: RO_NUMBER },
    },
    operands: { max: 1 },
  }),
  find: findProblem,
  journalctl: allowlist('journalctl', {
    options: {
      '-u': { next: RO_UNIT },
      '--unit': { next: RO_UNIT },
      '--unit=': { glued: RO_UNIT },
      '-n': { next: RO_LINES, optional: true },
      '--lines': { next: RO_LINES, optional: true },
      '--lines=': { glued: RO_LINES },
      '--since': { next: RO_TIME },
      '--since=': { glued: RO_TIME },
      '--until': { next: RO_TIME },
      '--until=': { glued: RO_TIME },
      '-p': { next: RO_PRIORITY },
      '--priority=': { glued: RO_PRIORITY },
      '-o': { next: RO_JOURNAL_OUTPUT },
      '--output': { next: RO_JOURNAL_OUTPUT },
      '--output=': { glued: RO_JOURNAL_OUTPUT },
      '-b': { next: RO_BOOT, optional: true, glued: RO_BOOT },
      '--grep': { next: RO_TEXT },
      '--grep=': { glued: RO_TEXT },
      '--cursor': { next: RO_TEXT },
      '--cursor=': { glued: RO_TEXT },
      '--after-cursor': { next: RO_TEXT },
      '--after-cursor=': { glued: RO_TEXT },
      '--no-pager': null,
      '--utc': null,
      '--no-hostname': null,
      '-k': null,
      '--dmesg': null,
      '-r': null,
      '--reverse': null,
      '-x': null,
      '-q': null,
    },
  }),
  systemctl: allowlist('systemctl', {
    ...SYSTEMCTL_READ_LEVEL,
    verbs: Object.fromEntries(
      [
        'status',
        'show',
        'cat',
        'is-active',
        'is-enabled',
        'is-failed',
        'list-units',
        'list-unit-files',
        'list-timers',
      ].map((verb) => [verb, SYSTEMCTL_READ_LEVEL]),
    ),
  }),
  docker: allowlist('docker', {
    options: {},
    verbs: {
      ps: { options: DOCKER_PS_OPTIONS, anywhere: true, operands: { max: 0 } },
      logs: { options: DOCKER_LOGS_OPTIONS, anywhere: true, operands: { max: 1 } },
      inspect: { options: { ...DOCKER_FORMAT, '-f': { next: RO_TEXT } }, anywhere: true },
      images: { options: DOCKER_PS_OPTIONS, anywhere: true },
      stats: {
        options: {
          ...DOCKER_FORMAT,
          '--no-stream': null,
          '-a': null,
          '--all': null,
          '--no-trunc': null,
        },
        anywhere: true,
      },
      version: { options: { ...DOCKER_FORMAT, '-f': { next: RO_TEXT } }, operands: { max: 0 } },
      info: { options: { ...DOCKER_FORMAT, '-f': { next: RO_TEXT } }, operands: { max: 0 } },
      top: { options: {}, operands: { max: 1 } },
      port: { options: {}, operands: { max: 2 } },
      compose: {
        options: {
          '-f': { next: RO_PATH },
          '--file': { next: RO_PATH },
          '-p': { next: RO_NAME },
          '--project-name': { next: RO_NAME },
        },
        verbs: {
          ps: { options: DOCKER_PS_OPTIONS, anywhere: true },
          logs: {
            options: { ...DOCKER_LOGS_OPTIONS, '--no-color': null, '--no-log-prefix': null },
            anywhere: true,
          },
        },
      },
    },
  }),
  git: (rest) => {
    const at = gitSubcommandAt(rest);
    const sub = rest[at];
    if (sub === undefined) {
      return null;
    }
    if (!Object.hasOwn(GIT_SUBCOMMANDS, sub)) {
      return `runs git ${sub}, which is not one of git's read-only subcommands (${Object.keys(GIT_SUBCOMMANDS).join(' ')})`;
    }
    const items = rest.slice(at + 1);
    if (sub === 'branch' || sub === 'tag') {
      const read = readGitArgv(rest, 'permute');
      if (read.problem !== null) {
        return `runs git ${sub} in a form sshepherd cannot confirm only lists (${read.problem})`;
      }
    }
    if (sub === 'describe') {
      const refresh = items.find(
        (item) => abbreviates(item, 'dirty') || abbreviates(item, 'broken'),
      );
      if (refresh !== undefined) {
        return `refreshes and rewrites the index (git describe ${refresh})`;
      }
    }
    const output = items.find((item) => abbreviates(item, 'output'));
    return output === undefined ? null : `writes a file (git ${sub} ${output})`;
  },
  curl: curlReadProblem,
  ss: allowlist('ss', {
    options: Object.fromEntries([...'tulnpaxw46sHoeim'].map((letter) => [`-${letter}`, null])),
  }),
  date: allowlist('date', {
    options: {
      '-u': null,
      '--utc': null,
      '-R': null,
      '--debug': null,
      '-I': { glued: { name: 'precision', shape: /^(?:date|hours|minutes|seconds|ns)?$/ } },
      '-d': { next: RO_TEXT },
      '--date=': { glued: RO_TEXT },
    },
    operands: { max: 1, shape: { name: '+FORMAT', shape: /^\+[^\n]{0,256}$/ } },
  }),
  hostname: allowlist('hostname', {
    options: Object.fromEntries([...'fsiIdA'].map((letter) => [`-${letter}`, null])),
    operands: { max: 0 },
  }),
  ip: allowlist('ip', {
    options: Object.fromEntries(
      ['-j', '-br', '-4', '-6', '-s', '-d', '-c', '-o'].map((option) => [option, null]),
    ),
    noClusters: true,
    verbs: {
      ...Object.fromEntries(
        ['addr', 'address', 'link', 'route', 'rule', 'neigh'].map((object) => [
          object,
          IP_READ_COMMANDS,
        ]),
      ),
      netns: { options: {}, verbs: { list: { options: {}, operands: { max: 0 } } } },
    },
  }),
  sysctl: allowlist('sysctl', {
    options: Object.fromEntries([...'aneNqb'].map((letter) => [`-${letter}`, null])),
    operands: { shape: { name: 'NAME (no =)', shape: /^[A-Za-z0-9_./-]{1,256}$/ } },
  }),
  crontab: allowlist('crontab', {
    options: { '-l': null, '-u': { next: { name: 'user', shape: SUDO_USER } } },
    operands: { max: 0 },
    check: (read) =>
      read.options.includes('-l')
        ? null
        : 'runs crontab without -l (only crontab [-u <user>] -l reads)',
  }),
};

/** Why `argv` writes a file or changes the host (decision D2), or `null`: the program its
 *  wrappers start is a known writer. When that program is not one READ_ONLY_PROGRAMS reads, any of
 *  its items naming a writer counts, since it may start the program it is handed (`ionice -c3 rm
 *  ...`, `flock /tmp/l rm ...`); one it reads is held to its allowlist (`readOnlyProgramProblem`). */
export function writerProblem(argv: readonly string[]): string | null {
  const at = Math.min(wrappedProgram(argv).at, argv.length - 1);
  const program = programName(argv[at] ?? '');
  const rest = argv.slice(at + 1);
  if (WRITER_PROGRAMS.has(program)) {
    return `runs ${program}, which writes files`;
  }
  if (SIGNAL_PROGRAMS.has(program)) {
    return `runs ${program}, which signals processes`;
  }
  if (Object.hasOwn(READ_ONLY_PROGRAMS, program)) {
    return null;
  }
  const writer = rest.find(
    (item) =>
      !SLOT.test(item) &&
      (WRITER_PROGRAMS.has(programName(item)) || SIGNAL_PROGRAMS.has(programName(item))),
  );
  if (writer === undefined) {
    return null;
  }
  const name = programName(writer);
  return `runs ${program}, which may start the ${name} it is handed, and ${name} ${SIGNAL_PROGRAMS.has(name) ? 'signals processes' : 'writes files'}`;
}

/** Why the items after the READ_ONLY_PROGRAMS program `argv`'s wrappers start fall outside its
 *  allowlist (fix Q), or `null`. Held even under `allow_shell`: that vouches for code a def runs,
 *  never for a `mutating = false` def that writes. */
function readOnlyProgramProblem(argv: readonly string[]): string | null {
  const at = Math.min(wrappedProgram(argv).at, argv.length - 1);
  const program = programName(argv[at] ?? '');
  const check = Object.hasOwn(READ_ONLY_PROGRAMS, program)
    ? READ_ONLY_PROGRAMS[program]
    : undefined;
  return check === undefined ? null : check(argv.slice(at + 1));
}

/** The only variables a `mutating = false` definition may set through `env` or `sudo` `NAME=value`
 *  (fix O): locale, time zone and terminal width, which change how output looks, and a pager set
 *  to exactly `cat`. Any other name can make a program write or read a file it was not handed
 *  (`SSLKEYLOGFILE`, `CURL_HOME`, `HOME`, `XDG_CONFIG_HOME`, `GIT_*`, `LD_*`, `PATH`). `null`
 *  takes any literal value; a string is the one value allowed. */
const READ_ONLY_ENV: Record<string, string | null> = {
  ...Object.fromEntries(
    [
      'LANG',
      'LANGUAGE',
      'LC_ALL',
      'LC_CTYPE',
      'LC_COLLATE',
      'LC_MESSAGES',
      'LC_MONETARY',
      'LC_NUMERIC',
      'LC_TIME',
      'LC_ADDRESS',
      'LC_IDENTIFICATION',
      'LC_MEASUREMENT',
      'LC_NAME',
      'LC_PAPER',
      'LC_TELEPHONE',
      'TZ',
      'TERM',
      'COLUMNS',
      'LINES',
      'NO_COLOR',
    ].map((name) => [name, null]),
  ),
  PAGER: 'cat',
  GIT_PAGER: 'cat',
  SYSTEMD_PAGER: 'cat',
};

/** The shape a wrapper option's value or operand must have in a read-only definition. */
interface WrapperValue {
  name: string;
  shape: RegExp;
}
const WRAPPER_USER: WrapperValue = { name: 'user', shape: SUDO_USER };
const WRAPPER_COUNT: WrapperValue = { name: 'count', shape: /^\d{1,6}$/ };
const WRAPPER_NICENESS: WrapperValue = { name: 'niceness', shape: /^-?\d{1,2}$/ };
const WRAPPER_SIGNAL: WrapperValue = { name: 'signal', shape: /^(?:(?:SIG)?[A-Z]{2,10}|\d{1,2})$/ };
const WRAPPER_DURATION: WrapperValue = {
  name: 'duration',
  shape: /^\d{1,6}(?:\.\d{1,3})?[smhd]?$/,
};
const WRAPPER_BUFFERING: WrapperValue = { name: 'mode', shape: /^(?:L|\d{1,9}[KMG]?)$/ };

/** Per wrapper, the only options a `mutating = false` definition without `allow_shell` may pass it
 *  (fix O2), each by exact spelling: an abbreviation or a cluster is not read. `values` take the
 *  next item, or the rest of the item after a key ending `=` (`--adjustment=5`) or after a short
 *  option `glued` lists (`-oL`); `operands` come before the program; `whole` is a complete argv
 *  after the wrapper that starts no program; `refused` says why the wrapper is never read-only. */
interface ReadOnlyWrapper {
  flags: readonly string[];
  values: Readonly<Record<string, WrapperValue>>;
  glued?: readonly string[];
  operands?: readonly WrapperValue[];
  assignments?: true;
  whole?: readonly (readonly string[])[];
  refused?: string;
}
const READ_ONLY_WRAPPERS: Record<string, ReadOnlyWrapper> = {
  env: { flags: [], values: {}, assignments: true },
  nice: { flags: [], values: { '-n': WRAPPER_NICENESS, '--adjustment=': WRAPPER_NICENESS } },
  timeout: {
    flags: ['--preserve-status', '--foreground'],
    values: { '-s': WRAPPER_SIGNAL, '-k': WRAPPER_DURATION },
    operands: [WRAPPER_DURATION],
  },
  stdbuf: {
    flags: [],
    values: { '-i': WRAPPER_BUFFERING, '-o': WRAPPER_BUFFERING, '-e': WRAPPER_BUFFERING },
    glued: ['-i', '-o', '-e'],
  },
  nohup: { flags: [], values: {} },
  setsid: { flags: ['-w'], values: {} },
  xargs: { flags: ['-0', '-r'], values: { '-n': WRAPPER_COUNT } },
  sudo: {
    flags: ['-n'],
    values: { '-u': WRAPPER_USER },
    assignments: true,
    whole: [['-n', '-l']],
  },
  doas: { flags: ['-n'], values: { '-u': WRAPPER_USER } },
  chroot: {
    flags: [],
    values: {},
    refused: 'which changes what every path after it names, so no read-only definition runs it',
  },
};

function wrapperTakes(name: string, table: ReadOnlyWrapper): string {
  const taken = [
    ...table.flags,
    ...Object.entries(table.values).map(([option, value]) =>
      option.endsWith('=') ? `${option}<${value.name}>` : `${option} <${value.name}>`,
    ),
    ...(table.operands ?? []).map((operand) => `<${operand.name}>`),
    ...(table.assignments === true ? ['NAME=value'] : []),
    ...(table.whole ?? []).map((form) => `exactly ${name} ${form.join(' ')}`),
  ];
  return taken.length === 0 ? `${name} takes no option` : `${name} takes only ${taken.join(', ')}`;
}

/** Why the wrappers before a read-only definition's program pass an option or value READ_ONLY_WRAPPERS
 *  does not list (fix O2), or `null`. It reads each listed option with the arity `wrappedProgram`
 *  gives it, so where it passes, that walk reaches the same program. */
function readOnlyWrapperProblem(argv: readonly string[]): string | null {
  let at = 0;
  for (;;) {
    const raw = argv[at] ?? '';
    const name = programName(raw);
    const listed = Object.hasOwn(WRAPPERS, name) || Object.hasOwn(READ_ONLY_PROGRAMS, name);
    if (raw.includes('/') && listed) {
      return `runs ${raw} by its path; a read-only definition names each program, wrappers included, by its bare name, since a path can name any program whose basename merely spells a listed one (give the bare program name, or set mutating = true / allow_shell)`;
    }
    if (!Object.hasOwn(WRAPPERS, name)) {
      return null;
    }
    const table = Object.hasOwn(READ_ONLY_WRAPPERS, name) ? READ_ONLY_WRAPPERS[name] : undefined;
    if (table === undefined || table.refused !== undefined) {
      return `runs ${name}, ${table?.refused ?? 'which no read-only definition runs'}`;
    }
    const rest = argv.slice(at + 1);
    if ((table.whole ?? []).some((form) => form.join('\0') === rest.join('\0'))) {
      return null;
    }
    at += 1;
    const operands = [...(table.operands ?? [])];
    while (at < argv.length) {
      const item = argv[at] ?? '';
      if (item === '--') {
        at += 1;
        break;
      }
      if (item.length > 1 && item.startsWith('-')) {
        if (table.flags.includes(item)) {
          at += 1;
          continue;
        }
        const separate = Object.hasOwn(table.values, item) ? table.values[item] : undefined;
        const joined = Object.keys(table.values).find(
          (option) =>
            (option.endsWith('=') || (table.glued ?? []).includes(option)) &&
            item.startsWith(option) &&
            item.length > option.length,
        );
        const option = separate === undefined ? joined : item;
        const shape = option === undefined ? undefined : table.values[option];
        if (option === undefined || shape === undefined) {
          return `passes ${item} to ${name}, which a read-only definition may not (${wrapperTakes(name, table)}; an abbreviation or a cluster is not read)`;
        }
        const value = separate === undefined ? item.slice(option.length) : (argv[at + 1] ?? '');
        if (!shape.shape.test(value)) {
          return `passes ${option.replace(/=$/, '')} ${value || '(nothing)'} to ${name}, which is not a ${shape.name} a read-only definition takes`;
        }
        at += separate === undefined ? 1 : 2;
        continue;
      }
      if (table.assignments === true && /^[A-Za-z_][A-Za-z0-9_]*=/.test(item)) {
        at += 1;
        continue;
      }
      const operand = operands.shift();
      if (operand !== undefined) {
        if (!operand.shape.test(item)) {
          return `passes ${item} to ${name} as its ${operand.name}, which is not a ${operand.name} a read-only definition takes`;
        }
        at += 1;
        continue;
      }
      break;
    }
    if (at >= argv.length) {
      return null;
    }
  }
}

/** Why a `mutating = false` definition without `allow_shell` cannot be confirmed read-only (fix
 *  O), or `null`: a wrapper sets a variable READ_ONLY_ENV does not allow, or the program its
 *  wrappers start is not one READ_ONLY_PROGRAMS reads for writers. Its writers are found by
 *  `writerProblem`, which runs first; `allow_shell` vouches for the rest, as for a script. */
function readOnlyProblem(argv: readonly string[]): string | null {
  const wrapperProblem = readOnlyWrapperProblem(argv);
  if (wrapperProblem !== null) {
    return wrapperProblem;
  }
  const walk = wrappedProgram(argv);
  for (const item of walk.assignments) {
    const name = item.slice(0, item.indexOf('='));
    const value = item.slice(item.indexOf('=') + 1);
    const allowed = Object.hasOwn(READ_ONLY_ENV, name) ? READ_ONLY_ENV[name] : undefined;
    if (allowed === undefined || (allowed !== null && value !== allowed)) {
      const fixed = Object.entries(READ_ONLY_ENV)
        .filter(([, only]) => only !== null)
        .map(([key, only]) => `${key}=${only}`);
      const free = Object.keys(READ_ONLY_ENV).filter((key) => READ_ONLY_ENV[key] === null);
      return `sets ${name}${allowed === undefined ? '' : `=${value}`} for the program it runs, which a read-only definition may not set (only ${[...free, ...fixed].join(' ')})`;
    }
  }
  if (walk.at >= argv.length) {
    return null;
  }
  const item = argv[walk.at] ?? '';
  if (Object.hasOwn(READ_ONLY_PROGRAMS, item)) {
    return null;
  }
  return `runs ${item}, which is not a program sshepherd reads for writers, so whatever it starts or writes is unseen (a read-only definition runs only ${Object.keys(READ_ONLY_PROGRAMS).join(' ')}, alone or after ${Object.keys(
    READ_ONLY_WRAPPERS,
  )
    .filter((name) => READ_ONLY_WRAPPERS[name]?.refused === undefined)
    .join(' ')})`;
}

/** The remote guard's own exit status and markers: a `path` param that is missing on the host or
 *  resolves outside its root stops the script before the declared command starts. */
const GUARD_EXIT = 97;
const PATH_MISSING = '__SSHEPHERD_EXEC_PATH_MISSING__';
const PATH_ESCAPE = '__SSHEPHERD_EXEC_PATH_ESCAPE__';
const PATH_NEWLINE = '__SSHEPHERD_EXEC_PATH_NEWLINE__';
const PATH_WRITABLE = '__SSHEPHERD_EXEC_PATH_WRITABLE__';
const GIT_CONFIG_MARK = '__SSHEPHERD_EXEC_GIT_CONFIG__';

/** Overridable via `SSHEPHERD_EXEC_DIR` for tests — mirrors targets.ts's SSHEPHERD_TARGETS_PATH. */
export function defaultExecDir(): string {
  const override = process.env.SSHEPHERD_EXEC_DIR;
  if (override && override.length > 0) {
    return override;
  }
  return join(homedir(), '.config', 'sshepherd', 'exec');
}

const fileLabel = (alias: string): string => `~/.config/sshepherd/exec/${alias}.toml`;
const defsHint = (alias: string): string =>
  `A human fixes ${fileLabel(alias)} (SSHEPHERD_EXEC_DIR overrides the directory); references/exec.md shows every field.`;

function defError(alias: string, message: string): OpError {
  return new OpError('CONFIG_PARSE_ERROR', `${fileLabel(alias)}: ${message}`, {
    hint: defsHint(alias),
  });
}

/** Opened without following a link and checked on the open descriptor, so the file whose owner and
 *  mode were checked is the file that is read. */
function readDefFile(alias: string): string {
  const path = join(defaultExecDir(), `${alias}.toml`);
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (err) {
    const code = err instanceof Error && 'code' in err ? err.code : undefined;
    if (code === 'ENOENT') {
      throw new OpError('VALIDATION_ERROR', `no exec definitions for alias '${alias}'`, {
        hint: `A human declares the commands this alias may run in ${fileLabel(alias)} (chmod 600); references/exec.md shows the format.`,
      });
    }
    if (code === 'ELOOP') {
      throw new OpError('VALIDATION_ERROR', `${fileLabel(alias)} is a symbolic link`, {
        hint: `A human replaces the link with the file itself (chmod 600 ${fileLabel(alias)}); a link can be pointed elsewhere without touching the file it names.`,
      });
    }
    throw new OpError(
      'VALIDATION_ERROR',
      `${fileLabel(alias)} could not be opened (${String(code)})`,
      {
        hint: defsHint(alias),
      },
    );
  }
  try {
    const stat = fstatSync(fd);
    const uid = process.getuid?.();
    if (!stat.isFile()) {
      throw new OpError('VALIDATION_ERROR', `${fileLabel(alias)} is not a regular file`, {
        hint: defsHint(alias),
      });
    }
    if (uid !== undefined && stat.uid !== uid) {
      throw new OpError(
        'VALIDATION_ERROR',
        `${fileLabel(alias)} is not owned by the user running sshepherd`,
        {
          hint: `A human makes it theirs (chown "$USER" ${fileLabel(alias)}; chmod 600 ${fileLabel(alias)}); a definition another account can write is not one this user declared.`,
        },
      );
    }
    if ((stat.mode & 0o077) !== 0) {
      throw new OpError(
        'VALIDATION_ERROR',
        `${fileLabel(alias)} has mode ${(stat.mode & 0o777).toString(8)}; group and other must have no access`,
        { hint: `A human runs chmod 600 ${fileLabel(alias)}.` },
      );
    }
    if (stat.size > EXEC_MAX_DEF_FILE_BYTES) {
      throw defError(alias, `is ${stat.size} bytes; the limit is ${EXEC_MAX_DEF_FILE_BYTES}`);
    }
    return readFileSync(fd, 'utf8');
  } finally {
    closeSync(fd);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readParamType(alias: string, where: string, raw: Record<string, unknown>): ParamType {
  const type = raw.type;
  if (typeof type !== 'string' || !Object.hasOwn(PARAM_KEYS, type)) {
    throw defError(
      alias,
      `${where} has type ${JSON.stringify(type)}; expected one of ${Object.keys(PARAM_KEYS).join(', ')}`,
    );
  }
  const allowed = new Set(['type', 'default', ...(PARAM_KEYS[type as ParamType['type']] ?? [])]);
  const unknown = Object.keys(raw).filter((key) => !allowed.has(key));
  if (unknown.length > 0) {
    throw defError(alias, `${where} has unknown field(s) ${unknown.join(', ')} for type ${type}`);
  }
  if (type === 'enum') {
    const values = raw.values;
    if (
      !Array.isArray(values) ||
      values.length === 0 ||
      values.some((value) => typeof value !== 'string' || value.length === 0)
    ) {
      throw defError(alias, `${where}.values must be a non-empty list of non-empty strings`);
    }
    return { type, values: values as string[] };
  }
  if (type === 'int') {
    const { min, max } = raw;
    if (
      typeof min !== 'number' ||
      typeof max !== 'number' ||
      !Number.isSafeInteger(min) ||
      !Number.isSafeInteger(max) ||
      min < 0 ||
      min > max
    ) {
      throw defError(alias, `${where} needs whole numbers 0 <= min <= max`);
    }
    return { type, min, max };
  }
  if (type === 'path') {
    const under = raw.under;
    if (
      typeof under !== 'string' ||
      !under.startsWith('/') ||
      under === '/' ||
      under.split('/').some((part) => part === '..' || part === '.') ||
      hasControlChar(under)
    ) {
      throw defError(
        alias,
        `${where}.under must be an absolute directory other than / with no . or .. segment`,
      );
    }
    return { type, under: under.replace(/\/+$/, '') };
  }
  if (type === 'regex') {
    const source = raw.pattern;
    if (typeof source !== 'string' || source.length === 0) {
      throw defError(alias, `${where}.pattern must be a non-empty regular expression`);
    }
    try {
      new RegExp(source, 'u');
    } catch {
      throw defError(
        alias,
        `${where}.pattern is not a valid regular expression on its own (every ( and [ closed)`,
      );
    }
    return { type, pattern: new RegExp(`^(?:${source})$`, 'u'), source };
  }
  return { type: 'container' };
}

function readParams(alias: string, defName: string, raw: unknown): ParamDef[] {
  if (raw === undefined) {
    return [];
  }
  if (!isRecord(raw)) {
    throw defError(alias, `[${defName}.params] must be a table of param tables`);
  }
  const names = Object.keys(raw).sort();
  if (names.length > EXEC_MAX_PARAMS) {
    throw defError(
      alias,
      `[${defName}] declares ${names.length} params; the limit is ${EXEC_MAX_PARAMS}`,
    );
  }
  return names.map((name) => {
    const where = `[${defName}.params.${name}]`;
    const entry = raw[name];
    if (!PARAM_NAME.test(name) || !isRecord(entry)) {
      throw defError(alias, `${where} must be a table named with letters, digits and _`);
    }
    const spec = readParamType(alias, where, entry);
    const fallback = entry.default;
    if (fallback !== undefined && typeof fallback !== 'string' && typeof fallback !== 'number') {
      throw defError(alias, `${where}.default must be a string or a number`);
    }
    return { name, spec, default: fallback === undefined ? null : String(fallback) };
  });
}

function readDef(alias: string, name: string, raw: unknown): ExecDef {
  if (!DEF_NAME.test(name) || !isRecord(raw)) {
    throw defError(
      alias,
      `[${name}] must be a table named with letters, digits, _ and - (at most 64 characters)`,
    );
  }
  const unknown = Object.keys(raw).filter((key) => !DEF_KEYS.has(key));
  if (unknown.length > 0) {
    throw defError(alias, `[${name}] has unknown field(s) ${unknown.join(', ')}`);
  }
  const { argv, mutating, container, summary } = raw;
  if (
    !Array.isArray(argv) ||
    argv.length === 0 ||
    argv.length > EXEC_MAX_ARGV_ITEMS ||
    argv.some((item) => typeof item !== 'string' || item.length === 0 || item.includes('\0'))
  ) {
    throw defError(
      alias,
      `[${name}].argv must be a list of 1-${EXEC_MAX_ARGV_ITEMS} non-empty strings (an argv array, never one shell string)`,
    );
  }
  if (typeof mutating !== 'boolean') {
    throw defError(alias, `[${name}].mutating must be true or false — it decides the --yes gate`);
  }
  if (
    container !== undefined &&
    (typeof container !== 'string' || !CONTAINER_NAME.test(container))
  ) {
    throw defError(alias, `[${name}].container must be a container name`);
  }
  if (summary !== undefined && typeof summary !== 'string') {
    throw defError(alias, `[${name}].summary must be a string`);
  }
  if (raw.allow_shell !== undefined && typeof raw.allow_shell !== 'boolean') {
    throw defError(alias, `[${name}].allow_shell must be true or false`);
  }
  if (raw.sudo_strict_writers !== undefined && typeof raw.sudo_strict_writers !== 'boolean') {
    throw defError(alias, `[${name}].sudo_strict_writers must be true or false`);
  }
  if (raw.strict_readonly !== undefined && typeof raw.strict_readonly !== 'boolean') {
    throw defError(alias, `[${name}].strict_readonly must be true or false`);
  }
  const timeout = raw.timeout;
  if (
    timeout !== undefined &&
    (typeof timeout !== 'number' ||
      !Number.isInteger(timeout) ||
      timeout < 1 ||
      timeout > EXEC_DEF_MAX_TIMEOUT_SEC)
  ) {
    throw defError(
      alias,
      `[${name}].timeout must be a whole number of seconds from 1 to ${EXEC_DEF_MAX_TIMEOUT_SEC}`,
    );
  }
  const params = readParams(alias, name, raw.params);
  const pathCount = params.filter((param) => param.spec.type === 'path').length;
  if (pathCount > EXEC_MAX_PATH_PARAMS) {
    throw defError(
      alias,
      `[${name}] declares ${pathCount} path params; the limit is ${EXEC_MAX_PATH_PARAMS}`,
    );
  }
  const declared = new Set(params.map((param) => param.name));
  const items = argv as string[];
  if (SLOT.test(items[0] ?? '')) {
    throw defError(alias, `[${name}].argv[0] must be a literal program, not a param`);
  }
  const used = new Set<string>();
  for (const item of items) {
    const slot = SLOT.exec(item)?.[1];
    if (slot !== undefined) {
      if (!declared.has(slot)) {
        throw defError(
          alias,
          `[${name}].argv uses {${slot}}, which [${name}.params] does not declare`,
        );
      }
      used.add(slot);
      continue;
    }
    const spliced = [...declared].find((param) => item.includes(`{${param}}`));
    if (spliced !== undefined) {
      throw defError(
        alias,
        `[${name}].argv element ${JSON.stringify(item)} splices {${spliced}} into a larger string; a param fills one whole argv element`,
      );
    }
  }
  const unused = [...declared].filter((param) => !used.has(param));
  if (unused.length > 0) {
    throw defError(alias, `[${name}] declares param(s) ${unused.join(', ')} that argv never uses`);
  }
  return {
    name,
    summary: typeof summary === 'string' ? summary : null,
    argv: items,
    mutating,
    container: typeof container === 'string' ? container : null,
    allowShell: raw.allow_shell === true,
    sudoStrictWriters: raw.sudo_strict_writers === true,
    strictReadonly: raw.strict_readonly === true,
    timeoutSec: typeof timeout === 'number' ? timeout : null,
    params,
  };
}

/** Every definition of the alias, read and checked whole on each call: one malformed entry stops
 *  them all, since a file the human got wrong somewhere is not a file whose intent can be trusted. */
export function loadExecDefs(alias: string): ExecDef[] {
  const raw = parseTomlFile(readDefFile(alias), fileLabel(alias), defsHint(alias));
  const names = Object.keys(raw).sort();
  if (names.length > EXEC_MAX_DEFS) {
    throw defError(alias, `holds ${names.length} definitions; the limit is ${EXEC_MAX_DEFS}`);
  }
  const defs = names.map((name) => readDef(alias, name, raw[name]));
  for (const def of defs) {
    for (const param of def.params) {
      if (param.default !== null) {
        try {
          checkValue(def, param, param.default, alias);
        } catch (err) {
          throw defError(
            alias,
            `[${def.name}.params.${param.name}].default is refused: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
    }
  }
  return defs;
}

function findDef(alias: string, name: string): ExecDef {
  const defs = loadExecDefs(alias);
  const def = defs.find((entry) => entry.name === name);
  if (def === undefined) {
    throw new OpError('VALIDATION_ERROR', `'${name}' is not declared in ${fileLabel(alias)}`, {
      hint: 'Use a declared name; a human adds new ones to the file.',
      next: `sshepherd exec list ${alias}`,
      did_you_mean: didYouMean(
        name,
        defs.map((entry) => entry.name),
      ),
    });
  }
  return def;
}

/** For the CLI's `exec <alias> <name>`: whether the def asks for `exec change`. Any failure answers
 *  no, so the call goes to `exec run`, which re-reads the def and reports the real problem. */
export function execDefIsMutating(alias: string, name: string): boolean {
  try {
    return findDef(alias, name).mutating;
  } catch {
    return false;
  }
}

function badValue(param: string, problem: string, hint: string): OpError {
  return new OpError('INVALID_ARGS', `--param ${param}: ${problem}`, { hint });
}

function checkPath(param: ParamDef, under: string, value: string): void {
  const refuse = (problem: string): never => {
    throw new OpError('VALIDATION_ERROR', `--param ${param.name}: ${problem}`, {
      hint: `Pass an absolute path under ${under} with no . or .. segment.`,
    });
  };
  if (!value.startsWith('/')) {
    refuse('the path must be absolute');
  }
  if (value.split('/').some((part) => part === '..' || part === '.')) {
    refuse('the path must not contain a . or .. segment');
  }
  if (value !== under && !value.startsWith(`${under}/`)) {
    refuse(`the path is outside ${under}`);
  }
}

/** The universal gates every value passes, then its declared type. */
function checkValue(def: ExecDef, param: ParamDef, value: string, alias: string): void {
  const name = param.name;
  const bytes = Buffer.byteLength(value, 'utf8');
  if (bytes === 0) {
    throw badValue(name, 'the value is empty', 'Pass name=value with a non-empty value.');
  }
  if (bytes > EXEC_MAX_PARAM_BYTES) {
    throw badValue(
      name,
      `the value is ${bytes} bytes; the limit is ${EXEC_MAX_PARAM_BYTES}`,
      `Shorten it to at most ${EXEC_MAX_PARAM_BYTES} bytes.`,
    );
  }
  if (hasControlChar(value)) {
    throw badValue(
      name,
      'the value contains a NUL, line break or other control character',
      'Pass the value on one line with printable characters only.',
    );
  }
  if (value.startsWith('-')) {
    throw badValue(
      name,
      "the value starts with '-', so the command would read it as an option",
      'Pass a value that does not start with -.',
    );
  }
  if (SHELL_METACHARS.test(value)) {
    throw badValue(
      name,
      'the value contains a shell metacharacter',
      'Values may not contain ; & | ` $ < > ( ) { } [ ] * ? ! ~ # quotes or backslash.',
    );
  }
  if (!def.allowShell && runsCodeByName(value)) {
    throw badValue(
      name,
      `the value names a shell or interpreter (${basename(value)})`,
      'Only a definition with allow_shell = true may be handed a shell or interpreter.',
    );
  }
  const spec = param.spec;
  if (spec.type === 'enum' && !spec.values.includes(value)) {
    throw new OpError(
      'INVALID_ARGS',
      `--param ${name}: '${value}' is not one of the declared values`,
      {
        hint: `Use one of: ${spec.values.join(', ')}.`,
        did_you_mean: didYouMean(value, spec.values),
      },
    );
  }
  if (spec.type === 'int') {
    const number = /^\d{1,15}$/.test(value) ? Number(value) : Number.NaN;
    if (!(number >= spec.min && number <= spec.max)) {
      throw badValue(
        name,
        `'${value}' is not a whole number from ${spec.min} to ${spec.max}`,
        `Pass a whole number from ${spec.min} to ${spec.max}.`,
      );
    }
  }
  if (spec.type === 'regex' && !spec.pattern.test(value)) {
    throw badValue(
      name,
      'the value does not match the declared pattern',
      `The definition accepts values matching ${spec.source}.`,
    );
  }
  if (spec.type === 'container') {
    const declared = declaredContainers(alias);
    if (!declared.includes(value)) {
      throw new OpError(
        'INVALID_ARGS',
        `--param ${name}: container '${value}' is not declared for alias '${alias}' in targets.toml`,
        {
          hint: 'A human lists it in containers = [...] on a targets.toml entry for this alias; the agent never widens its own list.',
          did_you_mean: didYouMean(value, declared),
        },
      );
    }
  }
  if (spec.type === 'path') {
    checkPath(param, spec.under, value);
  }
}

/** `--param` arrives as a JSON list of `name=value` strings (the CLI packs every repeated flag). */
function readParamValues(ctx: OpContext, def: ExecDef, alias: string): Map<string, string> {
  const raw = optStrOrNull(ctx, 'param');
  let given: unknown = [];
  if (raw !== null) {
    try {
      given = JSON.parse(raw);
    } catch {
      given = null;
    }
  }
  if (!Array.isArray(given) || given.some((item) => typeof item !== 'string')) {
    throw new OpError('INVALID_ARGS', '--param must be name=value', {
      hint: 'Pass one --param name=value per param.',
    });
  }
  const pairs = given as string[];
  if (pairs.length > EXEC_MAX_PARAMS) {
    throw new OpError(
      'INVALID_ARGS',
      `${pairs.length} --param values given; the limit is ${EXEC_MAX_PARAMS}`,
      { hint: `A definition takes at most ${EXEC_MAX_PARAMS} params.` },
    );
  }
  const declared = def.params.map((param) => param.name);
  const values = new Map<string, string>();
  for (const pair of pairs) {
    const at = pair.indexOf('=');
    const name = at < 0 ? pair : pair.slice(0, at);
    if (at < 0 || !PARAM_NAME.test(name)) {
      throw new OpError('INVALID_ARGS', '--param must be name=value', {
        hint: `Pass one --param name=value per param; '${def.name}' takes ${declared.join(', ') || 'none'}.`,
      });
    }
    if (!declared.includes(name)) {
      throw new OpError('INVALID_ARGS', `'${def.name}' declares no param '${name}'`, {
        hint: `'${def.name}' takes ${declared.join(', ') || 'no params'}.`,
        did_you_mean: didYouMean(name, declared),
      });
    }
    if (values.has(name)) {
      throw new OpError('INVALID_ARGS', `--param ${name} is given twice`, {
        hint: 'Pass each param once.',
      });
    }
    values.set(name, pair.slice(at + 1));
  }
  for (const param of def.params) {
    const value = values.get(param.name) ?? param.default;
    if (value === null) {
      throw new OpError('INVALID_ARGS', `'${def.name}' needs --param ${param.name}=<value>`, {
        hint: `'${def.name}' takes ${declared.join(', ')}; see sshepherd exec list ${alias}.`,
      });
    }
    checkValue(def, param, value, alias);
    values.set(param.name, value);
  }
  return values;
}

interface WriteForms {
  /** Short option letters, alone or in a cluster. */
  short?: string;
  /** Long option names, abbreviations included. */
  long?: readonly string[];
  /** Whole items: verbs, or find's actions. */
  words?: readonly string[];
  rest?: (rest: readonly string[]) => boolean;
}

const isOperand = (item: string): boolean => !item.startsWith('-');

/** The verbs and options of a READ_ONLY_PROGRAMS program that are known to write or change the
 *  host. It never refuses anything its allowlist passes: it only decides which of that allowlist's
 *  findings stay refusals, every other one being a warning. */
const KNOWN_WRITE_FORMS: Record<string, WriteForms> = {
  sed: {
    short: 'i',
    long: ['in-place'],
    rest: (rest) =>
      rest.some((item) => {
        const found = isOperand(item) ? sedScriptCommands(item) : new Set<string>();
        return found.has('w') || found.has('e');
      }),
  },
  sort: { short: 'o', long: ['output', 'compress-program'] },
  uniq: {
    rest: (rest) =>
      rest.filter((item, at) => isOperand(item) && !/^-[fsw]$/.test(rest[at - 1] ?? '')).length > 1,
  },
  find: {
    words: [
      '-delete',
      '-exec',
      '-execdir',
      '-ok',
      '-okdir',
      '-fprint',
      '-fprint0',
      '-fprintf',
      '-fls',
    ],
  },
  journalctl: {
    long: [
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
  },
  systemctl: {
    words: [
      'start',
      'stop',
      'restart',
      'try-restart',
      'reload',
      'reload-or-restart',
      'enable',
      'disable',
      'reenable',
      'mask',
      'unmask',
      'kill',
      'daemon-reload',
      'daemon-reexec',
      'reset-failed',
      'set-property',
      'set-default',
      'edit',
      'isolate',
      'reboot',
      'poweroff',
      'halt',
    ],
  },
  docker: {
    words: [
      'run',
      'exec',
      'cp',
      'rm',
      'rmi',
      'restart',
      'stop',
      'start',
      'kill',
      'pause',
      'unpause',
      'pull',
      'push',
      'build',
      'create',
      'commit',
      'load',
      'import',
      'tag',
      'rename',
      'update',
      'prune',
      'up',
      'down',
    ],
    rest: (rest) =>
      rest.includes('config') &&
      rest.some((item) => shortOptionIn(item, 'o') || abbreviates(item, 'output')),
  },
  git: {
    long: ['output'],
    rest: (rest) => {
      const at = gitSubcommandAt(rest);
      const sub = rest[at] ?? '';
      const items = rest.slice(at + 1);
      if (GIT_WRITE_SUBCOMMANDS.has(sub)) {
        return true;
      }
      if (sub === 'stash') {
        return !['list', 'show'].includes(items[0] ?? '');
      }
      if (sub === 'describe') {
        return items.some((item) => abbreviates(item, 'dirty') || abbreviates(item, 'broken'));
      }
      if (sub !== 'branch' && sub !== 'tag') {
        return false;
      }
      return (
        isOperand(items[0] ?? '-') ||
        items.some(
          (item) =>
            shortOptionIn(item, 'dDmMcCfu') ||
            ['delete', 'move', 'copy', 'force', 'set-upstream-to', 'unset-upstream'].some((name) =>
              abbreviates(item, name),
            ),
        )
      );
    },
  },
  curl: {
    short: 'oODcTdF',
    long: [
      'output',
      'output-dir',
      'remote-name',
      'remote-name-all',
      'create-dirs',
      'dump-header',
      'cookie-jar',
      'upload-file',
      'data',
      'data-ascii',
      'data-binary',
      'data-raw',
      'data-urlencode',
      'form',
      'form-string',
      'json',
      'trace',
      'trace-ascii',
      'stderr',
      'etag-save',
      'hsts',
      'alt-svc',
      'libcurl',
      'ssl-sessions',
    ],
    rest: (rest) =>
      rest.some((item, at) => {
        const next = rest[at + 1] ?? '';
        const method = item === '-X' || item === '--request' ? next : /^-X(.+)$/.exec(item)?.[1];
        return (
          (method !== undefined && !['GET', 'HEAD', 'OPTIONS'].includes(method)) ||
          item.includes('%output{')
        );
      }),
  },
  ip: {
    words: [
      'add',
      'del',
      'delete',
      'set',
      'flush',
      'replace',
      'change',
      'append',
      '-b',
      '-batch',
      '--batch',
    ],
  },
  sysctl: {
    short: 'wpf',
    long: ['write', 'load', 'system'],
    rest: (rest) => rest.some((item) => isOperand(item) && item.includes('=')),
  },
  date: {
    short: 's',
    long: ['set'],
    rest: (rest) =>
      rest.some((item, at) => /^\d{4}/.test(item) && !/^(?:-d|--date)$/.test(rest[at - 1] ?? '')),
  },
  hostname: { short: 'Fb', long: ['file', 'boot'], rest: (rest) => rest.some(isOperand) },
  crontab: {
    short: 'rei',
    rest: (rest) => rest.some((item, at) => isOperand(item) && rest[at - 1] !== '-u'),
  },
  ss: { short: 'KD', long: ['kill', 'diag'] },
};

const GIT_WRITE_SUBCOMMANDS = new Set([
  'push',
  'pull',
  'fetch',
  'commit',
  'reset',
  'checkout',
  'switch',
  'restore',
  'merge',
  'rebase',
  'clean',
  'add',
  'rm',
  'mv',
  'apply',
  'am',
  'clone',
  'init',
  'gc',
  'prune',
  'revert',
  'cherry-pick',
]);

/** Whether `argv` is a form KNOWN_WRITE_FORMS names, or `sudo -e` (sudoedit). */
function isKnownWrite(argv: readonly string[]): boolean {
  const at = Math.min(wrappedProgram(argv).at, argv.length - 1);
  const sudoEdit = argv
    .slice(0, at)
    .some((item) => item === '-e' || abbreviates(item, 'edit', ['env']));
  if (sudoEdit && argv.slice(0, at).some((item) => programName(item) === 'sudo')) {
    return true;
  }
  const program = programName(argv[at] ?? '');
  const forms = Object.hasOwn(KNOWN_WRITE_FORMS, program) ? KNOWN_WRITE_FORMS[program] : undefined;
  if (forms === undefined) {
    return false;
  }
  const rest = argv.slice(at + 1);
  return (
    rest.some(
      (item) =>
        shortOptionIn(item, forms.short ?? '') ||
        (forms.long ?? []).some((name) => abbreviates(item.replace(/^--expand-/, '--'), name)) ||
        (forms.words ?? []).includes(item),
    ) ||
    (forms.rest?.(rest) ?? false)
  );
}

/** Throws what refuses `def` before any ssh call; returns the warning it runs with, if any. */
function checkPolicy(def: ExecDef, alias: string): EnvelopeWarning | null {
  if (!def.allowShell) {
    const problem = codeRunner(def.argv);
    if (problem !== null) {
      throw new OpError(
        'VALIDATION_ERROR',
        `'${def.name}' ${problem}; that can execute code, so it needs allow_shell = true`,
        {
          hint: `A human either declares the program itself as argv[0] (container = "<name>" runs it inside a container), or sets allow_shell = true on [${def.name}] in ${fileLabel(alias)} after reading what it runs; references/exec.md lists every program this covers and the data-only programs a param may follow.`,
        },
      );
    }
    const untyped =
      sudoLead(def.argv).lead > 0
        ? def.params.filter((param) => !SUDO_PARAM_TYPES.includes(param.spec.type))
        : [];
    if (untyped.length > 0) {
      throw new OpError(
        'VALIDATION_ERROR',
        `'${def.name}' runs sudo with param(s) ${untyped.map((param) => `${param.name} (${param.spec.type})`).join(', ')}; under sudo every param must be typed ${SUDO_PARAM_TYPES.join(', ')} (a path with its under)`,
        {
          hint: `A human retypes each param in [${def.name}.params] in ${fileLabel(alias)} as path (with under), int or enum, or sets allow_shell = true after reading what it runs as root.`,
        },
      );
    }
  }
  let warning: EnvelopeWarning | null = null;
  if (!def.mutating) {
    const writes = writerProblem(def.argv);
    if (writes !== null) {
      throw new OpError(
        'VALIDATION_ERROR',
        `'${def.name}' ${writes}, but it is declared mutating = false; mark it mutating (then it needs --yes and is audited)`,
        {
          hint: `A human sets mutating = true on [${def.name}] in ${fileLabel(alias)}; it then runs through sshepherd exec change ${alias} ${def.name} --yes (profile deploy).`,
        },
      );
    }
    const unlisted = readOnlyProgramProblem(def.argv);
    const unread = def.allowShell ? null : readOnlyProblem(def.argv);
    let refusal: { message: string; hint: string; reason: string } | null = null;
    if (unlisted !== null) {
      refusal = {
        reason: unlisted,
        message: `'${def.name}' ${unlisted}, but it is declared mutating = false; mark it mutating (then it needs --yes and is audited)`,
        hint: `A human should set mutating = true if this def is meant to change something ([${def.name}] in ${fileLabel(alias)}; it then runs through sshepherd exec change ${alias} ${def.name} --yes); references/exec.md "What a read-only definition can run" lists every program, verb and option a read-only definition takes.`,
      };
    } else if (unread !== null) {
      refusal = {
        reason: unread,
        message: `'${def.name}' ${unread}; it is declared mutating = false, and sshepherd cannot confirm it only reads`,
        hint: `A human should set mutating = true, or allow_shell, if this def is meant to change something ([${def.name}] in ${fileLabel(alias)}); references/exec.md lists the programs and variables a read-only definition takes.`,
      };
    }
    if (refusal !== null) {
      if (def.strictReadonly || isKnownWrite(def.argv)) {
        throw new OpError('VALIDATION_ERROR', refusal.message, { hint: refusal.hint });
      }
      warning = execReadOnlyWarning(def.name, fileLabel(alias), refusal.reason);
    }
  }
  if (def.container !== null && !declaredContainers(alias).includes(def.container)) {
    throw new OpError(
      'VALIDATION_ERROR',
      `'${def.name}' runs in container '${def.container}', which is not declared for alias '${alias}' in targets.toml`,
      {
        hint: 'A human lists it in containers = [...] on a targets.toml entry for this alias; the agent never widens its own list.',
      },
    );
  }
  return warning;
}

/** Command-valued git config keys with a fixed name, each switched off on every read-only git
 *  subcommand a def runs: the same set the git ops use (`GIT_READ_OVERRIDES`), plus every
 *  signature verifier's program, which `--format=%G?` would start. */
const GIT_FIXED = [
  '--no-pager',
  ...gitConfigWords([...GIT_READ_OVERRIDES, ...GIT_SIGNER_OVERRIDES]),
];

/** Options sshepherd adds right after a git subcommand that diffs or reads the worktree: no
 *  external diff or textconv driver, and no submodule, whose own config names drivers of its own. */
const GIT_INJECTED: Record<string, string[]> = {
  log: ['--no-ext-diff', '--no-textconv'],
  show: ['--no-ext-diff', '--no-textconv'],
  diff: ['--no-ext-diff', '--no-textconv', '--ignore-submodules=all'],
  status: ['--ignore-submodules=all'],
  blame: ['--no-textconv'],
};

/** The lines before a read-only git subcommand runs: no optional index lock (`git status` would
 *  rewrite the index), no pager, no system or global config, no external diff from the
 *  environment, no transport at all (`GIT_ALLOW_PROTOCOL` empty beats a repository's own
 *  `protocol.<name>.allow`, which `-c protocol.allow=never` does not, so a partial clone's lazy
 *  fetch cannot start its `uploadpack` or an `ext::` url; `GIT_NO_LAZY_FETCH` stops that fetch
 *  before it starts on git 2.44+), and the repository's own drivers emptied into the positional
 *  parameters, which the `exec` line hands git as `-c` pairs. `program` and `globals` are the
 *  def's own words before the subcommand (`-C <dir>`), so the config listed is the repository's
 *  that git then reads. */
function gitPrelude(program: string, globals: readonly string[]): string[] {
  const fail = `{ echo ${GIT_CONFIG_MARK} >&2; exit ${GUARD_EXIT}; }`;
  return [
    'set -f',
    gitReadExport('ignored'),
    'unset GIT_EXTERNAL_DIFF GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT',
    `names=$(${[program, ...GIT_FIXED, ...globals].join(' ')} config --list --name-only 2>/dev/null) || ${fail}`,
    `ov=$(printf '%s\n' "$names" | awk ${shq(gitDriverAwk(GIT_CONFIG_MARK))})`,
    `case "$ov" in *${GIT_CONFIG_MARK}*) ${fail} ;; esac`,
    "nl='\n'",
    'set --',
    'oifs=$IFS; IFS=$nl',
    'for o in $ov; do set -- "$@" -c "$o"; done',
    'IFS=$oifs',
  ];
}

/** The remote command: the declared argv (inside `docker exec <container>` when the def names one),
 *  each slot its validated value as one quoted word. With a `path` slot the whole thing is ONE
 *  `sh -c` where the command runs (inside the container too): it resolves the path and checks the
 *  result lies under the resolved root. Where `/proc/self/fd` exists (Linux) it then opens the
 *  resolved directory (or the file's directory) on descriptor 3+N, checks what it actually opened
 *  is still under the root, and hands the command `/proc/self/fd/<n>/<name>`: a directory swapped
 *  for a link after the check cannot redirect the command, because the command reaches the one
 *  already opened. Elsewhere the command gets the resolved path itself. Every value and root is
 *  absolute (checked locally), so `realpath` needs no `--`, which busybox would read as a path.
 *  Behind the sudo lead (not git) the shell runs as the login user instead: the value and its root
 *  are resolved by `sudo [-n] [-u <user>] realpath -e --` and the program, started by the same
 *  sudo, gets the resolved path, so a sudoers needs that program and `realpath`, never `sh`; sudo
 *  closes descriptors above 2, so the opened-directory step does not apply there. */
function execRemote(def: ExecDef, values: Map<string, string>): string {
  const prefix = def.container === null ? [] : ['docker', 'exec', def.container];
  const pathParams = def.params.filter((param) => param.spec.type === 'path');
  const sudo = sudoLead(def.argv);
  const lead = sudo.problem === null ? sudo.lead : 0;
  const command = def.argv.slice(lead);
  const gitAt =
    programName(command[0] ?? '') === 'git' ? gitSubcommandAt(command.slice(1)) + 1 : -1;
  const gitSub = gitAt > 0 ? (command[gitAt] ?? '') : '';
  const git = Object.hasOwn(GIT_SUBCOMMANDS, gitSub);
  if (pathParams.length === 0 && !git) {
    return shellJoinExact([
      ...prefix,
      ...def.argv.map((item) => {
        const slot = SLOT.exec(item)?.[1];
        return slot === undefined ? item : (values.get(slot) ?? '');
      }),
    ]);
  }
  const fail = (marker: string, param: ParamDef): string =>
    `{ echo ${marker} ${shq(param.name)} >&2; exit ${GUARD_EXIT}; }`;
  const resolve = (name: string, call: string, param: ParamDef): string[] =>
    realpathRead(name, call, fail(PATH_MISSING, param), fail(PATH_NEWLINE, param));
  const lines: string[] = ["nl='\n'"];
  if (lead > 0 && !git) {
    const asUser = [...prefix, ...def.argv.slice(0, lead)].map(shq).join(' ');
    const inPlace = [...prefix.map(shq), ''].join(' ');
    const userAt = def.argv.indexOf('-u');
    const target = shq(userAt > 0 && userAt < lead ? (def.argv[userAt + 1] ?? '') : 'root');
    const writable = (param: ParamDef, component: string): string =>
      `{ printf '%s %s %s\\n' ${PATH_WRITABLE} ${shq(param.name)} ${component} >&2; exit ${GUARD_EXIT}; }`;
    lines.push(
      'set -f',
      ...ownerWalkHelpers(
        inPlace,
        asUser,
        target,
        writable(pathParams[0] as ParamDef, "'(the target user: id failed)'"),
        def.sudoStrictWriters,
      ),
    );
    pathParams.forEach((param, index) => {
      const under = param.spec.type === 'path' ? param.spec.under : '';
      const value = values.get(param.name) ?? '';
      lines.push(
        ...pathUnderRoot(under, value, `u${index}`, `r${index}`, asUser, {
          missing: fail(PATH_MISSING, param),
          newline: fail(PATH_NEWLINE, param),
          escape: fail(PATH_ESCAPE, param),
          writable: (component) => writable(param, component),
        }),
      );
    });
    const words = command.map((item) => {
      const slot = SLOT.exec(item)?.[1];
      if (slot === undefined) {
        return shq(item);
      }
      const index = pathParams.findIndex((param) => param.name === slot);
      return index < 0 ? shq(values.get(slot) ?? '') : `"$r${index}"`;
    });
    lines.push(`exec ${asUser} ${words.join(' ')}`);
    return shellJoinExact(['sh', '-c', lines.join('\n')]);
  }
  pathParams.forEach((param, index) => {
    const under = param.spec.type === 'path' ? param.spec.under : '';
    lines.push(...resolve(`u${index}`, `realpath ${shq(under)}`, param));
  });
  pathParams.forEach((param, index) => {
    const value = shq(values.get(param.name) ?? '');
    lines.push(
      `test -e ${value} || ${fail(PATH_MISSING, param)}`,
      ...resolve(`r${index}`, `realpath ${value}`, param),
      insideRoot(`"$r${index}"`, `u${index}`, fail(PATH_ESCAPE, param)),
      `a${index}=$r${index}`,
      'if [ -d /proc/self/fd ]; then',
      `  if [ -d "$r${index}" ]; then d${index}=$r${index}; l${index}=.; else d${index}=\${r${index}%/*}; l${index}=\${r${index}##*/}; fi`,
      `  command exec ${3 + index}<"$d${index}" || ${fail(PATH_MISSING, param)}`,
      `  ${insideRoot(`"$(readlink /proc/self/fd/${3 + index})"`, `u${index}`, fail(PATH_ESCAPE, param))}`,
      `  a${index}=/proc/self/fd/${3 + index}/$l${index}`,
      'fi',
    );
  });
  const words = command.map((item) => {
    const slot = SLOT.exec(item)?.[1];
    if (slot === undefined) {
      return shq(item);
    }
    const index = pathParams.findIndex((param) => param.name === slot);
    return index < 0 ? shq(values.get(slot) ?? '') : `"$a${index}"`;
  });
  if (git) {
    const [program = 'git', ...globals] = words.slice(0, gitAt);
    lines.push(...gitPrelude(program, globals));
    words.splice(
      0,
      gitAt + 1,
      program,
      ...GIT_FIXED,
      '"$@"',
      ...globals,
      shq(gitSub),
      ...(GIT_INJECTED[gitSub] ?? []),
    );
  }
  lines.push(`exec ${words.join(' ')}`);
  return shellJoinExact([...prefix, ...def.argv.slice(0, lead), 'sh', '-c', lines.join('\n')]);
}

/** The call's default budget: the definition's own `timeout`, else the op's. A def that cannot be
 *  read here was already refused by `buildRemote`, which runs first. */
function execTimeoutSec(ctx: OpContext): number {
  try {
    return findDef(ctx.alias, reqStr(ctx, 'name')).timeoutSec ?? EXEC_TIMEOUT_SEC;
  } catch {
    return EXEC_TIMEOUT_SEC;
  }
}

/** The warning of the definition `buildExec` last read for a call, from the same read of the file. */
const execWarned = new WeakMap<OpContext, EnvelopeWarning>();

function execWarnings(ctx: OpContext): EnvelopeWarning[] {
  const warning = execWarned.get(ctx);
  return warning === undefined ? [] : [warning];
}

function buildExec(ctx: OpContext, command: 'run' | 'change'): string {
  execWarned.delete(ctx);
  const name = reqStr(ctx, 'name');
  const def = findDef(ctx.alias, name);
  if (command === 'run' && def.mutating) {
    throw new OpError(
      'VALIDATION_ERROR',
      `'${name}' is declared mutating = true, so exec run will not start it`,
      {
        hint: 'A mutating definition runs through exec change with --yes (profile deploy or admin).',
        next: `sshepherd exec change ${ctx.alias} ${name}${def.params.length > 0 ? ' --param <name=value>' : ''} --yes`,
      },
    );
  }
  const warning = checkPolicy(def, ctx.alias);
  const at = wrappedProgram(def.argv).at;
  const argv =
    !def.mutating && programName(def.argv[at] ?? '') === 'curl'
      ? [...def.argv.slice(0, at + 1), '-q', ...def.argv.slice(at + 1)]
      : def.argv;
  const remote = execRemote({ ...def, argv }, readParamValues(ctx, def, ctx.alias));
  if (warning !== null) {
    execWarned.set(ctx, warning);
  }
  return remote;
}

/** The guard's refusal, read off its marker: the path never reached the declared command. */
function refineGuardError(commandStderr: string, error: ErrorInfo): ErrorInfo | undefined {
  if (error.remote_exit !== GUARD_EXIT) {
    return undefined;
  }
  if (commandStderr.includes(GIT_CONFIG_MARK)) {
    return describeError(
      'VALIDATION_ERROR',
      "the repository's git config could not be listed, or names a filter or diff driver with '=' in its name, so sshepherd cannot switch the commands it names off; git did not run",
      {
        hint: 'git config --list --name-only needs git 2.6 or newer on the host; a human renames a driver whose name holds = (filter.<name>.* / diff.<name>.*) in the repository config and its attributes.',
      },
    );
  }
  const writable = new RegExp(`${PATH_WRITABLE} (\\S+) (.+)`).exec(commandStderr);
  if (writable !== null) {
    return describeError(
      'VALIDATION_ERROR',
      `--param ${writable[1]}: ${writable[2]} on the resolved path can be changed by a user other than the one sudo runs the program as (owner not root, that user or a system account below UID_MIN, a group holding anyone else, world-writable, or an ACL), or cannot be listed; the command did not run`,
      {
        hint: "A human makes each directory from / to the file, and the file, owned by root, the target user or a system account (uid below UID_MIN in /etc/login.defs, not nobody) and writable by no one else (group-writable only by a group whose members are all of those, by getent group and getent passwd; sudo_strict_writers = true trusts root and the target user only). Where the login user cannot list a directory, the host's sudoers needs ls for that user.",
      },
    );
  }
  const newline = new RegExp(`${PATH_NEWLINE} (\\S+)`).exec(commandStderr)?.[1];
  if (newline !== undefined) {
    return describeError(
      'VALIDATION_ERROR',
      `--param ${newline}: the path (or its root) resolves to a name holding a line break on the host; the command did not run`,
      { hint: 'Pass a path whose real location has no line break in any of its names.' },
    );
  }
  const missing = new RegExp(`${PATH_MISSING} (\\S+)`).exec(commandStderr)?.[1];
  const escaped = new RegExp(`${PATH_ESCAPE} (\\S+)`).exec(commandStderr)?.[1];
  if (escaped !== undefined) {
    return describeError(
      'VALIDATION_ERROR',
      `--param ${escaped}: the path resolves outside its declared root on the host (a symbolic link leads out); the command did not run`,
      { hint: 'Pass a path whose real location is under the root; a link out of it is refused.' },
    );
  }
  if (missing !== undefined) {
    return describeError(
      'VALIDATION_ERROR',
      `--param ${missing}: the path (or its root) does not exist on the host; the command did not run`,
      {
        hint: "Pass a path that exists; list the directory with files ls if it is allowlisted. Under sudo, the host's sudoers must allow realpath for that user beside the program.",
      },
    );
  }
  return undefined;
}

interface ExecResult {
  name: string;
  lines: string[];
  lines_returned: number;
}

function shapeExec(parsed: unknown, ctx: OpContext): Premasked<ExecResult> {
  const raw = String(parsed).split('\n');
  while (raw.length > 0 && raw[raw.length - 1]?.trimEnd() === '') {
    raw.pop();
  }
  const unmasked = raw.map((line) => line.trimEnd());
  const lines = maskPemBodyChunks(maskPemLines(unmasked));
  const masked = lines.filter((line, index) => line !== unmasked[index]).length;
  return new Premasked({ name: reqStr(ctx, 'name'), lines, lines_returned: lines.length }, masked);
}

const NAME_ARG = arg(
  'name',
  'positional',
  true,
  'Definition name, declared in ~/.config/sshepherd/exec/<alias>.toml (see exec list).',
);
const PARAM_ARG = arg(
  'param',
  'flag',
  false,
  `name=value for one declared param; repeat per param (at most ${EXEC_MAX_PARAMS}, ${EXEC_MAX_PARAM_BYTES} bytes each).`,
);

const execRun: OpSpec<ExecResult> = {
  group: 'exec',
  name: 'run',
  summary:
    'Run a declared read-only command (mutating = false) from exec/<alias>.toml; output scrubbed.',
  args: [NAME_ARG, PARAM_ARG],
  mutating: false,
  exposes: 'content',
  maskEnvBlocks: true,
  timeoutSec: EXEC_TIMEOUT_SEC,
  timeoutSecFor: execTimeoutSec,
  output: 'raw',
  capLines,
  recount: recountLines,
  buildRemote: (ctx) => buildExec(ctx, 'run'),
  warnings: execWarnings,
  shape: shapeExec,
  refineError: refineGuardError,
};

const execChange: OpSpec<ExecResult> = {
  group: 'exec',
  name: 'change',
  summary:
    'Run a declared command that changes the host (mutating = true); needs --yes, output scrubbed, audited.',
  args: [NAME_ARG, PARAM_ARG, DRY_RUN_ARG],
  mutating: true,
  exposes: 'content',
  maskEnvBlocks: true,
  timeoutSec: EXEC_TIMEOUT_SEC,
  timeoutSecFor: execTimeoutSec,
  truncateKeeps: 'tail',
  output: 'raw',
  capLines,
  recount: recountLines,
  buildRemote: (ctx) => buildExec(ctx, 'change'),
  warnings: execWarnings,
  shape: shapeExec,
  refineError: refineGuardError,
  plan: (ctx) => ({
    remote_command: buildExec(ctx, 'change'),
    undo: `sshepherd keeps no state from before an exec change; the way back is a counterpart definition in exec/${ctx.alias}.toml (sshepherd exec list ${ctx.alias} shows them).`,
  }),
};

interface ExecListEntry {
  name: string;
  summary: string | null;
  mutating: boolean;
  runs_with: 'exec run' | 'exec change';
  container: string | null;
  allow_shell: boolean;
  strict_readonly: boolean;
  timeout_sec: number | null;
  argv: string[];
  params: Array<Record<string, unknown>>;
}

function describeParam(param: ParamDef): Record<string, unknown> {
  const spec = param.spec;
  const fields: Record<string, unknown> =
    spec.type === 'enum'
      ? { values: spec.values }
      : spec.type === 'int'
        ? { min: spec.min, max: spec.max }
        : spec.type === 'path'
          ? { under: spec.under }
          : spec.type === 'regex'
            ? { pattern: spec.source }
            : {};
  return { name: param.name, type: spec.type, ...fields, default: param.default };
}

const execList: OpSpec<{ defs: ExecListEntry[] }> = {
  group: 'exec',
  name: 'list',
  summary: 'List the commands declared for an alias, their params and whether they mutate.',
  args: [],
  mutating: false,
  exposes: 'none',
  timeoutSec: EXEC_TIMEOUT_SEC,
  output: 'raw',
  buildRemote: () => null,
  runLocal: (ctx) => ({
    defs: loadExecDefs(ctx.alias).map((def) => ({
      name: def.name,
      summary: def.summary,
      mutating: def.mutating,
      runs_with: def.mutating ? 'exec change' : 'exec run',
      container: def.container,
      allow_shell: def.allowShell,
      strict_readonly: def.strictReadonly,
      timeout_sec: def.timeoutSec,
      argv: def.argv,
      params: def.params.map(describeParam),
    })),
  }),
  shape: (parsed) => parsed as { defs: ExecListEntry[] },
};

export const execOps: OpSpec[] = [execRun as OpSpec, execChange as OpSpec, execList as OpSpec];
