/** The programs that take a script as data and run it. `known-writes.ts` judges what each one is
 *  handed as a script of its own. */
import {
  type ShellCommand,
  type ShellWord,
  scanShell,
  shellReadings,
  unescapeAnsiC,
} from './shell-scan.ts';

export interface Handed {
  /** Shell text the program runs, unescaped as the outer shell hands it over. */
  scripts: string[];
  /** The program runs something beyond those scripts, or they are only part of what it runs. */
  unverified?: string;
  /** What inline code in another language is plainly seen to do. */
  write?: string;
}

export interface Input {
  stdin: readonly string[];
  pipedFrom?: ShellCommand | undefined;
}

const baseName = (word: string): string => word.slice(word.lastIndexOf('/') + 1);

/** The text `command` prints, when it is spelled out: `echo`, `printf`, or `cat` of a heredoc. */
function printed(command: ShellCommand): string | null {
  const all = command.words.map((word) => word.text);
  const texts = all[0] === 'function' ? all.slice(2) : all;
  const from = texts.findIndex((word) => !/^(?:[!{]|if|then|else|elif|do|while|until)$/.test(word));
  const [head, ...rest] = from === -1 ? [] : texts.slice(from);
  const program = baseName(head ?? '');
  if (program === 'echo') {
    const first = rest.findIndex((item) => !/^-[neE]+$/.test(item));
    return unescapeAnsiC(first === -1 ? '' : rest.slice(first).join(' '));
  }
  if (program === 'printf') {
    const [written = '', ...values] = rest[0] === '--' ? rest.slice(1) : rest;
    const format = unescapeAnsiC(written);
    if (!/%[sb]/.test(format)) {
      return format;
    }
    let used = 0;
    let text = '';
    do {
      text += format.replace(/%[sb]/g, (spec) => {
        const value = values[used++] ?? '';
        return spec === '%b' ? unescapeAnsiC(value) : value;
      });
    } while (used < values.length);
    return text;
  }
  if (program === 'cat' && rest.every((item) => item.startsWith('-'))) {
    return received(command);
  }
  return null;
}

/** The text `input` reads on stdin, when it is spelled out. */
function received(input: Input): string | null {
  if (input.stdin.length > 0) {
    return input.stdin.join('\n');
  }
  return input.pipedFrom === undefined ? null : printed(input.pipedFrom);
}

/** What `<(script)` prints, as far as it is spelled out. */
function substituted(script: string, maxDepth: number): string | null {
  const [reading] = shellReadings(script);
  const texts = reading
    ? scanShell(script, maxDepth, reading).commands.flatMap((command) => printed(command) ?? [])
    : [];
  return texts.length === 0 ? null : texts.join('\n');
}

const handed = (...texts: Array<string | null | undefined>): Handed => ({
  scripts: texts.filter((text): text is string => typeof text === 'string' && text !== ''),
});

/** The script a shell runs, by the shells' own option grammar: `-c` takes the first operand after
 *  every option, `-o`/`-O` take a value, `--` ends the options; with `-s` or no operand the shell
 *  reads stdin. `null` when what it runs is not spelled out. */
export function shellScript(
  args: readonly ShellWord[],
  input: Input,
  maxDepth: number,
): string | null {
  let at = 0;
  let inline = false;
  let fromStdin = false;
  while (at < args.length) {
    const item = args[at]?.text ?? '';
    if (item === '--' || item === '-') {
      at += 1;
      break;
    }
    if (item.startsWith('--')) {
      at += item === '--rcfile' || item === '--init-file' ? 2 : 1;
    } else if (/^[-+]./.test(item)) {
      inline ||= item.startsWith('-') && item.includes('c');
      fromStdin ||= item.startsWith('-') && item.includes('s');
      at += 1 + [...item].filter((letter) => letter === 'o' || letter === 'O').length;
    } else {
      break;
    }
  }
  const operand = args[at];
  if (inline) {
    return operand?.text ?? null;
  }
  if (operand?.produces !== undefined) {
    return substituted(operand.produces, maxDepth);
  }
  return fromStdin || operand === undefined || operand.text === '/dev/stdin'
    ? received(input)
    : null;
}

/** The value of the first `-x`/`--long` option among `args`, glued or the next word. */
function optionValues(args: readonly string[], short: string, longs: readonly string[]): string[] {
  const values: string[] = [];
  for (const [at, item] of args.entries()) {
    if (item.startsWith('--')) {
      const [name = '', ...glued] = item.split('=');
      if (name.length > 2 && longs.some((long) => `--${long}`.startsWith(name))) {
        values.push(glued.length > 0 ? glued.join('=') : (args[at + 1] ?? ''));
      }
    } else if (short !== '' && /^-[A-Za-z]/.test(item)) {
      const found = [...item].findIndex((letter, index) => index > 0 && short.includes(letter));
      if (found !== -1) {
        values.push(item.slice(found + 1) || (args[at + 1] ?? ''));
      }
    }
  }
  return values;
}

/** The first word of `args` after its options, and what follows it. */
function afterOptions(args: readonly string[], valueLetters: string): string[] {
  let at = 0;
  while (at < args.length && (args[at] ?? '').startsWith('-')) {
    const item = args[at] ?? '';
    if (item === '--') {
      return args.slice(at + 1);
    }
    const takes = !item.startsWith('--') && valueLetters.includes(item.at(-1) ?? ' ');
    at += takes ? 2 : 1;
  }
  return args.slice(at);
}

/** `text` with the contents of its quoted strings blanked, position for position, so a call named
 *  inside a string is not read as a call. */
const blankStrings = (text: string, quotes: RegExp): string =>
  text.replace(quotes, (found) => `${found[0]}${' '.repeat(found.length - 2)}${found[0]}`);

const CODE_STRINGS = /"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'/g;
const SHELL_CALL =
  /(?:\bos\.(?:system|popen)|\bsubprocess\.(?:run|call|check_call|check_output|Popen)|(?<![\w.])(?:system|shell_exec|passthru)|\bexecSync)\s*\(\s*(?=["'])/g;
const AWK_PIPE = /\bprintf?\b[^;{}\n|]*\|&?\s*(?=")/g;
const AWK_GETLINE = /"(?: *)"(?=\s*\|&?\s*getline)/g;
const PYTHON_DELETE = /\b(?:os\.(?:remove|unlink|rmdir|removedirs)|shutil\.rmtree)\s*\(/;

/** The literal that starts at `at` of `code`. */
function literalAt(code: string, at: number): string | null {
  CODE_STRINGS.lastIndex = at;
  const found = CODE_STRINGS.exec(code);
  CODE_STRINGS.lastIndex = 0;
  return found?.index === at ? unescapeAnsiC(found[0].slice(1, -1)) : null;
}

function inlineCode(program: string, texts: readonly string[]): Handed {
  const found: Handed = { scripts: [] };
  const awk = program.endsWith('awk');
  for (const code of texts) {
    const bare = blankStrings(code, CODE_STRINGS);
    const starts = [...bare.matchAll(SHELL_CALL)].map((call) => call.index + call[0].length);
    if (awk) {
      starts.push(...[...bare.matchAll(AWK_PIPE)].map((call) => call.index + call[0].length));
      starts.push(...[...bare.matchAll(AWK_GETLINE)].map((call) => call.index));
    }
    for (const at of starts) {
      const literal = literalAt(code, at);
      if (literal !== null) {
        found.scripts.push(literal);
      }
    }
    if (program.startsWith('python') && PYTHON_DELETE.test(bare)) {
      found.write = 'with code that deletes files';
    }
  }
  return found;
}

const SQL_STRINGS = /'(?:''|[^'])*'/g;

/** The `\!`, `system` and `.shell` escapes of a SQL client, in its arguments and stdin. */
function sqlEscapes(program: string, args: readonly string[], input: Input): Handed {
  const texts = [
    ...args.map((item) => item.replace(/^(?:--(?:command|execute)=|-[ce](?=.))/, '')),
    received(input) ?? '',
  ];
  const scripts: string[] = [];
  for (const text of texts) {
    if (program === 'psql') {
      for (const meta of blankStrings(text, SQL_STRINGS).matchAll(/\\!/g)) {
        scripts.push(text.slice(meta.index + 2).split('\n')[0] ?? '');
      }
      continue;
    }
    const pattern =
      program === 'sqlite3' ? /^\s*\.(?:shell|system)\s+(.+)$/ : /^\s*(?:system|\\!)\s+(.+)$/i;
    for (const line of text.split(program === 'sqlite3' ? '\n' : /[;\n]/)) {
      scripts.push(pattern.exec(line)?.[1] ?? '');
    }
  }
  return handed(...scripts);
}

/** git settings whose value git runs through a shell. */
const GIT_COMMAND_KEY =
  /^(?:core\.(?:pager|sshcommand|editor|fsmonitor)|diff\.external|sequence\.editor|gpg\.program|pager\..+|credential\..*helper|alias\..+|(?:difftool|mergetool)\..+\.cmd|(?:diff|filter|merge)\..+\.(?:textconv|command|clean|smudge|driver))$/i;

/** Variables whose value a program runs through a shell. */
export const COMMAND_VARIABLES = new Set(
  'GIT_EXTERNAL_DIFF GIT_PAGER GIT_SSH_COMMAND GIT_EDITOR GIT_SEQUENCE_EDITOR GIT_ASKPASS SSH_ASKPASS PAGER MANPAGER EDITOR VISUAL PROMPT_COMMAND'.split(
    ' ',
  ),
);

function gitSettings(args: readonly string[]): Handed {
  const scripts: string[] = [];
  for (const [at, item] of args.entries()) {
    if (item !== '-c') {
      continue;
    }
    const [key = '', ...rest] = (args[at + 1] ?? '').split('=');
    const value = rest.join('=');
    const shellOnly = /^(?:alias\.|credential\.)/i.test(key);
    if (GIT_COMMAND_KEY.test(key) && (!shellOnly || value.startsWith('!'))) {
      scripts.push(value.replace(/^!/, ''));
    }
  }
  return handed(...scripts);
}

function tarPrograms(args: readonly string[]): Handed {
  const programs = optionValues(args, 'IF', [
    'to-command',
    'use-compress-program',
    'rsh-command',
    'info-script',
    'new-volume-script',
  ]);
  const actions = optionValues(args, '', ['checkpoint-action'])
    .filter((value) => value.startsWith('exec='))
    .map((value) => value.slice('exec='.length));
  return handed(...programs, ...actions);
}

type Carrier = (args: readonly ShellWord[], texts: readonly string[], input: Input) => Handed;

const commandOption: Carrier = (_args, texts) =>
  handed(...optionValues(texts, 'c', ['command', 'session-command']));

const sqlCarrier =
  (program: string): Carrier =>
  (_args, texts, input) =>
    sqlEscapes(program, texts, input);

const codeCarrier =
  (program: string): Carrier =>
  (_args, texts, input) =>
    inlineCode(program, [...texts, received(input) ?? '']);

const sourced: Carrier = (args, _texts, input) => {
  const operand = args[0];
  if (operand?.produces !== undefined) {
    return handed(substituted(operand.produces, 1));
  }
  return operand?.text === '/dev/stdin' ? handed(received(input)) : handed();
};

export const CARRIERS: Readonly<Record<string, Carrier>> = {
  eval: (_args, texts) => ({
    ...handed((texts[0] === '--' ? texts.slice(1) : texts).join(' ')),
    unverified: 'eval',
  }),
  trap: (_args, texts) =>
    /^-[lp]/.test(texts[0] ?? '') ? handed() : handed(texts[texts[0] === '--' ? 1 : 0]),
  alias: (_args, texts) => {
    const values = texts.flatMap((item) => /^[^=]+=([\s\S]*)$/.exec(item)?.[1] ?? []);
    return values.length === 0 ? handed() : { ...handed(...values), unverified: 'alias' };
  },
  '.': sourced,
  source: sourced,
  su: commandOption,
  runuser: commandOption,
  script: commandOption,
  sg: (_args, texts) => handed(...texts.slice(1).filter((item) => item !== '-c')),
  watch: (_args, texts) => handed(afterOptions(texts, 'nq').join(' ')),
  ssh: (_args, texts) => {
    const [, ...remote] = afterOptions(texts, 'bcDEeFIiJLlmOopQRSWw');
    const local = texts.flatMap(
      (item) => /^(?:-o)?(?:ProxyCommand|LocalCommand)[= ](.+)$/i.exec(item)?.[1] ?? [],
    );
    return handed(remote.join(' '), ...local);
  },
  tar: (_args, texts) => tarPrograms(texts),
  git: (_args, texts) => gitSettings(texts),
  psql: sqlCarrier('psql'),
  mysql: sqlCarrier('mysql'),
  mariadb: sqlCarrier('mariadb'),
  sqlite3: sqlCarrier('sqlite3'),
  ...Object.fromEntries(
    'awk gawk mawk nawk python python2 python3 perl ruby php node nodejs lua'
      .split(' ')
      .map((program) => [program, codeCarrier(program)]),
  ),
};
