/** One word of a simple command, quotes and backslashes removed. `dynamic` marks a word the shell
 *  fills at run time (`$x`, `$(...)`, backticks), whose text is only partly known here. */
export interface ShellWord {
  text: string;
  dynamic: boolean;
  /** The script inside `<(...)`: what it prints is what a program reading this word gets. */
  produces?: string;
}

export interface ShellRedirect {
  op: string;
  target: ShellWord;
  /** Only the reading without bash tests and arithmetic makes this a redirect: inside what bash
   *  reads as one well-formed expression it compares. */
  compares?: true;
}

export interface ShellCommand {
  words: ShellWord[];
  redirects: ShellRedirect[];
  /** Heredoc bodies and here-strings: what the command reads on stdin, as the outer shell hands
   *  them over. */
  stdin: string[];
  /** The command whose stdout this one reads through `|`. */
  pipedFrom?: ShellCommand;
}

export interface ShellScan {
  /** Every simple command, those inside `$(...)`, backticks and subshells included. */
  commands: ShellCommand[];
  /** False when a quote or substitution never closes, or nesting passes `maxDepth`: the list is
   *  then not the whole script. */
  complete: boolean;
}

/** Where `sh` may be bash, dash or busybox ash, one text has more than one parse. Each flag picks
 *  one side of one such construct. */
export interface ShellReading {
  /** `$'...'` and `$"..."` are quoting (bash, ash), not a `$` before a quoted string (dash). */
  ansiC: boolean;
  /** `[[` opens a test (bash), not a command that `;` ends (dash, ash). */
  doubleBracket: boolean;
  /** `((` opens arithmetic (bash), not two subshells (dash, ash). */
  doubleParen: boolean;
  /** `&>` redirects both streams (bash, ash), not `&` and then `>` (dash). */
  ampRedirect: boolean;
}

const FLAGS: ReadonlyArray<readonly [keyof ShellReading, RegExp]> = [
  ['ansiC', /\$['"]/],
  ['doubleBracket', /\[\[/],
  ['doubleParen', /\(\(/],
  ['ampRedirect', /&>/],
];

/** Every combination of the readings that `source` can tell apart. */
export function shellReadings(source: string): ShellReading[] {
  let readings: ShellReading[] = [
    { ansiC: true, doubleBracket: true, doubleParen: true, ampRedirect: true },
  ];
  for (const [flag, trigger] of FLAGS) {
    if (trigger.test(source)) {
      readings = readings.flatMap((reading) => [reading, { ...reading, [flag]: false }]);
    }
  }
  return readings;
}

/** Two words with only blanks between them: a command line, never one test or arithmetic. */
const ADJACENT_WORDS = /(?:^|\s)[\w$"'][^\s=<>!&|+*/%()-]*[ \t]+[\w$"'/]/;

const isExpression = (body: string): boolean =>
  !/[;\n]/.test(body) && !ADJACENT_WORDS.test(body.trim());

/** `[[` and `((` open a test or arithmetic only where a command starts, which includes right after
 *  these words. */
const COMMAND_OPENERS = new Set(['!', '{', 'if', 'then', 'else', 'elif', 'do', 'while', 'until']);

const emptyCommand = (): ShellCommand => ({ words: [], redirects: [], stdin: [] });

const ANSI_C_ESCAPES: Record<string, string> = {
  a: '\x07',
  b: '\b',
  e: '\x1b',
  E: '\x1b',
  f: '\f',
  n: '\n',
  r: '\r',
  t: '\t',
  v: '\v',
};

/** Backslash escapes as `$'...'`, `echo -e` and `printf` read them. */
export function unescapeAnsiC(text: string): string {
  return text.replace(
    /\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|[0-7]{1,3}|[\s\S])/g,
    (_all, code: string) => {
      if (/^[xu]./.test(code)) {
        return String.fromCharCode(Number.parseInt(code.slice(1), 16));
      }
      if (/^[0-7]/.test(code)) {
        return String.fromCharCode(Number.parseInt(code, 8));
      }
      return ANSI_C_ESCAPES[code] ?? (`\\'"?`.includes(code) ? code : `\\${code}`);
    },
  );
}

/** The index of the first `char` from `from` that no backslash escapes; -1 if none. */
function unescapedAt(text: string, from: number, char: string): number {
  for (let at = from; at < text.length; at += 1) {
    if (text[at] === '\\') {
      at += 1;
    } else if (text[at] === char) {
      return at;
    }
  }
  return -1;
}

/** The index of the last character of the quoted string or comment starting at `at`, `at` itself
 *  when none starts there, or the length of `text` when it never ends. */
function skipOpaque(text: string, at: number, reading: ShellReading): number {
  const char = text[at];
  if (char === '\\') {
    return at + 1;
  }
  if (reading.ansiC && char === '$' && text[at + 1] === "'") {
    const end = unescapedAt(text, at + 2, "'");
    return end === -1 ? text.length : end;
  }
  if (char === "'") {
    const end = text.indexOf("'", at + 1);
    return end === -1 ? text.length : end;
  }
  if (char === '"') {
    const end = unescapedAt(text, at + 1, '"');
    return end === -1 ? text.length : end;
  }
  if (char === '#' && /^$|[\s;&|(]/.test(text[at - 1] ?? '')) {
    const end = text.indexOf('\n', at);
    return end === -1 ? text.length : end - 1;
  }
  return at;
}

const CASE_HEADER = /^case[ \t]+[^\n;]*?[ \t]in(?![\w])/;

/** The index of the `)` closing the `(` before `from`, skipping quoted text; -1 if none. A `case`
 *  pattern's own `)` closes nothing, up to its `esac`. */
function closing(text: string, from: number, reading: ShellReading): number {
  let open = 1;
  let cases = 0;
  for (let at = from; at < text.length; at += 1) {
    const skipped = skipOpaque(text, at, reading);
    const starts = /^$|[\s;&|()]/.test(text[at - 1] ?? '');
    if (skipped !== at) {
      at = skipped;
    } else if (starts && text[at] === 'c' && CASE_HEADER.test(text.slice(at))) {
      cases += 1;
    } else if (starts && cases > 0 && /^esac(?!\w)/.test(text.slice(at, at + 5))) {
      cases -= 1;
    } else if (text[at] === '(') {
      open += 1;
    } else if (text[at] === ')' && !(open === 1 && cases > 0)) {
      open -= 1;
      if (open === 0) {
        return at;
      }
    }
  }
  return -1;
}

/** The index of the `]]` ending a bash test opened before `from`; -1 if none. */
function closingTest(text: string, from: number, reading: ShellReading): number {
  for (let at = from; at < text.length; at += 1) {
    const skipped = skipOpaque(text, at, reading);
    if (skipped !== at) {
      at = skipped;
    } else if (text[at] === ']' && text[at + 1] === ']') {
      return at;
    }
  }
  return -1;
}

/** The index of the backtick closing the one at `at`; past the end of `text` if none. */
function closingBacktick(text: string, at: number): number {
  const end = unescapedAt(text, at + 1, '`');
  return end === -1 ? text.length : end;
}

const backtickScript = (text: string, at: number, end: number): string =>
  text.slice(at + 1, end).replace(/\\([`\\$])/g, '$1');

/** Splits shell text into its simple commands under one `reading`. It reads, never expands: enough
 *  to see which programs a script names and where it redirects, not a shell implementation. `case`
 *  patterns are left out; of an arithmetic expression, a bash test and an unquoted heredoc body
 *  only the substitutions are commands. */
export function scanShell(source: string, maxDepth: number, reading: ShellReading): ShellScan {
  const commands: ShellCommand[] = [];
  let complete = true;

  const walk = (text: string, depth: number): void => {
    if (depth > maxDepth) {
      complete = false;
      return;
    }
    let command = emptyCommand();
    let word = '';
    let inWord = false;
    let quoted = false;
    let dynamic = false;
    let produces: string | undefined;
    let redirect: string | null = null;
    let heredocs: Array<{
      delimiter: string;
      stripTabs: boolean;
      expands: boolean;
      owner: ShellCommand;
    }> = [];
    let casePatterns = 0;
    let caseDepth = 0;
    let comparisonEnd = -1;
    let redirectCompares = false;

    const atCommandStart = (): boolean =>
      !inWord &&
      command.words
        .slice(command.words[0]?.text === 'function' ? 2 : 0)
        .every((done) => COMMAND_OPENERS.has(done.text));

    /** `$(...)` opening at `at`: runs what is inside and returns the index of its `)`. `$((...))`
     *  is arithmetic only when the two parentheses close together; otherwise it is a command
     *  substitution holding a subshell. */
    const dollarParen = (body: string, at: number): number => {
      const end = closing(body, at + 2, reading);
      complete = complete && end !== -1;
      const stop = end === -1 ? body.length : end;
      const arithmetic = body[at + 2] === '(' && closing(body, at + 3, reading) === stop - 1;
      if (arithmetic) {
        substitutions(body.slice(at + 3, stop - 1), true);
      } else {
        walk(body.slice(at + 2, stop), depth + 1);
      }
      return stop;
    };

    /** Walks the command substitutions of text that is not itself commands: a heredoc body, where
     *  quotes are literal, or a test or arithmetic, where single quotes stop expansion. Returns
     *  the text as the shell passes it on: escapes removed, each substitution left as `$_`. */
    const substitutions = (body: string, singleQuotes: boolean): string => {
      let doubled = false;
      let passed = '';
      for (let at = 0; at < body.length; at += 1) {
        const char = body[at] as string;
        if (char === '\\') {
          const next = body[at + 1] ?? '';
          passed += '$`\\'.includes(next) && next !== '' ? next : next === '\n' ? '' : char + next;
          at += 1;
        } else if (singleQuotes && char === '"') {
          doubled = !doubled;
        } else if (singleQuotes && char === "'" && !doubled) {
          const end = body.indexOf("'", at + 1);
          at = end === -1 ? body.length : end;
        } else if (char === '`') {
          const end = closingBacktick(body, at);
          complete = complete && end < body.length;
          walk(backtickScript(body, at, end), depth + 1);
          passed += '$_';
          at = end;
        } else if (char === '$' && body[at + 1] === '(') {
          at = dollarParen(body, at);
          passed += '$_';
        } else {
          passed += char;
        }
      }
      return passed;
    };

    const endWord = (): void => {
      if (!inWord) {
        return;
      }
      const done: ShellWord = { text: word, dynamic };
      if (produces !== undefined) {
        done.produces = produces;
      }
      const first = command.words[0]?.text;
      if (redirect === '<<' || redirect === '<<-') {
        const stripTabs = redirect === '<<-';
        heredocs.push({ delimiter: word, stripTabs, expands: !quoted, owner: command });
      } else if (redirect === '<<<') {
        command.stdin.push(word);
      } else if (redirect !== null) {
        const compared: ShellRedirect = { op: redirect, target: done };
        if (redirectCompares) {
          compared.compares = true;
        }
        command.redirects.push(compared);
      } else if (!quoted && word === 'esac' && command.words.length === 0 && caseDepth > 0) {
        caseDepth -= 1;
        casePatterns = 0;
      } else {
        command.words.push(done);
        if (!quoted && word === 'in' && first === 'case' && command.words.length === 3) {
          caseDepth += 1;
          casePatterns = 1;
          commands.push(command);
          command = emptyCommand();
        }
      }
      redirect = null;
      word = '';
      inWord = false;
      quoted = false;
      dynamic = false;
      produces = undefined;
    };

    const endCommand = (piped = false): void => {
      endWord();
      redirect = null;
      const done = command;
      const ran = done.words.length > 0 || done.redirects.length > 0;
      if (ran) {
        commands.push(done);
      }
      command = emptyCommand();
      if (piped && ran) {
        command.pipedFrom = done;
      } else if (!ran && done.pipedFrom !== undefined) {
        command.pipedFrom = done.pipedFrom;
      }
    };

    /** Reads `$...` or a backtick at `at`, scanning any command inside, and returns the index of
     *  its last character. */
    const expansion = (at: number): number => {
      inWord = true;
      if (text[at] === '`') {
        const end = closingBacktick(text, at);
        if (end >= text.length) {
          complete = false;
        }
        dynamic = true;
        walk(backtickScript(text, at, end), depth + 1);
        word += '`...`';
        return Math.min(end, text.length - 1);
      }
      const next = text[at + 1] ?? '';
      if (next === '(') {
        dynamic = true;
        word += '$(...)';
        return dollarParen(text, at);
      }
      if (/[A-Za-z0-9_{?#@*!$-]/.test(next)) {
        dynamic = true;
      }
      word += '$';
      return at;
    };

    for (let i = 0; i < text.length; i += 1) {
      const char = text[i] as string;
      const next = text[i + 1] ?? '';
      if (casePatterns > 0 && !inWord) {
        if (/\s/.test(char)) {
          continue;
        }
        if (text.startsWith('esac', i) && !/[A-Za-z0-9_]/.test(text[i + 4] ?? '')) {
          casePatterns = 0;
        } else {
          const end = closing(text, char === '(' ? i + 1 : i, reading);
          if (end === -1) {
            complete = false;
            return;
          }
          substitutions(text.slice(i, end), true);
          casePatterns = 0;
          i = end;
          continue;
        }
      }
      if (char === '\\') {
        if (next !== '\n') {
          word += next;
          inWord = true;
          quoted = true;
        }
        i += 1;
      } else if (reading.ansiC && char === '$' && next === "'") {
        const end = unescapedAt(text, i + 2, "'");
        complete = complete && end !== -1;
        const stop = end === -1 ? text.length : end;
        word += unescapeAnsiC(text.slice(i + 2, stop));
        inWord = true;
        quoted = true;
        i = stop;
      } else if (reading.ansiC && char === '$' && next === '"') {
        // `$"..."` is the string itself.
      } else if (char === "'") {
        const end = text.indexOf("'", i + 1);
        if (end === -1) {
          complete = false;
        }
        word += text.slice(i + 1, end === -1 ? text.length : end);
        inWord = true;
        quoted = true;
        i = end === -1 ? text.length : end;
      } else if (char === '"') {
        inWord = true;
        quoted = true;
        let at = i + 1;
        for (; at < text.length && text[at] !== '"'; at += 1) {
          if (text[at] === '\\' && '"\\$`\n'.includes(text[at + 1] ?? ' ')) {
            word += text[at + 1] === '\n' ? '' : text[at + 1];
            at += 1;
          } else if (text[at] === '$' || text[at] === '`') {
            at = expansion(at);
          } else {
            word += text[at];
          }
        }
        if (at >= text.length) {
          complete = false;
        }
        i = at;
      } else if (char === '$' || char === '`') {
        i = expansion(i);
      } else if (char === '#' && !inWord) {
        while (i + 1 < text.length && text[i + 1] !== '\n') {
          i += 1;
        }
      } else if (char === ' ' || char === '\t') {
        endWord();
      } else if (char === '\n') {
        endCommand();
        for (const doc of heredocs) {
          const body: string[] = [];
          let closed = false;
          while (i + 1 < text.length && !closed) {
            const newline = text.indexOf('\n', i + 1);
            const end = newline === -1 ? text.length : newline;
            const raw = text.slice(i + 1, end);
            const line = doc.stripTabs ? raw.replace(/^\t+/, '') : raw;
            closed = line === doc.delimiter;
            if (!closed) {
              body.push(line);
            }
            i = end;
          }
          const written = body.join('\n');
          doc.owner.stdin.push(doc.expands ? substitutions(written, false) : written);
          complete = complete && closed;
        }
        heredocs = [];
      } else if (char === '[' && next === '[' && atCommandStart()) {
        const end = closingTest(text, i + 2, reading);
        if (reading.doubleBracket) {
          if (end === -1) {
            complete = false;
            return;
          }
          substitutions(text.slice(i + 2, end), true);
          i = end + 1;
        } else {
          comparisonEnd = end !== -1 && isExpression(text.slice(i + 2, end)) ? end : comparisonEnd;
          word += char;
          inWord = true;
        }
      } else if (char === '(' && next === '(' && atCommandStart()) {
        const end = closing(text, i + 1, reading);
        const arithmetic = end !== -1 && closing(text, i + 2, reading) === end - 1;
        if (reading.doubleParen && arithmetic) {
          substitutions(text.slice(i + 2, end - 1), true);
          i = end;
        } else {
          comparisonEnd =
            arithmetic && isExpression(text.slice(i + 2, end - 1)) ? end : comparisonEnd;
          complete = complete && end !== -1;
          endCommand();
        }
      } else if (
        char === '>' ||
        char === '<' ||
        (reading.ampRedirect && char === '&' && next === '>')
      ) {
        if ((char === '>' || char === '<') && next === '(') {
          const end = closing(text, i + 2, reading);
          if (end === -1) {
            complete = false;
          }
          const inner = text.slice(i + 2, end === -1 ? text.length : end);
          walk(inner, depth + 1);
          word += `${char}(...)`;
          inWord = true;
          dynamic = true;
          produces = char === '<' ? inner : undefined;
          i = end === -1 ? text.length : end;
          continue;
        }
        if (inWord && /^\d+$/.test(word) && !quoted) {
          word = '';
          inWord = false;
        } else {
          endWord();
        }
        const operator = /^(?:&>>|&>|<<<|<<-|<<|<>|>>|>\||>&|<&|>|<)/.exec(text.slice(i));
        redirect = operator?.[0] ?? char;
        redirectCompares = i < comparisonEnd;
        i += redirect.length - 1;
      } else if (';&|()'.includes(char)) {
        const pipe = char === '|' && next !== '|' && text[i - 1] !== '|';
        endCommand(pipe);
        if (pipe && next === '&') {
          i += 1;
        }
        if (char === ';' && (next === ';' || next === '&') && caseDepth > 0) {
          casePatterns = 1;
          i += text[i + 2] === '&' ? 2 : 1;
        }
      } else {
        word += char;
        inWord = true;
      }
    }
    endCommand();
    if (heredocs.length > 0) {
      complete = false;
    }
  };

  walk(source, 0);
  return { commands, complete };
}
