/** One word of a simple command, quotes and backslashes removed. `dynamic` marks a word the shell
 *  fills at run time (`$x`, `$(...)`, backticks), whose text is only partly known here. */
export interface ShellWord {
  text: string;
  dynamic: boolean;
}

export interface ShellRedirect {
  op: string;
  target: ShellWord;
}

export interface ShellCommand {
  words: ShellWord[];
  redirects: ShellRedirect[];
  /** Heredoc bodies and here-strings: what the command reads on stdin. */
  stdin: string[];
}

export interface ShellScan {
  /** Every simple command, those inside `$(...)`, backticks and subshells included. */
  commands: ShellCommand[];
  /** False when a quote or substitution never closes, or nesting passes `maxDepth`: the list is
   *  then not the whole script. */
  complete: boolean;
}

/** `[[` and `((` open a test or arithmetic only where a command starts, which includes right after
 *  these words. */
const COMMAND_OPENERS = new Set(['!', '{', 'if', 'then', 'else', 'elif', 'do', 'while', 'until']);

const emptyCommand = (): ShellCommand => ({ words: [], redirects: [], stdin: [] });

/** The index of the `)` closing the `(` before `from`, skipping quoted text; -1 if none. */
function closing(text: string, from: number): number {
  let open = 1;
  for (let at = from; at < text.length; at += 1) {
    const char = text[at];
    if (char === '\\') {
      at += 1;
    } else if (char === "'" || char === '"') {
      let end = at + 1;
      while (end < text.length && text[end] !== char) {
        end += char === '"' && text[end] === '\\' ? 2 : 1;
      }
      at = end;
    } else if (char === '(') {
      open += 1;
    } else if (char === ')') {
      open -= 1;
      if (open === 0) {
        return at;
      }
    }
  }
  return -1;
}

/** The index of the backtick closing the one at `at`; past the end of `text` if none. */
function closingBacktick(text: string, at: number): number {
  let end = at + 1;
  while (end < text.length && text[end] !== '`') {
    end += text[end] === '\\' ? 2 : 1;
  }
  return end;
}

const backtickScript = (text: string, at: number, end: number): string =>
  text.slice(at + 1, end).replace(/\\([`\\$])/g, '$1');

/** Splits POSIX shell text into its simple commands. It reads, never expands: enough to see which
 *  programs a script names and where it redirects, not a shell implementation. `case` patterns are
 *  left out; of `[[...]]`, `((...))` and an unquoted heredoc body only the substitutions are
 *  commands. */
export function scanShell(source: string, maxDepth: number): ShellScan {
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
    let redirect: string | null = null;
    let heredocs: Array<{
      delimiter: string;
      stripTabs: boolean;
      expands: boolean;
      owner: ShellCommand;
    }> = [];
    let casePatterns = 0;
    let caseDepth = 0;

    const atCommandStart = (): boolean =>
      !inWord &&
      command.words
        .slice(command.words[0]?.text === 'function' ? 2 : 0)
        .every((done) => COMMAND_OPENERS.has(done.text));

    /** Walks only the command substitutions of text that is not itself commands: a heredoc body,
     *  where quotes are literal, or a test or arithmetic, where single quotes stop expansion. */
    const substitutions = (body: string, singleQuotes: boolean): void => {
      let doubled = false;
      for (let at = 0; at < body.length; at += 1) {
        const char = body[at];
        if (char === '\\') {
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
          at = end;
        } else if (char === '$' && body[at + 1] === '(' && body[at + 2] !== '(') {
          const end = closing(body, at + 2);
          complete = complete && end !== -1;
          const stop = end === -1 ? body.length : end;
          walk(body.slice(at + 2, stop), depth + 1);
          at = stop;
        }
      }
    };

    const endWord = (): void => {
      if (!inWord) {
        return;
      }
      const done: ShellWord = { text: word, dynamic };
      const first = command.words[0]?.text;
      if (redirect === '<<' || redirect === '<<-') {
        const stripTabs = redirect === '<<-';
        heredocs.push({ delimiter: word, stripTabs, expands: !quoted, owner: command });
      } else if (redirect === '<<<') {
        command.stdin.push(word);
      } else if (redirect !== null) {
        command.redirects.push({ op: redirect, target: done });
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
    };

    const endCommand = (): void => {
      endWord();
      redirect = null;
      if (command.words.length > 0 || command.redirects.length > 0) {
        commands.push(command);
      }
      command = emptyCommand();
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
        const end = closing(text, at + 2);
        if (end === -1) {
          complete = false;
        }
        const stop = end === -1 ? text.length : end;
        dynamic = true;
        if (text[at + 2] !== '(') {
          walk(text.slice(at + 2, stop), depth + 1);
        } else {
          substitutions(text.slice(at + 2, stop), true);
        }
        word += '$(...)';
        return stop;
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
          const end = closing(text, char === '(' ? i + 1 : i);
          if (end === -1) {
            complete = false;
            return;
          }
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
          doc.owner.stdin.push(body.join('\n'));
          if (doc.expands) {
            substitutions(body.join('\n'), false);
          }
          complete = complete && closed;
        }
        heredocs = [];
      } else if (char === '[' && next === '[' && atCommandStart()) {
        const end = text.indexOf(']]', i + 2);
        if (end === -1) {
          complete = false;
          return;
        }
        substitutions(text.slice(i + 2, end), true);
        i = end + 1;
      } else if (char === '(' && next === '(' && atCommandStart()) {
        const end = closing(text, i + 1);
        if (end === -1) {
          complete = false;
          return;
        }
        substitutions(text.slice(i + 1, end), true);
        i = end;
      } else if (char === '>' || char === '<' || (char === '&' && next === '>')) {
        if ((char === '>' || char === '<') && next === '(') {
          const end = closing(text, i + 2);
          if (end === -1) {
            complete = false;
          }
          walk(text.slice(i + 2, end === -1 ? text.length : end), depth + 1);
          word += `${char}(...)`;
          inWord = true;
          dynamic = true;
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
        i += redirect.length - 1;
      } else if (';&|()'.includes(char)) {
        endCommand();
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
