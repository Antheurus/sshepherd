/** Where each `key = value` of a TOML document sits, so one value can be rewritten while comments
 *  and layout stay. Reads only the shapes recipe files use; the caller re-parses what it writes. */
export interface TomlEntry {
  /** The header the key sits under: '' before any header, else the text inside the brackets. */
  table: string;
  /** Which `[[...]]` table of that name this is, from 0; 0 for any other table. */
  index: number;
  key: string;
  keyStart: number;
  valueStart: number;
  valueEnd: number;
}

const QUOTES = ['"""', "'''", '"', "'"];

function skipString(text: string, from: number): number {
  const quote = QUOTES.find((candidate) => text.startsWith(candidate, from)) as string;
  let at = from + quote.length;
  while (at < text.length) {
    if (quote.startsWith('"') && text[at] === '\\') {
      at += 2;
      continue;
    }
    if (text.startsWith(quote, at)) {
      let end = at + quote.length;
      // `""""` closes a multi-line string that ends in a quote.
      while (quote.length === 3 && text[end] === quote[0]) {
        end += 1;
      }
      return end;
    }
    at += 1;
  }
  return text.length;
}

function lineEnd(text: string, from: number): number {
  const newline = text.indexOf('\n', from);
  return newline < 0 ? text.length : newline;
}

function valueEnd(text: string, from: number): number {
  let at = from;
  let depth = 0;
  let end = from;
  while (at < text.length) {
    const char = text[at] as string;
    if (char === '"' || char === "'") {
      at = skipString(text, at);
      end = at;
      continue;
    }
    if (char === '#') {
      if (depth === 0) {
        break;
      }
      at = lineEnd(text, at);
      continue;
    }
    if (char === '\n' && depth === 0) {
      break;
    }
    if (char === '[' || char === '{') {
      depth += 1;
    } else if (char === ']' || char === '}') {
      depth -= 1;
    }
    at += 1;
    if (!/\s/.test(char)) {
      end = at;
    }
  }
  return end;
}

export function tomlEntries(text: string): TomlEntry[] {
  const entries: TomlEntry[] = [];
  const seen = new Map<string, number>();
  let table = '';
  let index = 0;
  let at = 0;
  while (at < text.length) {
    const rest = text.slice(at, lineEnd(text, at));
    const indent = rest.length - rest.trimStart().length;
    const line = rest.trimStart();
    const header = /^(\[\[?)\s*([^\]]+?)\s*\]\]?/.exec(line);
    if (header !== null) {
      table = header[2] as string;
      index = header[1] === '[[' ? (seen.get(table) ?? -1) + 1 : 0;
      seen.set(table, index);
      at = lineEnd(text, at) + 1;
      continue;
    }
    const pair = /^([A-Za-z0-9_-]+)[ \t]*=[ \t]*/.exec(line);
    if (pair === null) {
      at = lineEnd(text, at) + 1;
      continue;
    }
    const keyStart = at + indent;
    const valueStart = keyStart + pair[0].length;
    const end = valueEnd(text, valueStart);
    entries.push({ table, index, key: pair[1] as string, keyStart, valueStart, valueEnd: end });
    at = lineEnd(text, end) + 1;
  }
  return entries;
}

export interface TomlEdit {
  start: number;
  end: number;
  text: string;
}

export function applyTomlEdits(text: string, edits: TomlEdit[]): string {
  return [...edits]
    .sort((a, b) => b.start - a.start || b.end - a.end)
    .reduce((out, edit) => out.slice(0, edit.start) + edit.text + out.slice(edit.end), text);
}
