import { STDERR_TAIL_MAX_BYTES, STDERR_TAIL_MAX_LINES } from './limits.ts';

const MASK_TOKEN = /\*\*\*(?:[A-Z]+\*\*\*)?/g;

/** The one tail of a failed command's stderr (`error.stderr_tail` and `data.tail_stderr`). Takes
 *  text that is ALREADY scrubbed, so a cut can never split a `KEY=value` pair into an unrecognised
 *  one. It cuts at a line boundary; a single line over the limit is cut inside, never through a
 *  `***` mask or a multi-byte character, and drops the partial word the cut leaves. */
export function stderrTail(scrubbedStderr: string): string {
  const lines = scrubbedStderr.trimEnd().split('\n').slice(-STDERR_TAIL_MAX_LINES);
  while (lines.length > 1 && Buffer.byteLength(lines.join('\n')) > STDERR_TAIL_MAX_BYTES) {
    lines.shift();
  }
  const line = lines.join('\n');
  const bytes = Buffer.from(line, 'utf8');
  if (bytes.length <= STDERR_TAIL_MAX_BYTES) {
    return line;
  }
  let start = bytes.length - STDERR_TAIL_MAX_BYTES;
  while (((bytes[start] ?? 0) & 0xc0) === 0x80) {
    start += 1;
  }
  let at = bytes.subarray(0, start).toString('utf8').length;
  for (const mask of line.matchAll(MASK_TOKEN)) {
    const end = mask.index + mask[0].length;
    if (mask.index < at && at < end) {
      at = end;
    }
  }
  const cut = line.slice(at);
  return /\s/.test(line.charAt(at - 1)) ? cut : cut.replace(/^(?!\*\*\*)\S*\s/, '');
}
