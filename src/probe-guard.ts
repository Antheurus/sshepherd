import { type GuardReport, judgeScript } from './known-writes.ts';

export type { GuardReport };

/** What a probe or a lint rule makes of shell text, by the same table a `mutating = false` exec
 *  definition is held to (`known-writes.ts`). */
export const guardShell = (source: string): GuardReport => judgeScript(source);
