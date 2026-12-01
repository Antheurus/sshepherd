import { expect } from 'bun:test';
import type { EnvelopeWarning } from '../types.ts';

export interface Verdict {
  code: string;
  runs: number;
  warnings?: EnvelopeWarning[];
}

/** The def ran once, `ok`, carrying the read-only warning whose message names `reason`. */
export function expectWarned(outcome: Verdict, reason = ''): void {
  const warning = outcome.warnings?.[0];
  expect({ code: outcome.code, runs: outcome.runs, warning: warning?.code }).toEqual({
    code: 'OK',
    runs: 1,
    warning: 'EXEC_READONLY_UNVERIFIED',
  });
  expect(warning?.message).toContain('sshepherd cannot confirm it only reads');
  expect(warning?.message).toContain(reason);
}

export function expectVerdict(outcome: Verdict, warns: boolean): void {
  if (warns) {
    expectWarned(outcome);
    return;
  }
  expect({ code: outcome.code, runs: outcome.runs }).toEqual({ code: 'VALIDATION_ERROR', runs: 0 });
}
