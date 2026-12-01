import {
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmdirSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import {
  RECIPE_RUNS_KEEP,
  RUN_STATE_LONG_STEM_KEPT_CHARS,
  RUN_STATE_MAX_STEM_CHARS,
  RUNS_STATE_LOCK_POLL_MS,
  RUNS_STATE_LOCK_STALE_MS,
  RUNS_STATE_LOCK_WAIT_MS,
} from './limits.ts';
import { didYouMean } from './suggest.ts';
import { OpError } from './types.ts';

/** The one owner of deploy run state on this machine: `runs/<recipe>.json` beside the audit log
 *  (`SSHEPHERD_STATE_DIR`), holding each run's per-step status (`history`) and the image every
 *  `snapshot-tag` step tagged (`runs`), the newest last, `RECIPE_RUNS_KEEP` of each kept. */

/** Prefix of the line the run script prints around a step: `<marker> <index> <begin|ok|fail> <ms>`. */
export const STEP_STATUS_MARKER = '__SSHEPHERD_STEP__';

export interface SnapshotRecord {
  run_id: string;
  alias: string;
  step: string;
  /** The step's `image`: a reference (`repo:tag`) or a compose service name. */
  image: string;
  /** The reference the image was running as; absent on records written before rollback used it. */
  ref?: string;
  image_id: string;
  tag: string;
  at: string;
}

export type StepStatus = 'ok' | 'failed' | 'skipped' | 'not_run' | 'running' | 'unknown';

export interface RunStep {
  name: string;
  kind: string;
  status: StepStatus;
  /** sha256 of the step's definition: a step edited since it last succeeded is not "ok" any more. */
  def: string;
  /** A `snapshot-tag` step's `image`, so `deploy wait` can record the snapshot without the recipe. */
  image?: string;
  /** This attempt did not execute the step (`--from-step`). */
  skip?: true;
}

export interface RunEntry {
  run_id: string;
  alias: string;
  at: string;
  status: 'running' | 'ok' | 'failed' | 'unknown';
  /** Set for a `--detach` run: the attempt whose log and exit marker the host holds. */
  detached?: { attempt: string };
  steps: RunStep[];
}

interface RunsFile {
  recipe: string;
  runs: SnapshotRecord[];
  history: RunEntry[];
}

export interface StepReport {
  index: number;
  name: string;
  kind: string;
  status: StepStatus;
  duration_ms: number | null;
}

function runsDir(): string {
  const dir = process.env.SSHEPHERD_STATE_DIR;
  const root = dir && dir.length > 0 ? dir : join(homedir(), '.local', 'state', 'sshepherd');
  return join(root, 'runs');
}

/** The state file of one exact recipe name: every character outside `[a-z0-9._-]` is written as
 *  `%XX` of its UTF-8 bytes, uppercase included, so two names never share a file even on a
 *  case-insensitive disk. A name too long for a file name keeps its start and the name's sha256. */
export function recipeRunsPath(recipe: string): string {
  const encoded = recipe.replace(/[^a-z0-9._-]/gu, (char) =>
    [...Buffer.from(char, 'utf8')]
      .map((byte) => `%${byte.toString(16).toUpperCase().padStart(2, '0')}`)
      .join(''),
  );
  const stem =
    encoded.length <= RUN_STATE_MAX_STEM_CHARS
      ? encoded
      : `${encoded.slice(0, RUN_STATE_LONG_STEM_KEPT_CHARS)}~${new Bun.CryptoHasher('sha256').update(recipe).digest('hex')}`;
  return join(runsDir(), `${stem}.json`);
}

/** A state file that is there but cannot be read is never an empty history: the next write would
 *  drop it, and a rollback would take another route. The reason never quotes the file. */
function corruptState(recipe: string, path: string, reason: string): OpError {
  return new OpError(
    'RUN_STATE_CORRUPT',
    `the run state of recipe '${recipe}' cannot be read (${reason}); it was left as it is`,
    {
      hint: `Restore ${path} from a copy, or move it aside (mv it to the same name plus .corrupt) to start that recipe's history over; its earlier runs and snapshot records are then out of reach.`,
    },
  );
}

/** Nothing there yet: no such file, or no state directory to hold one. */
function isAbsent(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException).code;
  return code === 'ENOENT' || code === 'ENOTDIR';
}

function readFileAt(path: string, recipe: string): RunsFile {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (err) {
    if (isAbsent(err)) {
      return { recipe, runs: [], history: [] };
    }
    throw corruptState(recipe, path, (err as NodeJS.ErrnoException).code ?? 'unreadable');
  }
  let parsed: Partial<RunsFile> | null;
  try {
    parsed = JSON.parse(text) as Partial<RunsFile> | null;
  } catch {
    throw corruptState(recipe, path, 'not valid JSON');
  }
  const { runs, history } = parsed ?? {};
  const lists = [runs, history].filter((list) => list !== undefined);
  if (lists.length === 0 || !lists.every((list) => Array.isArray(list))) {
    throw corruptState(recipe, path, 'not valid JSON run state');
  }
  return {
    recipe: typeof parsed?.recipe === 'string' ? parsed.recipe : recipe,
    runs: runs ?? [],
    history: history ?? [],
  };
}

/** The state of exactly this recipe: a file naming another one is never read as its history. */
function readOwnFile(path: string, recipe: string): RunsFile {
  const file = readFileAt(path, recipe);
  if (file.recipe !== recipe) {
    throw corruptState(recipe, path, 'it holds the runs of another recipe');
  }
  return file;
}

function readRunsFile(recipe: string): RunsFile {
  return readOwnFile(recipeRunsPath(recipe), recipe);
}

/** Refuses with `RUN_STATE_CORRUPT` before a run that could not be recorded afterwards. */
export function assertRunStateReadable(recipe: string): void {
  readRunsFile(recipe);
}

/** Two runs of one recipe (on two aliases) can end together; a `mkdir` lock keeps the second
 *  read-modify-write from dropping the first one's entry. */
function withStateLock<T>(path: string, work: () => T): T {
  const lock = `${path}.lock`;
  const deadline = Date.now() + RUNS_STATE_LOCK_WAIT_MS;
  let held = false;
  while (!held && Date.now() < deadline) {
    try {
      mkdirSync(lock);
      held = true;
    } catch {
      try {
        if (Date.now() - statSync(lock).mtimeMs > RUNS_STATE_LOCK_STALE_MS) {
          rmdirSync(lock);
          continue;
        }
      } catch {
        continue;
      }
      Bun.sleepSync(RUNS_STATE_LOCK_POLL_MS);
    }
  }
  try {
    return work();
  } finally {
    if (held) {
      rmdirSync(lock);
    }
  }
}

function updateRunsFile(
  recipe: string,
  change: (file: RunsFile) => void,
  path: string = recipeRunsPath(recipe),
): void {
  mkdirSync(runsDir(), { recursive: true, mode: 0o700 });
  withStateLock(path, () => {
    const file = readOwnFile(path, recipe);
    change(file);
    const temp = `${path}.${process.pid}.tmp`;
    writeFileSync(
      temp,
      `${JSON.stringify(
        {
          recipe,
          runs: file.runs.slice(-RECIPE_RUNS_KEEP),
          history: file.history.slice(-RECIPE_RUNS_KEEP),
        },
        null,
        2,
      )}\n`,
      { mode: 0o600 },
    );
    renameSync(temp, path);
  });
}

/** Writes a run's entry (replacing the one with its `run_id`, as the newest) and its snapshots
 *  (replacing the same run and step, so reading a detached run twice records them once). */
export function saveRun(recipe: string, entry: RunEntry | null, snapshots: SnapshotRecord[]): void {
  if (entry === null && snapshots.length === 0) {
    return;
  }
  updateRunsFile(recipe, (file) => {
    if (entry !== null) {
      file.history = [...file.history.filter((run) => run.run_id !== entry.run_id), entry];
    }
    for (const snapshot of snapshots) {
      const at = file.runs.findIndex(
        (record) => record.run_id === snapshot.run_id && record.step === snapshot.step,
      );
      if (at >= 0) {
        file.runs[at] = { ...snapshot, at: file.runs[at]?.at ?? snapshot.at };
      } else {
        file.runs.push(snapshot);
      }
    }
  });
}

function runsFileNames(): string[] {
  try {
    return readdirSync(runsDir()).filter((name) => name.endsWith('.json'));
  } catch (err) {
    if (isAbsent(err)) {
      return [];
    }
    throw corruptState('*', runsDir(), (err as NodeJS.ErrnoException).code ?? 'unreadable');
  }
}

function readNamed(name: string): RunsFile {
  return readFileAt(join(runsDir(), name), name.slice(0, -'.json'.length));
}

/** How many runs of a recipe this machine has recorded (at most `RECIPE_RUNS_KEEP`) and when the
 *  newest started; `0`/`null` for a recipe never run here. */
export function runSummary(recipe: string): { run_count: number; last_run: string | null } {
  const { history } = readRunsFile(recipe);
  const times = history.map((run) => run.at).filter((at) => !Number.isNaN(Date.parse(at)));
  times.sort((a, b) => Date.parse(a) - Date.parse(b));
  return { run_count: history.length, last_run: times[times.length - 1] ?? null };
}

export interface PrunedRecords {
  recipe: string;
  history_dropped: number;
  snapshots_dropped: number;
}

/** Run state files holding more than `RECIPE_RUNS_KEEP` entries of either kind; `apply` trims
 *  them to the newest ones. Every file is read before any is trimmed. */
export function pruneRunRecords(apply: boolean): PrunedRecords[] {
  const pruned: PrunedRecords[] = [];
  for (const [name, file] of runsFileNames().map((name) => [name, readNamed(name)] as const)) {
    const history = Math.max(0, file.history.length - RECIPE_RUNS_KEEP);
    const snapshots = Math.max(0, file.runs.length - RECIPE_RUNS_KEEP);
    if (history === 0 && snapshots === 0) {
      continue;
    }
    if (apply) {
      updateRunsFile(file.recipe, () => {}, join(runsDir(), name));
    }
    pruned.push({ recipe: file.recipe, history_dropped: history, snapshots_dropped: snapshots });
  }
  return pruned;
}

/** The run with this id, whichever recipe ran it; refused when no state names it. An unreadable
 *  file fails the search only when no readable one holds the id. */
export function findRun(runId: string): { recipe: string; entry: RunEntry } {
  const known: string[] = [];
  let unreadable: unknown;
  for (const name of runsFileNames()) {
    let file: RunsFile;
    try {
      file = readNamed(name);
    } catch (err) {
      unreadable ??= err;
      continue;
    }
    for (const entry of file.history) {
      if (entry.run_id === runId) {
        return { recipe: file.recipe, entry };
      }
      known.push(entry.run_id);
    }
  }
  throw unreadable ?? unknownRun(runId, known);
}

function unknownRun(runId: string, known: string[]): OpError {
  return new OpError('VALIDATION_ERROR', `unknown run id '${runId}'; nothing ran`, {
    hint: `Pass the run_id deploy run returned. Run state is kept on the machine that started the run, the last ${RECIPE_RUNS_KEEP} runs per recipe.`,
    did_you_mean: didYouMean(runId, known),
  });
}

/** The snapshots a rollback restores: those of `runId`, or of the newest run on this alias that
 *  recorded any. Empty when the alias has none and no run is named. */
export function rollbackSnapshots(
  recipe: string,
  alias: string,
  runId: string | null,
): SnapshotRecord[] {
  const file = readRunsFile(recipe);
  const history = file.history.filter((run) => run.alias === alias);
  const records = file.runs.filter((record) => record.alias === alias);
  const target =
    runId === null ? history[history.length - 1] : history.find((run) => run.run_id === runId);
  if (
    target?.status === 'running' &&
    target.detached !== undefined &&
    target.steps.some((step) => step.kind === 'snapshot-tag' && step.skip === undefined)
  ) {
    throw new OpError(
      'VALIDATION_ERROR',
      `run '${target.run_id}' was detached and its result has not been read, so its snapshot is not recorded yet; nothing ran`,
      { hint: `Run sshepherd deploy wait --run ${target.run_id} first, then roll back.` },
    );
  }
  if (runId === null) {
    const newest = records[records.length - 1]?.run_id;
    return records.filter((record) => record.run_id === newest);
  }
  const named = records.filter((record) => record.run_id === runId);
  if (named.length === 0) {
    if (target === undefined) {
      throw unknownRun(
        runId,
        history.map((run) => run.run_id),
      );
    }
    throw new OpError(
      'VALIDATION_ERROR',
      `no snapshot is recorded for run '${runId}' of recipe '${recipe}' on '${alias}'; nothing ran`,
      { hint: 'Only a run whose snapshot-tag step succeeded can be rolled back to.' },
    );
  }
  return named;
}

export function stepDefinition(step: object): string {
  const {
    remote: _remote,
    depends_on: _dependsOn,
    ...definition
  } = step as Record<string, unknown>;
  return new Bun.CryptoHasher('sha256').update(JSON.stringify(definition)).digest('hex');
}

export interface ResumeStep {
  name: string;
  kind: string;
  idempotent?: boolean;
}

export interface ResumePlan {
  runId: string | null;
  skip: Set<number>;
  prior: RunEntry | null;
}

/** What `--from-step <name> [--run <id>]` skips. A step before `<name>` is skipped only when the
 *  recipe marks it `idempotent`, or it succeeded in run `<id>` with the same definition; anything
 *  else refuses the whole call. A `snapshot-tag` that already succeeded in run `<id>` is skipped
 *  wherever it is: tagging again would overwrite the image a rollback returns to. */
export function planResume(
  recipe: string,
  alias: string,
  steps: ResumeStep[],
  fromStep: string | null,
  runId: string | null,
): ResumePlan {
  if (fromStep === null) {
    if (runId !== null) {
      throw new OpError('INVALID_ARGS', '--run continues an earlier run and needs --from-step', {
        hint: 'Add --from-step <step name>, or drop --run to start a new run.',
      });
    }
    return { runId: null, skip: new Set(), prior: null };
  }
  const names = steps.map((step) => step.name);
  const from = names.indexOf(fromStep);
  if (from < 0) {
    throw new OpError('INVALID_ARGS', `recipe '${recipe}' has no step '${fromStep}'`, {
      hint: `Its steps are ${names.join(', ')}.`,
      did_you_mean: didYouMean(fromStep, names),
    });
  }
  let prior: RunEntry | null = null;
  if (runId !== null) {
    const found = readRunsFile(recipe).history.find((run) => run.run_id === runId);
    if (found === undefined) {
      throw unknownRun(
        runId,
        readRunsFile(recipe).history.map((run) => run.run_id),
      );
    }
    if (found.alias !== alias) {
      throw new OpError(
        'VALIDATION_ERROR',
        `run '${runId}' ran on '${found.alias}', not '${alias}'; nothing ran`,
      );
    }
    if (found.status === 'running') {
      throw new OpError(
        'VALIDATION_ERROR',
        `run '${runId}' has not been read to its end; nothing ran`,
        { hint: `Run sshepherd deploy wait --run ${runId} first.` },
      );
    }
    prior = found;
  }
  const succeeded = (step: ResumeStep): boolean =>
    prior?.steps.some(
      (past) =>
        past.name === step.name && past.status === 'ok' && past.def === stepDefinition(step),
    ) === true;
  const skip = new Set<number>();
  const refused: string[] = [];
  steps.forEach((step, index) => {
    if (index < from) {
      if (step.idempotent === true || succeeded(step)) {
        skip.add(index);
      } else {
        refused.push(step.name);
      }
    } else if (step.kind === 'snapshot-tag' && succeeded(step)) {
      skip.add(index);
    }
  });
  if (refused.length > 0) {
    throw new OpError(
      'VALIDATION_ERROR',
      `--from-step ${fromStep} would skip ${refused.map((name) => `'${name}'`).join(', ')}, neither marked idempotent nor ok in ${runId === null ? 'a run (no --run given)' : `run '${runId}'`}; nothing ran`,
      {
        hint: 'Start from an earlier step, pass --run <id> of the run where those steps succeeded, or mark a step safe to skip with idempotent = true in the recipe.',
      },
    );
  }
  return { runId, skip, prior };
}

/** The steps of a new or continued run before anything ran, in recipe order. */
export function pendingSteps(
  steps: Array<ResumeStep & { image?: string }>,
  resume: ResumePlan,
): RunStep[] {
  return steps.map((step, index) => {
    const def = stepDefinition(step);
    const skipped = resume.skip.has(index);
    const wasOk =
      skipped &&
      resume.prior?.steps.some(
        (past) => past.name === step.name && past.status === 'ok' && past.def === def,
      ) === true;
    return {
      name: step.name,
      kind: step.kind,
      status: wasOk ? 'ok' : skipped ? 'skipped' : 'not_run',
      def,
      ...(step.kind === 'snapshot-tag' && step.image !== undefined ? { image: step.image } : {}),
      ...(skipped ? { skip: true as const } : {}),
    };
  });
}

/** Each step's status and duration read off the run's status markers; null when the output holds
 *  none (the script never reached the host, or its reply was lost). A step with no `ok` marker
 *  before a later step that began did succeed: the output cap keeps the end of a noisy run. */
export function reportSteps(stdout: string, steps: RunStep[]): StepReport[] | null {
  const marks = new Map<number, { begin?: number; ok?: number; fail?: number }>();
  const pattern = new RegExp(`^${STEP_STATUS_MARKER} (\\d+) (begin|ok|fail) (\\d+)$`, 'gm');
  for (const [, index, event, ms] of stdout.matchAll(pattern)) {
    const mark = marks.get(Number(index)) ?? {};
    mark[event as 'begin' | 'ok' | 'fail'] = Number(ms);
    marks.set(Number(index), mark);
  }
  if (marks.size === 0) {
    return null;
  }
  const last = Math.max(...marks.keys());
  return steps.map((step, index) => {
    const mark = marks.get(index) ?? {};
    const end = mark.ok ?? mark.fail;
    const status: StepStatus = step.skip
      ? 'skipped'
      : mark.fail !== undefined
        ? 'failed'
        : mark.ok !== undefined || index < last
          ? 'ok'
          : mark.begin !== undefined
            ? 'running'
            : 'not_run';
    return {
      index,
      name: step.name,
      kind: step.kind,
      status,
      duration_ms:
        mark.begin === undefined || end === undefined ? null : Math.max(0, end - mark.begin),
    };
  });
}

/** The persisted form of a report: a skipped step keeps what it was (`ok` from the run it
 *  continues), and a step still `running` when the run ended is `unknown`. */
export function finishedSteps(steps: RunStep[], report: StepReport[] | null): RunStep[] {
  return steps.map((step, index) => {
    const status = report?.[index]?.status;
    if (step.skip || status === undefined) {
      return step.skip ? step : { ...step, status: 'unknown' };
    }
    return { ...step, status: status === 'running' ? 'unknown' : status };
  });
}

/** The run's output without the status markers (each printed on a line of its own). */
export function stripStepMarkers(stdout: string): string {
  return `\n${stdout}`
    .replace(
      new RegExp(`\\n${STEP_STATUS_MARKER} \\d+ (?:begin|ok|fail) \\d+(?=\\n|$)\\n?`, 'g'),
      '',
    )
    .replace(/^\n/, '');
}
