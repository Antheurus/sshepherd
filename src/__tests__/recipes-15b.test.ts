// biome-ignore-all lint/suspicious/noTemplateCurlyInString: recipe text carries literal ${env:KEY} references
import { afterAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deployOps } from '../ops/deploy.ts';
import {
  bindRecipe,
  buildRunScript,
  type DeployPlan,
  loadRecipe,
  PATH_REFUSED_MARKER,
} from '../recipes.ts';
import type { OpSpec } from '../types.ts';

const dir = mkdtempSync(join(tmpdir(), 'recipes-15b-'));
writeFileSync(join(dir, 'write.sql'), "INSERT INTO t (label) VALUES ('a');\n");
const targetsPath = join(dir, 'targets.toml');
writeFileSync(
  targetsPath,
  '[appdb]\nalias = "box"\ncontainer = "app-postgres"\nuser = "app_ro"\ndatabase = "app"\nwrite_role = "app_rw"\n\n[otherdb]\nalias = "elsewhere"\ncontainer = "pg"\nuser = "ro"\ndatabase = "d"\n',
);
const allowPath = join(dir, 'files-allowlist.toml');
writeFileSync(allowPath, '[box]\npaths = ["/srv/app/.env"]\n');

const saved = {
  recipe: process.env.SSHEPHERD_RECIPE_PATH,
  targets: process.env.SSHEPHERD_TARGETS_PATH,
  allow: process.env.SSHEPHERD_FILES_ALLOWLIST_PATH,
};
process.env.SSHEPHERD_TARGETS_PATH = targetsPath;
process.env.SSHEPHERD_FILES_ALLOWLIST_PATH = allowPath;
afterAll(() => {
  for (const [key, value] of [
    ['SSHEPHERD_RECIPE_PATH', saved.recipe],
    ['SSHEPHERD_TARGETS_PATH', saved.targets],
    ['SSHEPHERD_FILES_ALLOWLIST_PATH', saved.allow],
  ] as const) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
});

let count = 0;
function recipeFile(steps: string, params = ''): string {
  count += 1;
  const path = join(dir, `r${count}.toml`);
  writeFileSync(
    path,
    `format = 2\nname = "r${count}"\nalias = "box"\nworkdir = "/srv/app"\n${params}\n${steps}\n`,
  );
  return path;
}

function loadError(path: string): string {
  try {
    loadRecipe('x', path);
    return 'LOADED';
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
}

const deployRun = deployOps.find((op) => op.name === 'run') as OpSpec;

async function dryRun(path: string): Promise<DeployPlan> {
  process.env.SSHEPHERD_RECIPE_PATH = path;
  const runLocal = deployRun.runLocal as NonNullable<OpSpec['runLocal']>;
  return (await runLocal(
    { alias: 'box', args: { recipe: 'x', 'dry-run': true } },
    '',
    undefined,
    undefined,
  )) as DeployPlan;
}

async function dryRunError(path: string): Promise<string> {
  try {
    await dryRun(path);
    return 'PLANNED';
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
}

const SQL_READ =
  '[[step]]\nname = "q"\nkind = "sql"\ntarget = "appdb"\nmode = "read"\nquery = "SELECT 1 AS n"\n';
const HTTP_GET =
  '[[step]]\nname = "h"\nkind = "http"\nurl = "http://127.0.0.1:8080/health"\nheaders = { X-Api-Key = "${env:API_KEY}" }\n';

describe('recipe step kinds sql, http, wait-until, env-check — load rows', () => {
  test.each([
    [
      'sql without mode',
      '[[step]]\nname = "q"\nkind = "sql"\ntarget = "appdb"\nquery = "SELECT 1"\n',
      'mode = "read"',
    ],
    [
      'sql with query and file',
      '[[step]]\nname = "q"\nkind = "sql"\ntarget = "appdb"\nmode = "write"\nquery = "SELECT 1"\nfile = "write.sql"\n',
      "exactly one of 'query' or 'file'",
    ],
    [
      'sql splicing a param',
      '[[step]]\nname = "q"\nkind = "sql"\ntarget = "appdb"\nmode = "read"\nquery = "SELECT ${tag}"\n',
      'never spliced into SQL text',
    ],
    [
      'sql max_rows past the db cap',
      '[[step]]\nname = "q"\nkind = "sql"\ntarget = "appdb"\nmode = "read"\nquery = "SELECT 1"\nmax_rows = 10001\n',
      'max_rows must be',
    ],
    [
      'http env value in the url',
      '[[step]]\nname = "h"\nkind = "http"\nurl = "http://127.0.0.1/${env:K}"\n',
      'headers only',
    ],
    [
      'http two headers',
      '[[step]]\nname = "h"\nkind = "http"\nurl = "http://127.0.0.1/"\nheaders = { A = "${env:K}", B = "${env:L}" }\n',
      'must be one header',
    ],
    [
      'http literal header value',
      '[[step]]\nname = "h"\nkind = "http"\nurl = "http://127.0.0.1/"\nheaders = { A = "secret" }\n',
      'must be one header',
    ],
    [
      'http bearer outside Authorization',
      '[[step]]\nname = "h"\nkind = "http"\nurl = "http://127.0.0.1/"\nheaders = { X-Key = "Bearer ${env:K}" }\n',
      'Authorization header only',
    ],
    [
      'http PUT',
      '[[step]]\nname = "h"\nkind = "http"\nurl = "http://127.0.0.1/"\nmethod = "PUT"\n',
      'GET, HEAD or POST',
    ],
    [
      'http json on a GET',
      '[[step]]\nname = "h"\nkind = "http"\nurl = "http://127.0.0.1/"\njson = "{}"\n',
      'POST body',
    ],
    [
      'http json not JSON',
      '[[step]]\nname = "h"\nkind = "http"\nurl = "http://127.0.0.1/"\nmethod = "POST"\njson = "@/etc/passwd"\n',
      'not valid JSON',
    ],
    [
      'wait-until unknown condition',
      '[[step]]\nname = "w"\nkind = "wait-until"\nuntil = "healthy@container=x"\n',
      "needs 'until'",
    ],
    [
      'wait-until file outside',
      '[[step]]\nname = "w"\nkind = "wait-until"\nuntil = "file:../x"\n',
      '. or .. segment',
    ],
    [
      'wait-until past the run budget',
      '[[step]]\nname = "w"\nkind = "wait-until"\nuntil = "port-open:80"\ntimeout = 301\n',
      'from 1 to 300',
    ],
    [
      'env-check bad key',
      '[[step]]\nname = "e"\nkind = "env-check"\nrequired = ["OK", "not ok"]\n',
      'env key names',
    ],
    [
      'env-check absolute file',
      '[[step]]\nname = "e"\nkind = "env-check"\nrequired = ["OK"]\nfile = "/etc/env"\n',
      'relative to the workdir',
    ],
  ])('%s is refused', (_label, step, message) => {
    expect(loadError(recipeFile(step))).toContain(message);
  });

  test('format 1 refuses the new kinds', () => {
    const path = join(dir, 'f1.toml');
    writeFileSync(path, `name = "f1"\nalias = "box"\nworkdir = "/srv/app"\n${SQL_READ}`);
    expect(loadError(path)).toContain('needs format = 2');
  });

  test('defaults: max_rows 200, timeout 30 s, wait 120 s every 2 s, .env', () => {
    const recipe = loadRecipe(
      'x',
      recipeFile(
        `${SQL_READ}\n[[step]]\nname = "w"\nkind = "wait-until"\nuntil = "port-open:80"\n\n[[step]]\nname = "e"\nkind = "env-check"\nrequired = ["A"]\n`,
      ),
    );
    expect(recipe.steps.map((step) => JSON.stringify(step))).toEqual([
      '{"kind":"sql","name":"q","target":"appdb","query":"SELECT 1 AS n","mode":"read","max_rows":200,"timeout":30}',
      '{"kind":"wait-until","name":"w","until":"port-open:80","timeout":120,"interval":2}',
      '{"kind":"env-check","name":"e","required":["A"],"file":".env"}',
    ]);
  });
});

describe('recipe step kinds — dry-run plans through the real executors', () => {
  test('sql read is the db query command: read-only transaction, row cap, as the read login', async () => {
    const plan = await dryRun(recipeFile(SQL_READ));
    const step = plan.steps[0];
    expect(step?.mutates).toBe(false);
    expect(step?.remote_command).toContain("'\\''app_ro'\\''");
    expect(step?.remote_command).toContain('READ ONLY');
    expect(step?.remote_command).toContain('LIMIT 201');
  });

  test('sql write is the db exec command as write_role, and a DDL statement stops the plan', async () => {
    const plan = await dryRun(
      recipeFile(
        '[[step]]\nname = "w"\nkind = "sql"\ntarget = "appdb"\nmode = "write"\nfile = "write.sql"\n',
      ),
    );
    expect(plan.steps[0]?.mutates).toBe(true);
    expect(plan.steps[0]?.remote_command).toContain("'\\''app_rw'\\''");
    expect(plan.steps[0]?.script?.path).toBe('write.sql');
    expect(
      await dryRunError(
        recipeFile(
          '[[step]]\nname = "w"\nkind = "sql"\ntarget = "appdb"\nmode = "write"\nquery = "DROP TABLE t"\n',
        ),
      ),
    ).toContain('--allow-ddl');
  });

  test('a pg target on another alias is refused before anything runs', async () => {
    expect(
      await dryRunError(
        recipeFile(
          '[[step]]\nname = "q"\nkind = "sql"\ntarget = "otherdb"\nmode = "read"\nquery = "SELECT 1"\n',
        ),
      ),
    ).toContain("is on alias 'elsewhere'");
  });

  test('http reads the header value on the host from the workdir .env, never in the plan', async () => {
    const plan = await dryRun(recipeFile(HTTP_GET));
    const command = plan.steps[0]?.remote_command ?? '';
    expect(command).toContain('/srv/app/.env');
    expect(command).toContain('CURL_HOME=');
    expect(command).toContain('rm -rf -- "$j"');
    expect(
      await dryRunError(
        recipeFile('[[step]]\nname = "h"\nkind = "http"\nurl = "http://example.com/"\n'),
      ),
    ).toContain('not localhost');
  });

  test('http auth file must be on the files allowlist, as http get --auth needs', async () => {
    writeFileSync(allowPath, '[box]\npaths = []\n');
    try {
      expect(await dryRunError(recipeFile(HTTP_GET))).toContain('not on the allowlist');
    } finally {
      writeFileSync(allowPath, '[box]\npaths = ["/srv/app/.env"]\n');
    }
  });

  test('wait-until build: names an earlier build step and reads its log', async () => {
    const plan = await dryRun(
      recipeFile(
        '[[step]]\nname = "b"\nkind = "build"\nservices = ["api"]\n\n[[step]]\nname = "w"\nkind = "wait-until"\nuntil = "build:b"\n',
      ),
    );
    expect(plan.steps[1]?.remote_command).toContain('step-0.build.log');
    expect(plan.steps[1]?.remote_command).toContain('__SSHEPHERD_BUILD_EXIT__');
    expect(
      await dryRunError(
        recipeFile('[[step]]\nname = "w"\nkind = "wait-until"\nuntil = "build:nope"\n'),
      ),
    ).toContain('names no build step');
  });

  test('env-check prints names only: the dotenv reader emits key, state and length bucket', async () => {
    const plan = await dryRun(
      recipeFile('[[step]]\nname = "e"\nkind = "env-check"\nrequired = ["API_KEY"]\n'),
    );
    expect(plan.steps[0]?.mutates).toBe(false);
    expect(plan.steps[0]?.remote_command).toContain('missing=');
  });
});

describe('path-under-workdir — host-side check before any step', () => {
  test('the check runs first and every refusal prints the marker', () => {
    const recipe = loadRecipe(
      'x',
      recipeFile(
        '[[step]]\nname = "s"\nkind = "shell"\nrun = "cat ${f}"\n',
        '[params.f]\ntype = "path-under-workdir"\n',
      ),
    );
    const bound = bindRecipe(recipe, 'box', JSON.stringify(['f=conf/app.env']), true);
    const script = buildRunScript(bound.steps, bound.workdir, undefined, bound.pathChecks);
    expect(script.indexOf("realpath -e -- '\\''/srv/app/conf/app.env'\\''")).toBeGreaterThan(-1);
    expect(script.indexOf(PATH_REFUSED_MARKER)).toBeLessThan(script.indexOf('cat '));
    expect(script.split(PATH_REFUSED_MARKER).length - 1).toBe(8);
  });
});
