// biome-ignore-all lint/suspicious/noTemplateCurlyInString: recipe text carries literal ${name} references
import { describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  bindRecipe,
  buildRunScript,
  loadRecipe,
  type Recipe,
  resolveRecipeAlias,
} from '../recipes.ts';

const dir = mkdtempSync(join(tmpdir(), 'audit-15a-'));
let count = 0;

function recipeFile(run: string, params: string, header = 'alias = "box"'): string {
  count += 1;
  const path = join(dir, `r${count}.toml`);
  writeFileSync(
    path,
    `format = 2\nname = "r${count}"\n${header}\nworkdir = "${dir}"\n${params}\n[[step]]\nname = "s"\nkind = "shell"\nrun = ${JSON.stringify(run)}\n`,
  );
  return path;
}

const STRING_PARAM = '[params.v]\ntype = "string"\npattern = "^.+$"\nrequired = true\n';

function bind(path: string, pairs: string[], forRun = false): Recipe {
  return bindRecipe(loadRecipe('x', path), 'box', JSON.stringify(pairs), forRun);
}

function errorCode(fn: () => unknown): string {
  try {
    fn();
    return 'ACCEPTED';
  } catch (err) {
    return err instanceof Error && 'code' in err ? String(err.code) : 'LOAD_ERROR';
  }
}

/** Load + bind + run the built script under a local sh; true when the value ran as code. */
function valueBecomesCode(run: string, marker: string): boolean {
  const value = `$(touch ${join(dir, marker)})`;
  let recipe: Recipe;
  try {
    recipe = bind(recipeFile(run, STRING_PARAM), [`v=${value}`]);
  } catch {
    return false;
  }
  spawnSync('/bin/sh', ['-c', buildRunScript(recipe.steps, recipe.workdir)], {
    stdio: 'ignore',
    timeout: 10_000,
  });
  return existsSync(join(dir, marker));
}

describe('audit 15a — findings (red until fixed)', () => {
  test('F1: a value with a shell metacharacter is refused, as exec refuses it (exec.md "What every value passes first")', () => {
    for (const value of ['$(id)', '`id`', 'a;b', 'a|b', "it's", 'a"b', 'a*', 'a\\b']) {
      expect([
        value,
        errorCode(() => bind(recipeFile("printf '%s' ${v}", STRING_PARAM), [`v=${value}`])),
      ]).toEqual([value, 'INVALID_ARGS']);
    }
  });

  test('F2: a param inside a double-quoted run never becomes code', () => {
    expect(valueBecomesCode('printf \'%s\\n\' "tag=${v}"', 'm-dq')).toBe(false);
  });

  test('F2: a param inside a single-quoted run never becomes code', () => {
    expect(valueBecomesCode("printf '%s\\n' 'tag=${v}'", 'm-sq')).toBe(false);
  });

  test('F2: a param inside a sh -c script never becomes code', () => {
    expect(valueBecomesCode('sh -c \'printf "%s\\n" ${v}\'', 'm-shc')).toBe(false);
  });

  test('F2: a param inside quotes is refused when the recipe loads', () => {
    expect(errorCode(() => loadRecipe('x', recipeFile('echo "${v}"', STRING_PARAM)))).toBe(
      'LOAD_ERROR',
    );
    expect(errorCode(() => loadRecipe('x', recipeFile("echo '${v}'", STRING_PARAM)))).toBe(
      'LOAD_ERROR',
    );
  });
});

describe('audit 15a — controls (green)', () => {
  test('a param as a bare word stays one word and data', () => {
    expect(valueBecomesCode("printf '%s\\n' ${v}", 'm-plain')).toBe(false);
  });

  test('universal gates: control char, leading dash, empty, byte cap', () => {
    const path = recipeFile("printf '%s' ${v}", STRING_PARAM);
    for (const value of [
      'a\nb',
      'a\0b',
      'a\rb',
      'a\tb',
      '-x',
      '--',
      '',
      'x'.repeat(513),
      'é'.repeat(257),
    ]) {
      expect(errorCode(() => bind(path, [`v=${value}`]))).toBe('INVALID_ARGS');
    }
    expect(errorCode(() => bind(path, [`v=${'x'.repeat(512)}`]))).toBe('ACCEPTED');
  });

  test('int and duration edges', () => {
    const intPath = recipeFile(
      'echo ${v}',
      '[params.v]\ntype = "int"\nmin = 0\nmax = 100\nrequired = true\n',
    );
    for (const value of [
      '+1',
      '01',
      '1e3',
      '0x10',
      '-0',
      '101',
      '99999999999999999999',
      ' 1',
      '１',
    ]) {
      expect(errorCode(() => bind(intPath, [`v=${value}`]))).toBe('INVALID_ARGS');
    }
    expect(errorCode(() => bind(intPath, ['v=0']))).toBe('ACCEPTED');
    const durPath = recipeFile('echo ${v}', '[params.v]\ntype = "duration"\nrequired = true\n');
    for (const value of ['25h', '86401s', '01s', '1d', '1.5h', '30', '+1s']) {
      expect(errorCode(() => bind(durPath, [`v=${value}`]))).toBe('INVALID_ARGS');
    }
    expect(errorCode(() => bind(durPath, ['v=24h']))).toBe('ACCEPTED');
  });

  test('list: one word per item, empty items and 33 items refused', () => {
    const path = recipeFile(
      "printf '[%s]' ${v}",
      '[params.v]\ntype = "list"\nitems = { type = "enum", values = ["api","web"] }\nrequired = true\n',
    );
    expect(bind(path, ['v=api,web']).steps[0]).toMatchObject({ run: "printf '[%s]' 'api' 'web'" });
    for (const value of ['api,,web', 'api,', Array(33).fill('api').join(',')]) {
      expect(errorCode(() => bind(path, [`v=${value}`]))).toBe('INVALID_ARGS');
    }
  });

  test('repeated, unknown and missing params are INVALID_ARGS', () => {
    const path = recipeFile('echo ${v}', STRING_PARAM);
    expect(errorCode(() => bind(path, ['v=a', 'v=b']))).toBe('INVALID_ARGS');
    expect(errorCode(() => bind(path, ['w=a']))).toBe('INVALID_ARGS');
    expect(errorCode(() => bind(path, []))).toBe('INVALID_ARGS');
  });

  test('header: alias resolution, no fan-out', () => {
    const multi = loadRecipe('x', recipeFile('echo hi', '', 'hosts = ["a","b"]'));
    expect(errorCode(() => resolveRecipeAlias(multi, undefined))).toBe('INVALID_ARGS');
    expect(errorCode(() => resolveRecipeAlias(multi, 'c'))).toBe('INVALID_ARGS');
    expect(resolveRecipeAlias(multi, 'b')).toBe('b');
    const single = loadRecipe('x', recipeFile('echo hi', '', 'alias = "a"'));
    expect(errorCode(() => resolveRecipeAlias(single, 'z'))).toBe('INVALID_ARGS');
  });

  test('path params plan and bind for a run, carried as host-side checks', () => {
    const path = recipeFile(
      'cat ${p}',
      '[params.p]\ntype = "path-under-workdir"\nrequired = true\n',
    );
    expect(errorCode(() => bind(path, [`p=${dir}/x`], false))).toBe('ACCEPTED');
    expect(errorCode(() => bind(path, [`p=${dir}/x`], true))).toBe('ACCEPTED');
    expect(errorCode(() => bind(path, ['p=/etc/passwd'], true))).toBe('INVALID_ARGS');
  });

  test('format 1 refuses --param and binds to the same object', () => {
    const path = join(dir, 'f1.toml');
    writeFileSync(
      path,
      'name = "f1"\nalias = "box"\nworkdir = "/tmp"\n[[step]]\nname = "s"\nkind = "shell"\nrun = "echo ${X}"\n',
    );
    const recipe = loadRecipe('f1', path);
    expect(bindRecipe(recipe, 'box', null, false)).toBe(recipe);
    expect(errorCode(() => bindRecipe(recipe, 'box', JSON.stringify(['v=1']), false))).toBe(
      'INVALID_ARGS',
    );
  });

  test('scratch dir holds only what this file wrote', () => {
    expect(readdirSync(dir).every((name) => /^(r\d+|f1)\.toml$|^m-/.test(name))).toBe(true);
  });
});
