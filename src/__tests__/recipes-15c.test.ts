// biome-ignore-all lint/suspicious/noTemplateCurlyInString: recipe text carries literal ${name} references
import { describe, expect, test } from 'bun:test';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  assertPinnedFiles,
  bindRecipe,
  buildMigrateScript,
  buildRunScript,
  loadRecipe,
  planRecipe,
  type Recipe,
  recipeNeedsRuntime,
} from '../recipes.ts';

const dir = mkdtempSync(join(tmpdir(), 'recipes-15c-'));
mkdirSync(join(dir, 'files'));
mkdirSync(join(dir, 'scripts'));
writeFileSync(join(dir, 'files', 'app.conf'), 'listen 8080\n');
writeFileSync(join(dir, 'files', 'image.tar'), 'not really a tar\n');
writeFileSync(join(dir, 'scripts', 'warm.sh'), 'set -e\necho warming ${tag}\n');
writeFileSync(join(tmpdir(), 'recipes-15c-outside.txt'), 'outside\n');
const APP_CONF_SHA = new Bun.CryptoHasher('sha256').update('listen 8080\n').digest('hex');

let count = 0;
const TAG_PARAM = '[params.tag]\ntype = "string"\npattern = "^[a-z0-9.-]+$"\ndefault = "v1"\n';
const SERVICES_PARAM =
  '[params.services]\ntype = "list"\nitems = { type = "enum", values = ["api", "web"] }\ndefault = "api,web"\n';

function recipeFile(steps: string, params = TAG_PARAM, format = 2): string {
  count += 1;
  const path = join(dir, `r${count}.toml`);
  const header = format === 2 ? 'format = 2\n' : '';
  writeFileSync(
    path,
    `${header}name = "r${count}"\nalias = "box"\nworkdir = "/srv/app"\n${format === 2 ? params : ''}\n${steps}\n`,
  );
  return path;
}

function shellStep(run: string): string {
  return `[[step]]\nname = "s"\nkind = "shell"\nrun = ${JSON.stringify(run)}\n`;
}

function loadError(path: string): string {
  try {
    loadRecipe('x', path);
    return 'LOADED';
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
}

function bind(path: string, pairs: string[] = []): Recipe {
  return bindRecipe(loadRecipe('x', path), 'box', JSON.stringify(pairs), true);
}

const EVERY_KIND = [
  '[[step]]\nname = "conf"\nkind = "upload"\nsource = "files/app.conf"\ndest = "config/${tag}.conf"\nmode = "0640"\n',
  '[[step]]\nname = "image"\nkind = "image-load"\nsource = "files/image.tar"\n',
  '[[step]]\nname = "snap"\nkind = "snapshot-tag"\nimage = "api"\n',
  '[[step]]\nname = "bake"\nkind = "build"\nservices = ["${services}"]\n',
  '[[step]]\nname = "warm"\nkind = "shell"\nscript = "scripts/warm.sh"\n',
  '[[step]]\nname = "db"\nkind = "migrate"\nservice = "api"\nargs = ["php", "artisan", "migrate", "--force"]\n',
  '[[step]]\nname = "swap"\nkind = "recreate"\nservices = ["${services}"]\n',
].join('\n');

describe('part a follow-up: a param in command position is refused at load', () => {
  test.each([
    ['${v} args'],
    ['x; ${v}'],
    ['x && ${v}'],
    ['x || ${v}'],
    ['x | ${v}'],
    ['(${v})'],
    ['if true; then ${v}; fi'],
    ['! ${v}'],
    ['. ${v}'],
    ['source ${v}'],
    ['exec ${v}'],
    ['command -p ${v}'],
    ['env A=1 ${v}'],
    ['X=1 ${v}'],
    ['nohup ${v}'],
    ['nice ${v}'],
    ['nice -n 5 ${v}'],
    ['timeout 5 ${v}'],
    ['timeout -k 2 -s KILL 5 ${v}'],
    ['sudo -n ${v}'],
    ['sudo -u deploy ${v}'],
    ['time ${v}'],
    ['stdbuf -oL ${v}'],
    ['setsid ${v}'],
    ['env -u HOME ${v}'],
    ['sudo -n nohup nice -n 5 timeout 5 ${v}'],
    ['/usr/bin/nohup ${v}'],
  ])('%s', (run) => {
    const message = loadError(recipeFile(shellStep(run), TAG_PARAM.replaceAll('tag', 'v')));
    expect(message).toContain("step 's' run has ${v} in command position");
    expect(message).toContain("recipe 'x'");
  });

  test.each([
    ['echo ${v}'],
    ['IMAGE_TAG=${v} docker compose up -d'],
    ['echo a; echo ${v}'],
    ['nohup echo ${v}'],
    ['nice -n 5 echo ${v}'],
    ['timeout 5 echo ${v}'],
    ['timeout ${v} echo hi'],
    ['sudo -u deploy echo ${v}'],
    ['sudo -n -u ${v} echo hi'],
    ['env -u ${v} echo hi'],
    ['time echo ${v}'],
    ['constructor ${v}'],
  ])('%s still loads', (run) => {
    expect(loadError(recipeFile(shellStep(run), TAG_PARAM.replaceAll('tag', 'v')))).toBe('LOADED');
  });

  test('xargs ${v} is refused by the re-parse check that runs before this one', () => {
    expect(
      loadError(recipeFile(shellStep('xargs ${v}'), TAG_PARAM.replaceAll('tag', 'v'))),
    ).toContain('runs xargs');
  });

  test('a compose run is read after docker compose, so its first word is an argument', () => {
    const step = '[[step]]\nname = "up"\nkind = "compose"\nrun = "up -d ${services}"\n';
    expect(loadError(recipeFile(step, SERVICES_PARAM))).toBe('LOADED');
  });

  test('a script file is held to the same placement rules', () => {
    writeFileSync(join(dir, 'scripts', 'bad.sh'), 'echo ok\n${tag} --now\n');
    const step = '[[step]]\nname = "s"\nkind = "shell"\nscript = "scripts/bad.sh"\n';
    expect(loadError(recipeFile(step))).toContain(
      "step 's' script 'scripts/bad.sh' has ${tag} in command position",
    );
  });
});

describe('part c step kinds', () => {
  test('every new kind loads, binds, and plans with its sha256s and no file contents', () => {
    const recipe = bind(recipeFile(EVERY_KIND, TAG_PARAM + SERVICES_PARAM));
    expect(recipeNeedsRuntime(recipe.steps)).toBe(true);
    const plan = planRecipe(recipe);
    const byName = Object.fromEntries(plan.steps.map((step) => [step.name, step]));
    expect(byName.conf?.source).toEqual({
      path: 'files/app.conf',
      sha256: APP_CONF_SHA,
      size_bytes: 12,
    });
    expect(byName.conf?.remote_command).toContain("d='\\''config/v1.conf'\\''");
    expect(byName.conf?.remote_command).not.toContain('listen 8080');
    expect(byName.image?.remote_command).toContain('docker load -i "$f"');
    expect(byName.snap?.remote_command).toContain("docker compose ps -q '\\''api'\\''");
    expect(byName.snap?.remote_command).toContain('pre-<run_id>');
    expect(byName.bake?.remote_command).toContain(
      "sshepherd-build '\\''api'\\'' '\\''web'\\'' > \"$l\" 2>&1 < /dev/null &",
    );
    expect(byName.warm?.script?.path).toBe('scripts/warm.sh');
    expect(byName.warm?.remote_command).toContain("warming '\\''\\'\\'''\\''v1'\\''\\'\\'''\\''");
    expect(byName.db?.remote_command).toContain(
      "docker compose run --rm '\\''api'\\'' '\\''php'\\'' '\\''artisan'\\'' '\\''migrate'\\'' '\\''--force'\\''",
    );
    expect(byName.swap?.remote_command).toContain(
      "docker compose up -d --no-deps --force-recreate '\\''api'\\'' '\\''web'\\''",
    );
    expect(plan.steps.every((step) => step.mutates)).toBe(true);
  });

  test('the run script cleans its stage and names this run', () => {
    const recipe = bind(recipeFile(EVERY_KIND, TAG_PARAM + SERVICES_PARAM));
    const script = buildRunScript(recipe.steps, recipe.workdir, {
      runId: '0190a0a0-0000-7000-8000-000000000000',
      stage: '/tmp/sshepherd-deploy-0190a0a0-0000-7000-8000-000000000000',
    });
    expect(script).toContain('trap ');
    expect(script).toContain('pre-0190a0a0-0000-7000-8000-000000000000');
    expect(script).toContain('/tmp/sshepherd-deploy-0190a0a0-0000-7000-8000-000000000000/0');
  });

  test('the old migrate run form keeps working and the service form runs through deploy migrate', () => {
    const steps =
      '[[step]]\nname = "old"\nkind = "migrate"\nrun = "php artisan migrate"\n\n[[step]]\nname = "new"\nkind = "migrate"\nservice = "api"\nargs = ["echo", "${tag}"]\n';
    const recipe = bind(recipeFile(steps));
    const script = buildMigrateScript(recipe.steps, recipe.workdir);
    expect(script).toContain('&& php artisan migrate');
    expect(script).toContain("docker compose run --rm '\\''api'\\'' '\\''echo'\\'' '\\''v1'\\''");
  });

  test.each([
    [
      'source outside the recipe directory',
      'kind = "upload"\nsource = "../recipes-15c-outside.txt"\ndest = "x"',
      'resolves outside',
    ],
    [
      'absolute source',
      'kind = "upload"\nsource = "/etc/hosts"\ndest = "x"',
      'must be a literal path',
    ],
    ['missing source', 'kind = "image-load"\nsource = "files/none.tar"', 'does not exist'],
    [
      'dest outside the workdir',
      'kind = "upload"\nsource = "files/app.conf"\ndest = "/etc/app.conf"',
      'must be under the workdir',
    ],
    [
      'dest with ..',
      'kind = "upload"\nsource = "files/app.conf"\ndest = "../x"',
      '. or .. segment',
    ],
    ['dest in .git', 'kind = "upload"\nsource = "files/app.conf"\ndest = ".git/config"', '.git'],
    [
      'wrong pin',
      'kind = "upload"\nsource = "files/app.conf"\ndest = "x"\nsha256 = "00"',
      'not the pinned',
    ],
    [
      'a list param inside a word',
      'kind = "recreate"\nservices = ["x-${services}"]',
      'a list fills only',
    ],
    ['service starting with -', 'kind = "build"\nservices = ["--pull"]', 'none starting with -'],
    [
      'run and script',
      'kind = "shell"\nrun = "x"\nscript = "scripts/warm.sh"',
      "both 'run' and 'script'",
    ],
    ['service beside run', 'kind = "migrate"\nrun = "x"\nservice = "api"', 'use one form'],
  ])('refused at load: %s', (_label, body, problem) => {
    const step = `[[step]]\nname = "s"\n${body}\n`;
    expect(loadError(recipeFile(step, TAG_PARAM + SERVICES_PARAM))).toContain(problem);
  });

  test('a new kind in a format-1 recipe is refused', () => {
    const step = '[[step]]\nname = "s"\nkind = "recreate"\nservices = ["api"]\n';
    expect(loadError(recipeFile(step, '', 1))).toContain("kind 'recreate' needs format = 2");
  });

  test('a filled dest that leaves the workdir is refused at bind', () => {
    const params = '[params.where]\ntype = "string"\npattern = "^[a-z./]+$"\nrequired = true\n';
    const step =
      '[[step]]\nname = "s"\nkind = "upload"\nsource = "files/app.conf"\ndest = "conf/${where}"\n';
    const path = recipeFile(step, params);
    expect(() => bind(path, ['where=../../etc/passwd'])).toThrow('. or .. segment');
    expect(bind(path, ['where=a/b.conf']).steps[0]).toMatchObject({ dest: 'conf/a/b.conf' });
  });

  test('a script changed after the recipe loaded is refused before it is sent', () => {
    writeFileSync(join(dir, 'scripts', 'moving.sh'), 'echo one\n');
    const step = '[[step]]\nname = "s"\nkind = "shell"\nscript = "scripts/moving.sh"\n';
    const recipe = bind(recipeFile(step));
    expect(() => assertPinnedFiles(recipe)).not.toThrow();
    writeFileSync(join(dir, 'scripts', 'moving.sh'), 'echo two\n');
    expect(() => assertPinnedFiles(recipe)).toThrow('changed since the recipe was planned');
  });
});
