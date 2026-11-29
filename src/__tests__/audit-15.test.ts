// biome-ignore-all lint/suspicious/noTemplateCurlyInString: recipe text carries literal ${name} references
import { afterAll, describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deployOps } from '../ops/deploy.ts';
import { bindRecipe, type DeployPlan, loadRecipe } from '../recipes.ts';
import type { OpSpec } from '../types.ts';

const dir = mkdtempSync(join(tmpdir(), 'audit-15-'));
mkdirSync(join(dir, 'scripts'));
const targetsPath = join(dir, 'targets.toml');
writeFileSync(
  targetsPath,
  '[appdb]\nalias = "box"\ncontainer = "app-postgres"\nuser = "app_ro"\ndatabase = "app"\nwrite_role = "app_rw"\n',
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
  rmSync(dir, { recursive: true, force: true });
});

const V_PARAM = '[params.v]\ntype = "string"\npattern = "^[A-Za-z0-9 /._-]+$"\ndefault = "v1"\n';
let count = 0;
function recipeFile(steps: string, params = V_PARAM): string {
  count += 1;
  const path = join(dir, `r${count}.toml`);
  writeFileSync(
    path,
    `format = 2\nname = "r${count}"\nalias = "box"\nworkdir = "/srv/app"\n${params}\n${steps}\n`,
  );
  return path;
}
function shellStep(run: string): string {
  return `[[step]]\nname = "s"\nkind = "shell"\nrun = ${JSON.stringify(run)}\n`;
}
function scriptStep(file: string, text: string): string {
  writeFileSync(join(dir, 'scripts', file), text);
  return `[[step]]\nname = "s"\nkind = "shell"\nscript = "scripts/${file}"\n`;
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

const DESYNC_RUN = "true # it's the warm-up\n'${v}'\ntrue # that's all";

describe('F-A: a # comment holding a quote desyncs the placement scanner', () => {
  test('RED: an apostrophe in a comment lets a single-quoted ${v} load', () => {
    expect(loadError(recipeFile(shellStep(DESYNC_RUN)))).not.toBe('LOADED');
  });

  test('RED: the same in a script file (scripts are documented to carry comments)', () => {
    const step = scriptStep('desync.sh', "# don't run this twice\necho 'tag=${v}'\n# that's it\n");
    expect(loadError(recipeFile(step))).not.toBe('LOADED');
  });

  test('RED: the comment hides sh -c from the re-parse check', () => {
    const run = "# it's\nsh -c 'printf %s ${v}'\n# it's";
    expect(loadError(recipeFile(shellStep(run)))).not.toBe('LOADED');
  });

  test('RED (false refusal): one apostrophe in a comment refuses a legal placement after it', () => {
    expect(loadError(recipeFile(shellStep("# it's fine\necho ${v}")))).toBe('LOADED');
  });

  test('PROOF: the desync recipe is refused at load, so the value never runs (local sh)', () => {
    const work = mkdtempSync(join(tmpdir(), 'audit-15-run-'));
    const marker = join(work, 'ran-by-value');
    let refused = '';
    try {
      const bound = bindRecipe(
        loadRecipe('x', recipeFile(shellStep(DESYNC_RUN))),
        'box',
        JSON.stringify([`v=touch ${marker}`]),
        true,
      );
      spawnSync('sh', ['-c', (bound.steps[0] as { run: string }).run], {
        cwd: work,
        stdio: 'ignore',
      });
    } catch (err) {
      refused = err instanceof Error ? err.message : String(err);
    }
    const ran = existsSync(marker);
    rmSync(work, { recursive: true, force: true });
    expect(refused).toContain("has ${v} inside '...'");
    expect(ran).toBe(false);
  });

  test('a ${v} inside a # comment is refused, naming the comment', () => {
    expect(loadError(recipeFile(shellStep('echo a # tag ${v}')))).toContain(
      'has ${v} inside a # comment, where the shell never reads it',
    );
  });

  test('a # comment holding ` and $( does not open a frame', () => {
    expect(loadError(recipeFile(shellStep('# `x $(y\necho ${v}')))).toBe('LOADED');
  });
});

const SHELLS = ['sh', 'dash'].filter((shell) => spawnSync(shell, ['-c', 'true']).status === 0);
describe('F-A: the scanner reads # where POSIX sh does (printf stand-in, value v1)', () => {
  test.each([
    ["printf '%s\\n' #x ${v}", true],
    ["printf '%s\\n' a#x ${v}", false],
    ["printf '%s\\n' '#'x ${v}", false],
    ['printf \'%s\\n\' "#" ${v}', false],
    ["printf '%s\\n' \\#x ${v}", false],
    ["printf '%s\\n' x;#y ${v}", true],
    ["printf '%s\\n' x&#y ${v}", true],
    ["printf '%s\\n' $# ${v}", false],
    ["printf '%s\\n' $${#HOME} ${v}", false],
    ["printf '%s\\n' ''#x ${v}", false],
    ["printf '%s\\n' $(echo a)#x ${v}", false],
    ["printf '%s\\n' $(#c\necho a) ${v}", false],
    ["printf '%s\\n' `echo a #c` ${v}", false],
    ["printf '%s\\n' a\\\n#x ${v}", false],
    ["printf '%s\\n' \\\n#x ${v}", true],
    ["# it's\nprintf '%s\\n' ${v}", false],
    ["(printf '%s\\n' a)#c ${v}", true],
    ["printf '%s\\n' a >#f ${v}", true],
  ] as const)('%j: comment=%p', (run, comment) => {
    const message = loadError(recipeFile(shellStep(run)));
    expect(
      message.includes('inside a # comment') ? true : message === 'LOADED' ? false : message,
    ).toBe(comment);
    for (const shell of SHELLS) {
      const out = spawnSync(shell, ['-c', run.replaceAll('${v}', "'v1'").replaceAll('$${', '${')], {
        encoding: 'utf8',
      });
      expect(out.stdout.split('\n').includes('v1')).toBe(!comment);
    }
  });

  test('control: a quoted placement with no comment before it is refused', () => {
    expect(loadError(recipeFile(shellStep("'${v}'")))).toContain("inside '...'");
    expect(loadError(recipeFile(shellStep("echo 'tag=${v}'")))).toContain("inside '...'");
  });
});

describe('F-B: programs that run their next word, not on the command-position list', () => {
  test.each([
    ['find . -name x -exec ${v} {} +'],
    ['flock /tmp/l ${v}'],
    ['chroot / ${v}'],
    ['doas ${v}'],
    ['ionice -c3 ${v}'],
    ['unshare ${v}'],
  ])('RED: %s loads with ${v} naming the program', (run) => {
    expect(loadError(recipeFile(shellStep(run)))).not.toBe('LOADED');
  });

  test('RED: compose exec <svc> ${v} loads with ${v} naming the program in the container', () => {
    const step = '[[step]]\nname = "c"\nkind = "compose"\nrun = "exec -T api ${v}"\n';
    expect(loadError(recipeFile(step))).not.toBe('LOADED');
  });

  test.each([
    ['find . -execdir ${v} {} ;', 'command position'],
    ['find . -name x -ok sudo ${v} {} ;', 'command position'],
    ['flock -w 5 /tmp/l nice -n 5 ${v}', 'command position'],
    ['flock /tmp/l -c ${v}', 'runs flock -c'],
    ['script -q -c ${v} /dev/null', 'runs script -c'],
    ['chroot --userspec app / ${v}', 'command position'],
    ['doas -u app ${v}', 'command position'],
    ['ionice -c 3 -n 7 ${v}', 'command position'],
    ['unshare --root /srv ${v}', 'command position'],
    ['nsenter -t 1 -m ${v}', 'command position'],
    ['taskset 0x1 ${v}', 'command position'],
    ['chrt 10 ${v}', 'command position'],
    ['runuser -u app -- ${v}', 'command position'],
    ['runuser app ${v}', 'command position'],
    ['su app ${v}', 'command position'],
    ['su -s ${v} app', 'command position'],
    ['su --shell=${v} app', 'command position'],
    ['setpriv --reuid app ${v}', 'command position'],
    ['env -S ${v}', 'command position'],
    ['docker exec -u app api ${v}', 'command position'],
    ['docker container exec api ${v}', 'command position'],
    ['docker -H unix:///x run --rm -v /a:/b img ${v}', 'command position'],
    ['docker run --entrypoint ${v} img', 'command position'],
    ['docker compose -f c.yml exec -T api ${v}', 'command position'],
    ['docker compose run --rm -e A=b api ${v}', 'command position'],
    ['docker-compose exec api ${v}', 'command position'],
    ['kubectl -n app exec pod -c web -- ${v}', 'command position'],
  ])('refused: %s', (run, reason) => {
    expect(loadError(recipeFile(shellStep(run)))).toContain(reason);
  });

  test('refused: compose run <svc> ${v} and compose run --entrypoint ${v}', () => {
    for (const run of ['run --rm api ${v}', 'run --entrypoint ${v} api']) {
      const step = `[[step]]\nname = "c"\nkind = "compose"\nrun = "${run}"\n`;
      expect(loadError(recipeFile(step))).toContain('command position');
    }
  });

  test.each([
    ['find . -name ${v} -exec rm {} +'],
    ['flock /tmp/l echo ${v}'],
    ['chroot / echo ${v}'],
    ['doas -u app echo ${v}'],
    ['ionice -c3 echo ${v}'],
    ['taskset 0x1 echo ${v}'],
    ['runuser -u app -- echo ${v}'],
    ['su app'],
    ['docker exec -e A=${v} api echo x'],
    ['docker exec api echo ${v}'],
    ['docker run --rm --name ${v} img echo x'],
    ['docker compose exec -T api echo ${v}'],
    ['kubectl exec pod -- echo ${v}'],
    ['echo flock ${v}'],
  ])('loads: %s', (run) => {
    const text = run.includes('${v}') ? run : `${run} && echo \${v}`;
    expect(loadError(recipeFile(shellStep(text)))).toBe('LOADED');
  });
});

describe('controls on the param safety path', () => {
  test('every metacharacter in a value is refused at bind', () => {
    const recipe = loadRecipe(
      'x',
      recipeFile(
        shellStep('echo ${v}'),
        '[params.v]\ntype = "string"\npattern = "^.+$"\ndefault = "a"\n',
      ),
    );
    for (const char of ';&|`$<>(){}[]*?!~#\'"\\') {
      expect(() => bindRecipe(recipe, 'box', JSON.stringify([`v=a${char}b`]), true)).toThrow(
        'shell metacharacter',
      );
    }
  });

  test('a missing required param is INVALID_ARGS naming it', () => {
    const recipe = loadRecipe(
      'x',
      recipeFile(
        shellStep('echo ${tag}'),
        '[params.tag]\ntype = "string"\npattern = "^[a-z]+$"\nrequired = true\n',
      ),
    );
    let code = '';
    let message = '';
    try {
      bindRecipe(recipe, 'box', JSON.stringify([]), true);
    } catch (err) {
      code = (err as { code?: string }).code ?? '';
      message = err instanceof Error ? err.message : '';
    }
    expect(code).toBe('INVALID_ARGS');
    expect(message).toContain('--param tag=');
  });

  test('a value with a space stays one shq word in a plain placement', () => {
    const bound = bindRecipe(
      loadRecipe('x', recipeFile(shellStep('echo x${v}y'))),
      'box',
      JSON.stringify(['v=a b']),
      true,
    );
    expect((bound.steps[0] as { run: string }).run).toBe("echo x'a b'y");
  });

  test('sql text in a file holding ${...} is refused at load', () => {
    writeFileSync(join(dir, 'p.sql'), 'SELECT ${v};\n');
    const step =
      '[[step]]\nname = "q"\nkind = "sql"\ntarget = "appdb"\nmode = "write"\nfile = "p.sql"\n';
    expect(loadError(recipeFile(step))).toContain('never spliced into SQL text');
  });

  test('sql read refuses a write statement before anything is sent', async () => {
    const step =
      '[[step]]\nname = "q"\nkind = "sql"\ntarget = "appdb"\nmode = "read"\nquery = "DELETE FROM t"\n';
    expect(await dryRunError(recipeFile(step))).not.toBe('PLANNED');
  });

  test('http HEAD with no json plans, as the doc lists HEAD', async () => {
    const step =
      '[[step]]\nname = "h"\nkind = "http"\nurl = "http://127.0.0.1:8080/health"\nmethod = "HEAD"\n';
    const plan = await dryRun(recipeFile(step));
    expect(plan.steps[0]?.remote_command).toContain('echo head');
  });

  test('http header env value never appears in the plan, only the key name and .env path', async () => {
    const step =
      '[[step]]\nname = "h"\nkind = "http"\nurl = "http://127.0.0.1:8080/x/${v}"\nheaders = { Authorization = "Bearer ${env:API_KEY}" }\n';
    const plan = await dryRun(recipeFile(step));
    const command = plan.steps[0]?.remote_command ?? '';
    expect(command).toContain('/srv/app/.env');
    expect(command).toContain('API_KEY');
    expect(command).toContain('/x/v1');
  });
});
