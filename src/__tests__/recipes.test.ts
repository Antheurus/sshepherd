// biome-ignore-all lint/suspicious/noTemplateCurlyInString: recipe text carries literal ${name} references
import { describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HTTP_CONNECT_TIMEOUT_SEC, RECIPE_HTTP_PROBE_TIMEOUT_SEC } from '../limits.ts';
import {
  bindRecipe,
  buildDeployOpContext,
  buildMigrateScript,
  buildRollbackCommand,
  buildRunScript,
  loadRecipe,
  PATH_REFUSED_MARKER,
  parseFailedStepMarker,
  planRecipe,
  type RecipeStep,
  resolveStepOrder,
  STEP_FAILURE_MARKER,
} from '../recipes.ts';
import { OpError } from '../types.ts';

const FIXTURE_PATH = join(import.meta.dir, 'fixtures', 'deploy.demo.toml');

const GOLDEN_DEMO_PLAN =
  '{"recipe":"demo","alias":"lms-server","workdir":"/opt/lms","steps":[{"name":"pull-code","kind":"shell","mutates":true,"depends_on":null,"remote_command":"\'sh\' \'-c\' \'cd \'\\\\\'\'/opt/lms\'\\\\\'\' && git pull --ff-only\'"},{"name":"build-image","kind":"compose","mutates":true,"depends_on":null,"remote_command":"\'sh\' \'-c\' \'cd \'\\\\\'\'/opt/lms\'\\\\\'\' && docker compose build app\'"},{"name":"up","kind":"compose","mutates":true,"depends_on":null,"remote_command":"\'sh\' \'-c\' \'cd \'\\\\\'\'/opt/lms\'\\\\\'\' && docker compose up -d\'"},{"name":"migrate","kind":"migrate","mutates":true,"depends_on":"up","remote_command":"\'sh\' \'-c\' \'cd \'\\\\\'\'/opt/lms\'\\\\\'\' && docker compose run --rm app php artisan migrate --force\'"},{"name":"verify","kind":"healthcheck","mutates":false,"depends_on":null,"remote_command":"\'sh\' \'-c\' \'to=60; el=0; while true; do st=$(docker inspect --format \'\\\\\'\'{{.State.Health.Status}}\'\\\\\'\' \'\\\\\'\'app\'\\\\\'\' 2>/dev/null || echo unknown); if [ \\"$st\\" = healthy ]; then exit 0; fi; el=$((el+2)); if [ \\"$el\\" -ge \\"$to\\" ]; then echo healthcheck-timeout >&2; exit 1; fi; sleep 2; done\'"}]}';

function writeRecipe(lines: string[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'sshepherd-recipe-test-'));
  const path = join(dir, 'recipe.toml');
  writeFileSync(path, `${lines.join('\n')}\n`);
  return path;
}

describe('buildDeployOpContext — resolves ctx.alias from the recipe (mirrors buildDbOpContext)', () => {
  test('alias comes from the recipe file, not the recipe name, and recipe name is preserved in args', () => {
    const ctx = buildDeployOpContext('demo', { 'dry-run': true }, FIXTURE_PATH);
    expect(ctx.alias).toBe('lms-server');
    expect(ctx.args.recipe).toBe('demo');
    expect(ctx.args['dry-run']).toBe(true);
  });

  test('a missing recipe throws the same clear error loadRecipe throws', () => {
    expect(() =>
      buildDeployOpContext('does-not-exist', {}, join(tmpdir(), 'sshepherd-nope-ctx.toml')),
    ).toThrow(/not found/);
  });
});

describe('loadRecipe — fixture', () => {
  test('parses the demo recipe and resolves migrate after up despite file order', () => {
    const recipe = loadRecipe('demo', FIXTURE_PATH);
    expect(recipe.name).toBe('demo');
    expect(recipe.alias).toBe('lms-server');
    expect(recipe.workdir).toBe('/opt/lms');
    expect(recipe.steps.map((step) => step.name)).toEqual([
      'pull-code',
      'build-image',
      'up',
      'migrate',
      'verify',
    ]);
    expect(recipe.rollback).toEqual({ strategy: 'previous-tag', tag: 'v1.2.2' });
  });
});

describe('loadRecipe — validation', () => {
  test('a missing file throws a clear error', () => {
    expect(() => loadRecipe('does-not-exist', join(tmpdir(), 'sshepherd-nope.toml'))).toThrow(
      /not found/,
    );
  });

  test('a recipe missing alias throws', () => {
    const path = writeRecipe([
      'name = "bad"',
      'workdir = "/opt/app"',
      '[[step]]',
      'name = "a"',
      'kind = "shell"',
      'run = "echo hi"',
    ]);
    expect(() => loadRecipe('bad', path)).toThrow(/missing 'alias'/);
  });

  test('a recipe with no steps throws', () => {
    const path = writeRecipe(['name = "bad"', 'alias = "x"', 'workdir = "/opt/app"']);
    expect(() => loadRecipe('bad', path)).toThrow(/no steps/);
  });

  test('a duplicate step name throws', () => {
    const path = writeRecipe([
      'name = "bad"',
      'alias = "x"',
      'workdir = "/opt/app"',
      '[[step]]',
      'name = "a"',
      'kind = "shell"',
      'run = "echo hi"',
      '[[step]]',
      'name = "a"',
      'kind = "shell"',
      'run = "echo bye"',
    ]);
    expect(() => loadRecipe('bad', path)).toThrow(/duplicate step/);
  });

  test('an unknown step kind throws', () => {
    const path = writeRecipe([
      'name = "bad"',
      'alias = "x"',
      'workdir = "/opt/app"',
      '[[step]]',
      'name = "a"',
      'kind = "nonsense"',
    ]);
    expect(() => loadRecipe('bad', path)).toThrow(/unknown kind/);
  });
});

function step(name: string, dependsOn?: string): RecipeStep {
  return { kind: 'shell', name, run: 'echo hi', mutates: true, depends_on: dependsOn };
}

describe('resolveStepOrder', () => {
  test('a dependency declared out of file order sorts after the step it depends on', () => {
    const ordered = resolveStepOrder([step('migrate', 'up'), step('build'), step('up')]);
    const names = ordered.map((s) => s.name);
    expect(names).toEqual(['up', 'migrate', 'build']);
    expect(names.indexOf('up')).toBeLessThan(names.indexOf('migrate'));
  });

  test('independent steps keep their file order', () => {
    const ordered = resolveStepOrder([step('a'), step('b'), step('c')]);
    expect(ordered.map((s) => s.name)).toEqual(['a', 'b', 'c']);
  });

  test('an unknown depends_on target throws', () => {
    expect(() => resolveStepOrder([step('a', 'ghost')])).toThrow(/unknown step/);
  });

  test('a dependency cycle throws', () => {
    expect(() => resolveStepOrder([step('a', 'b'), step('b', 'a')])).toThrow(/cycle/);
  });
});

describe('planRecipe — dry-run plan', () => {
  test('marks which steps mutate and includes the exact resolved remote command per step', () => {
    const recipe = loadRecipe('demo', FIXTURE_PATH);
    const plan = planRecipe(recipe);

    expect(plan.recipe).toBe('demo');
    expect(plan.alias).toBe('lms-server');
    expect(plan.workdir).toBe('/opt/lms');
    expect(plan.steps.map((s) => s.name)).toEqual([
      'pull-code',
      'build-image',
      'up',
      'migrate',
      'verify',
    ]);

    const byName = new Map(plan.steps.map((s) => [s.name, s]));
    expect(byName.get('pull-code')?.mutates).toBe(true);
    expect(byName.get('build-image')?.mutates).toBe(true);
    expect(byName.get('up')?.mutates).toBe(true);
    expect(byName.get('migrate')?.mutates).toBe(true);
    expect(byName.get('verify')?.mutates).toBe(false);
    expect(byName.get('migrate')?.depends_on).toBe('up');

    for (const planStep of plan.steps) {
      expect(planStep.remote_command).toContain('sh');
    }
  });
});

describe('buildMigrateScript', () => {
  test('runs only the migrate-kind steps', () => {
    const recipe = loadRecipe('demo', FIXTURE_PATH);
    const script = buildMigrateScript(recipe.steps, recipe.workdir);
    expect(script).toContain('artisan migrate --force');
    expect(script).not.toContain('git pull');
    expect(script).not.toContain('docker compose build app');
  });

  test('throws when the recipe has no migrate steps', () => {
    expect(() => buildMigrateScript([step('a')], '/opt/app')).toThrow(/no migrate steps/);
  });
});

describe('buildRunScript — per-step failure marker (observability, one round trip)', () => {
  test('each step keeps its raw run command intact and gains a failure-marker wrapper, still && stop-on-first-failure', () => {
    const recipe = loadRecipe('demo', FIXTURE_PATH);
    const script = buildRunScript(recipe.steps, recipe.workdir);

    expect(script).toContain('git pull --ff-only');
    expect(script).toContain('docker compose build app');
    expect(script).toContain('docker compose up -d');
    expect(script).toContain('artisan migrate --force');

    recipe.steps.forEach((recipeStep, index) => {
      expect(script).toContain(
        `${STEP_FAILURE_MARKER} ${index} ${recipeStep.kind} ${recipeStep.name}`,
      );
    });

    // Every step gets exactly one failure-wrapper, and the wrappers stay chained with &&
    // (not `;`) so a failure still aborts the remaining steps.
    expect(script.split('} || {')).toHaveLength(recipe.steps.length + 1);
    expect(script.split('; exit 1; }')).toHaveLength(recipe.steps.length + 1);
  });

  test('a failing step exit still propagates through the wrapper so && aborts the rest', () => {
    const steps: RecipeStep[] = [
      step('a'),
      { kind: 'shell', name: 'b', run: 'false', mutates: true },
      step('c'),
    ];
    const script = buildRunScript(steps, '/opt/app');
    const result = Bun.spawnSync(['sh', '-c', script]);
    expect(result.exitCode).not.toBe(0);
  });
});

describe('parseFailedStepMarker', () => {
  test('parses index/kind/name out of noisy stdout', () => {
    const stdout = `some program output\n${STEP_FAILURE_MARKER} 1 compose build-image\nmore output\n`;
    expect(parseFailedStepMarker(stdout)).toEqual({
      index: 1,
      kind: 'compose',
      name: 'build-image',
    });
  });

  test('returns undefined when no marker line is present', () => {
    expect(parseFailedStepMarker('plain stdout with no marker at all')).toBeUndefined();
  });
});

describe('buildRollbackCommand', () => {
  test('refuses when the recipe declares no [rollback] block', () => {
    const recipe = { ...loadRecipe('demo', FIXTURE_PATH), rollback: null };
    expect(() => buildRollbackCommand(recipe)).toThrow(/declares no \[rollback\] block/);
  });

  test('previous-tag strategy sets IMAGE_TAG and runs compose up -d', () => {
    const recipe = loadRecipe('demo', FIXTURE_PATH);
    const command = buildRollbackCommand(recipe);
    expect(command).toContain('IMAGE_TAG');
    expect(command).toContain('v1.2.2');
    expect(command).toContain('docker compose up -d');
  });

  test('compose-file strategy runs compose -f <file> up -d', () => {
    const recipe = {
      ...loadRecipe('demo', FIXTURE_PATH),
      rollback: { strategy: 'compose-file' as const, file: 'docker-compose.previous.yml' },
    };
    const command = buildRollbackCommand(recipe);
    expect(command).toContain('docker-compose.previous.yml');
    expect(command).toContain('up -d');
  });
});

/**
 * Real drive, not a string-shape guess: `buildRunScript`'s output is exactly the argv
 * `run()` (transport.ts) hands to `ssh <alias> <command>` — feeding it to a real local
 * `sh -c` reproduces the exact parse the remote login shell would do. Payloads always end
 * in `touch <marker>` so even a genuine quoting failure only creates a harmless temp file.
 */
function freshMarkerPath(): string {
  return join(
    tmpdir(),
    `sshepherd-recipe-pwn-${Date.now()}-${Math.random().toString(36).slice(2)}`,
  );
}

function assertShellParsesSafely(remoteCmd: string, marker: string): void {
  Bun.spawnSync(['sh', '-c', remoteCmd], { stdout: 'ignore', stderr: 'ignore' });
  expect(existsSync(marker)).toBe(false);
}

describe('quoting — non-shell recipe step fields are injection-safe (real sh -c drive)', () => {
  test('workdir shaped like a shell injection cannot splice a second command via cd', () => {
    const marker = freshMarkerPath();
    const maliciousWorkdir = `/opt/lms'; touch ${marker}; echo '`;
    const steps: RecipeStep[] = [step('noop')];
    const script = buildRunScript(steps, maliciousWorkdir);
    assertShellParsesSafely(script, marker);
  });

  test('healthcheck target shaped like a shell injection cannot splice a second command', () => {
    const marker = freshMarkerPath();
    const maliciousTarget = `app'; touch ${marker}; echo '`;
    const steps: RecipeStep[] = [
      { kind: 'healthcheck', name: 'verify', target: maliciousTarget, timeout: '2s' },
    ];
    const script = buildRunScript(steps, '/opt/lms');
    // healthcheckScript loops until timeout; give the injected marker a chance to fire if unsafe.
    Bun.spawnSync(['sh', '-c', script], { stdout: 'ignore', stderr: 'ignore' });
    expect(existsSync(marker)).toBe(false);
  });

  test('a step name shaped like a shell injection cannot splice a second command via the failure-marker wrapper', () => {
    const marker = freshMarkerPath();
    const maliciousName = `noop'; touch ${marker}; echo '`;
    // run: 'false' forces the step to fail, so the wrapper's echo(marker) branch actually runs.
    const steps: RecipeStep[] = [
      { kind: 'shell', name: maliciousName, run: 'false', mutates: true },
    ];
    const script = buildRunScript(steps, '/opt/lms');
    assertShellParsesSafely(script, marker);
  });

  test('http-probe runs the same hardened curl as http get: bounded, no proxy, http(s) only', () => {
    const script = buildRunScript(
      [
        {
          kind: 'http-probe',
          name: 'probe',
          url: 'http://127.0.0.1:8080/health',
          expect_status: 200,
          retries: 1,
          interval: 0,
        },
      ],
      '/opt/lms',
    );
    expect(script).toContain(`--max-time ${RECIPE_HTTP_PROBE_TIMEOUT_SEC} `);
    expect(script).toContain(`--connect-timeout ${HTTP_CONNECT_TIMEOUT_SEC} `);
    expect(script).toContain(`--noproxy '\\''*'\\''`);
    expect(script).toContain(`--proto '\\''=http,https'\\''`);
  });

  test('http-probe url shaped like a shell injection cannot splice a second command', () => {
    const marker = freshMarkerPath();
    const maliciousUrl = `http://x'; touch ${marker}; echo '`;
    const steps: RecipeStep[] = [
      {
        kind: 'http-probe',
        name: 'probe',
        url: maliciousUrl,
        expect_status: 200,
        retries: 1,
        interval: 0,
      },
    ];
    const script = buildRunScript(steps, '/opt/lms');
    assertShellParsesSafely(script, marker);
  });
});

describe('buildRollbackCommand — injection safety on rollback fields (real sh -c drive)', () => {
  test('previous-tag: a tag shaped like a shell injection cannot splice a second command', () => {
    const marker = freshMarkerPath();
    const recipe = {
      ...loadRecipe('demo', FIXTURE_PATH),
      rollback: { strategy: 'previous-tag' as const, tag: `v1'; touch ${marker}; echo '` },
    };
    const command = buildRollbackCommand(recipe);
    assertShellParsesSafely(command, marker);
  });

  test('compose-file: a file shaped like a shell injection cannot splice a second command', () => {
    const marker = freshMarkerPath();
    const recipe = {
      ...loadRecipe('demo', FIXTURE_PATH),
      rollback: {
        strategy: 'compose-file' as const,
        file: `docker-compose.yml'; touch ${marker}; echo '`,
      },
    };
    const command = buildRollbackCommand(recipe);
    assertShellParsesSafely(command, marker);
  });
});

const V2_FIXTURE_PATH = join(import.meta.dir, 'fixtures', 'deploy.v2-demo.toml');

function packed(...pairs: string[]): string {
  return JSON.stringify(pairs);
}

function opErrorOf(run: () => unknown): OpError {
  try {
    run();
  } catch (err) {
    if (err instanceof OpError) {
      return err;
    }
    throw err;
  }
  throw new Error('expected an OpError, nothing was thrown');
}

function v2Recipe(lines: string[]): string {
  return writeRecipe(['format = 2', 'name = "p"', 'alias = "app-a"', 'workdir = "/tmp"', ...lines]);
}

describe('format 1 — unchanged by format 2', () => {
  test('golden: the demo plan JSON is byte-identical to the pre-format-2 loader', () => {
    const recipe = loadRecipe('demo', FIXTURE_PATH);
    expect(JSON.stringify(planRecipe(bindRecipe(recipe, 'lms-server', null, false)))).toBe(
      GOLDEN_DEMO_PLAN,
    );
    expect(JSON.stringify(planRecipe(recipe))).toBe(GOLDEN_DEMO_PLAN);
  });

  test('(f) a literal ${x} in a format-1 run is not substituted', () => {
    const path = writeRecipe([
      'name = "f1"',
      'alias = "app-a"',
      'workdir = "/opt/app"',
      '[[step]]',
      'name = "a"',
      'kind = "shell"',
      'run = "echo ${x} $${y}"',
    ]);
    const recipe = loadRecipe('f1', path);
    expect(recipe.format).toBe(1);
    const bound = bindRecipe(recipe, 'app-a', null, true);
    expect(bound).toBe(recipe);
    expect(planRecipe(bound).steps[0]?.remote_command).toBe(
      "'sh' '-c' 'cd '\\''/opt/app'\\'' && echo ${x} $${y}'",
    );
  });

  test('a --param given to a format-1 recipe is INVALID_ARGS', () => {
    const err = opErrorOf(() =>
      bindRecipe(loadRecipe('demo', FIXTURE_PATH), 'lms-server', packed('tag=x'), false),
    );
    expect(err.code).toBe('INVALID_ARGS');
    expect(err.message).toContain('format-1 recipes take no params');
  });

  test('--alias on a format-1 recipe must equal its alias', () => {
    expect(buildDeployOpContext('demo', { alias: 'lms-server' }, FIXTURE_PATH).alias).toBe(
      'lms-server',
    );
    const err = opErrorOf(() => buildDeployOpContext('demo', { alias: 'other' }, FIXTURE_PATH));
    expect(err.code).toBe('INVALID_ARGS');
  });
});

describe('format 2 — fixture v2-demo', () => {
  test('loads typed params and a multi-alias header', () => {
    const recipe = loadRecipe('v2-demo', V2_FIXTURE_PATH);
    expect(recipe.format).toBe(2);
    expect(recipe.hosts).toEqual(['smoke-debian', 'smoke-alpine']);
    expect(recipe.params.map((param) => [param.name, param.spec.type, param.default])).toEqual([
      ['tag', 'string', null],
      ['services', 'list', 'api,web'],
      ['settle', 'duration', '5s'],
      ['port', 'int', '8080'],
    ]);
  });

  test('substitutes at plan time: list items as separate quoted words, $${} as a literal, $HOME left alone', () => {
    const recipe = loadRecipe('v2-demo', V2_FIXTURE_PATH);
    const plan = planRecipe(
      bindRecipe(recipe, 'smoke-alpine', packed('tag=v1.2', 'services=api,worker'), false),
    );
    expect(plan.alias).toBe('smoke-alpine');
    const inner = plan.steps.map((step) => step.remote_command);
    expect(inner[0]).toContain("docker compose pull '\\''api'\\'' '\\''worker'\\''");
    expect(inner[1]).toContain(
      "IMAGE_TAG='\\''v1.2'\\'' docker compose up -d --no-deps '\\''api'\\'' '\\''worker'\\'' && echo ${literal} $HOME",
    );
    expect(inner[2]).toContain("sleep '\\''5s'\\''");
    expect(inner[3]).toContain('http://127.0.0.1:8080/health');
  });

  test('the alias must be given for a multi-alias recipe and must be one it names', () => {
    expect(opErrorOf(() => buildDeployOpContext('v2-demo', {}, V2_FIXTURE_PATH)).code).toBe(
      'INVALID_ARGS',
    );
    expect(
      opErrorOf(() => buildDeployOpContext('v2-demo', { alias: 'nope' }, V2_FIXTURE_PATH)).code,
    ).toBe('INVALID_ARGS');
    expect(buildDeployOpContext('v2-demo', { alias: 'smoke-debian' }, V2_FIXTURE_PATH).alias).toBe(
      'smoke-debian',
    );
  });

  test('alias = "*" takes any alias given on the CLI', () => {
    const path = writeRecipe([
      'format = 2',
      'name = "any"',
      'alias = "*"',
      'workdir = "/opt/app"',
      '[[step]]',
      'name = "a"',
      'kind = "shell"',
      'run = "true"',
    ]);
    expect(buildDeployOpContext('any', { alias: 'app-z' }, path).alias).toBe('app-z');
    expect(opErrorOf(() => buildDeployOpContext('any', {}, path)).code).toBe('INVALID_ARGS');
  });
});

describe('format 2 — param value rules', () => {
  test('(a) a value with a space stays one word through shq (real sh drive)', () => {
    const value = 'a  b c';
    const path = v2Recipe([
      '[params.v]',
      'type = "string"',
      'pattern = "^.+$"',
      '[[step]]',
      'name = "show"',
      'kind = "shell"',
      'run = "printf \'[%s]\\\\n\' ${v}"',
    ]);
    const bound = bindRecipe(loadRecipe('p', path), 'app-a', packed(`v=${value}`), true);
    const script = buildRunScript(bound.steps, bound.workdir);
    const result = Bun.spawnSync(['sh', '-c', script], { stdout: 'pipe', stderr: 'ignore' });
    expect(result.stdout.toString()).toBe(`[${value}]\n`);
  });

  test('a value holding any of exec metacharacters is INVALID_ARGS, a list item and a default too', () => {
    const marker = freshMarkerPath();
    const path = v2Recipe([
      '[params.v]',
      'type = "string"',
      'pattern = "^.+$"',
      '[params.l]',
      'type = "list"',
      'items = { type = "string", pattern = "^.+$" }',
      'default = "a"',
      '[[step]]',
      'name = "show"',
      'kind = "shell"',
      'run = "echo ${v} ${l}"',
    ]);
    const recipe = loadRecipe('p', path);
    for (const char of ';&|`$<>(){}[]*?!~#\'"\\') {
      const value = `a${char}b`;
      const err = opErrorOf(() => bindRecipe(recipe, 'app-a', packed(`v=${value}`), false));
      expect({ value, code: err.code }).toEqual({ value, code: 'INVALID_ARGS' });
      expect(err.message).toContain('shell metacharacter');
      expect(
        opErrorOf(() => bindRecipe(recipe, 'app-a', packed('v=ok', `l=x,${value}`), false)).code,
      ).toBe('INVALID_ARGS');
    }
    expect(
      opErrorOf(() => bindRecipe(recipe, 'app-a', packed(`v=$(touch ${marker})`), true)).code,
    ).toBe('INVALID_ARGS');
    expect(existsSync(marker)).toBe(false);
    const badDefault = v2Recipe([
      '[params.v]',
      'type = "string"',
      'pattern = "^.+$"',
      'default = "a;b"',
      '[[step]]',
      'name = "show"',
      'kind = "shell"',
      'run = "echo ${v}"',
    ]);
    expect(() => loadRecipe('p', badDefault)).toThrow(/default is refused.*shell metacharacter/);
  });

  test('(b) a missing required param is INVALID_ARGS naming it', () => {
    const err = opErrorOf(() =>
      bindRecipe(loadRecipe('v2-demo', V2_FIXTURE_PATH), 'smoke-debian', null, false),
    );
    expect(err.code).toBe('INVALID_ARGS');
    expect(err.message).toContain('--param tag=');
  });

  test('(c) a value failing its type or pattern is INVALID_ARGS naming the param and the type', () => {
    const recipe = loadRecipe('v2-demo', V2_FIXTURE_PATH);
    const cases: Array<[string, string]> = [
      ['tag=bad tag', 'string matching'],
      ['port=+80', 'int from 1 to 65535'],
      ['port=080', 'int from 1 to 65535'],
      ['port=70000', 'int from 1 to 65535'],
      ['settle=10d', 'duration'],
      ['settle=25h', 'duration'],
      ['services=api,db', 'one of api, web, worker'],
      ['services=api,,web', 'comma-separated list'],
    ];
    for (const [pair, expected] of cases) {
      const err = opErrorOf(() =>
        bindRecipe(
          recipe,
          'smoke-debian',
          pair.startsWith('tag=') ? packed(pair) : packed('tag=ok', pair),
          false,
        ),
      );
      expect({ pair, code: err.code }).toEqual({ pair, code: 'INVALID_ARGS' });
      const name = pair.slice(0, pair.indexOf('='));
      expect(err.message).toContain(`--param ${name}:`);
      expect(err.message).toContain(expected);
    }
  });

  test('a value starting with -, holding a line break or NUL, or over the byte cap is refused', () => {
    const path = v2Recipe([
      '[params.v]',
      'type = "string"',
      'pattern = "^[\\\\s\\\\S]+$"',
      '[[step]]',
      'name = "a"',
      'kind = "shell"',
      'run = "echo ${v}"',
    ]);
    const recipe = loadRecipe('p', path);
    for (const value of ['-rf', 'a\nb', 'a\rb', 'a\0b', 'x'.repeat(513)]) {
      expect(opErrorOf(() => bindRecipe(recipe, 'app-a', packed(`v=${value}`), false)).code).toBe(
        'INVALID_ARGS',
      );
    }
  });

  test('(d) an unknown --param name is INVALID_ARGS listing the declared names', () => {
    const err = opErrorOf(() =>
      bindRecipe(loadRecipe('v2-demo', V2_FIXTURE_PATH), 'smoke-debian', packed('tga=x'), false),
    );
    expect(err.code).toBe('INVALID_ARGS');
    expect(err.message).toContain("declares no param 'tga'");
    expect(err.extras.hint).toContain('tag, services, settle, port');
  });

  test('a path-under-workdir param is shown in a plan and checked on the host before a run', () => {
    const path = v2Recipe([
      '[params.file]',
      'type = "path-under-workdir"',
      '[[step]]',
      'name = "a"',
      'kind = "shell"',
      'run = "cat ${file}"',
    ]);
    const recipe = loadRecipe('p', path);
    const plan = planRecipe(bindRecipe(recipe, 'app-a', packed('file=conf/app.env'), false));
    expect(plan.steps[0]?.remote_command).toContain("cat '\\''conf/app.env'\\''");
    const bound = bindRecipe(recipe, 'app-a', packed('file=conf/app.env'), true);
    expect(bound.pathChecks).toEqual([{ name: 'file', value: 'conf/app.env' }]);
    const script = buildRunScript(bound.steps, bound.workdir, undefined, bound.pathChecks);
    expect(script.indexOf(PATH_REFUSED_MARKER)).toBeGreaterThan(-1);
    expect(script.indexOf('realpath -e --')).toBeLessThan(script.indexOf('cat '));
    expect(
      opErrorOf(() => bindRecipe(recipe, 'app-a', packed('file=../etc/passwd'), false)).code,
    ).toBe('INVALID_ARGS');
  });
});

function placementRecipe(run: string): string {
  return v2Recipe([
    '[params.v]',
    'type = "string"',
    'pattern = "^.+$"',
    '[[step]]',
    'name = "place"',
    'kind = "shell"',
    `run = ${JSON.stringify(run)}`,
  ]);
}

describe('format 2 — ${name} position rule (load time)', () => {
  test('refuses ${name} where the shell would re-parse it, naming the recipe, step and param', () => {
    const refused: Array<[string, RegExp]> = [
      ['echo "${v}"', /inside "\.\.\."/],
      ['echo "tag=${v} x"', /inside "\.\.\."/],
      ["echo '${v}'", /inside '\.\.\.'/],
      ["printf '%s' 'tag=${v}'", /inside '\.\.\.'/],
      ['echo $(printf %s ${v})', /inside \$\(\.\.\.\)/],
      ['echo `printf %s ${v}`', /inside backticks/],
      ['echo $(( ${v} + 1 ))', /inside \$\(\(\.\.\.\)\)/],
      ['echo $${X:-${v}}', /inside \$\{\.\.\.\}/],
      ["sh -c 'printf %s ${v}'", /inside '\.\.\.'/],
      ['sh -c ${v}', /runs sh -c/],
      ['/bin/bash -lc ${v}', /runs bash -c/],
      ['sudo -u app dash -ec ${v}', /runs dash -c/],
      ['echo ${v} | sh', /runs sh reading its script from stdin/],
      ['eval ${v}', /runs eval/],
      ['ssh other ${v}', /runs ssh/],
      ['echo ${v} | xargs rm', /runs xargs/],
      ['su app -c ${v}', /runs su -c/],
      ['sudo -s ${v}', /runs sudo -s or -i/],
      ['$SHELL -c ${v}', /expansion with -c/],
      ['cat <<EOF ${v}', /heredoc/],
      ["echo 'open ${v}", /inside '\.\.\.'/],
      ["echo ${v} 'open", /unterminated '\.\.\.'/],
      ['echo ${v} "open', /unterminated "\.\.\."/],
      ['echo \\${v}', /backslash right before \$\{v\}/],
      ['echo ${v} \\', /ends with a backslash/],
    ];
    for (const [run, why] of refused) {
      const path = placementRecipe(run);
      let message = 'ACCEPTED';
      try {
        loadRecipe('p', path);
      } catch (err) {
        message = err instanceof Error ? err.message : String(err);
      }
      expect({ run, starts: message.startsWith("recipe 'p' step 'place' run ") }).toEqual({
        run,
        starts: true,
      });
      expect({ run, matches: why.test(message) }).toEqual({ run, matches: true });
    }
  });

  test('accepts ${name} as a plain word, an assignment, glued text, and beside quoted text', () => {
    const accepted: Array<[string, string]> = [
      ['echo ${v}', "echo 'x1'"],
      ['IMAGE_TAG=${v} docker compose up -d', "IMAGE_TAG='x1' docker compose up -d"],
      ['echo app-${v}.tar', "echo app-'x1'.tar"],
      ["printf '%s\\n' \"a b\" ${v} 'c d'", "printf '%s\\n' \"a b\" 'x1' 'c d'"],
      ['echo $(date) ${v} $${HOME} $HOME', "echo $(date) 'x1' ${HOME} $HOME"],
      ['bash ./deploy.sh ${v}', "bash ./deploy.sh 'x1'"],
      ['( cd sub && make ${v} ) > out.log 2>&1', "( cd sub && make 'x1' ) > out.log 2>&1"],
    ];
    for (const [run, rendered] of accepted) {
      const bound = bindRecipe(
        loadRecipe('p', placementRecipe(run)),
        'app-a',
        packed('v=x1'),
        true,
      );
      expect(bound.steps[0]).toMatchObject({ run: rendered });
    }
  });

  test('a field with no ${name} is not scanned, so plain shell text there still loads', () => {
    const path = v2Recipe([
      '[[step]]',
      'name = "s"',
      'kind = "shell"',
      `run = ${JSON.stringify("sh -c 'echo hi' | eval")}`,
    ]);
    expect(loadRecipe('p', path).steps[0]).toMatchObject({ run: "sh -c 'echo hi' | eval" });
  });
});

describe('format 2 — load-time refusals', () => {
  test('(e) ${name} naming an undeclared param names the recipe, the step and the name', () => {
    const path = v2Recipe([
      '[[step]]',
      'name = "deploy-it"',
      'kind = "shell"',
      'run = "echo ${nope}"',
    ]);
    expect(() => loadRecipe('p', path)).toThrow(/recipe 'p' step 'deploy-it' run uses \$\{nope\}/);
  });

  test('${env:KEY} is not a param and stays as written', () => {
    const path = v2Recipe([
      '[[step]]',
      'name = "a"',
      'kind = "shell"',
      'run = "echo ${env:TOKEN}"',
    ]);
    const bound = bindRecipe(loadRecipe('p', path), 'app-a', null, false);
    expect(bound.steps[0]).toMatchObject({ run: 'echo ${env:TOKEN}' });
  });

  test('a string param needs an anchored pattern', () => {
    for (const pattern of ['', '[a-z]+', '^[a-z]+', '[a-z]+$', '^[a-z]+\\\\$']) {
      const path = v2Recipe([
        '[params.v]',
        'type = "string"',
        `pattern = "${pattern}"`,
        '[[step]]',
        'name = "a"',
        'kind = "shell"',
        'run = "echo ${v}"',
      ]);
      expect(() => loadRecipe('p', path)).toThrow(/pattern/);
    }
  });

  test('a list param in a url, a bad default, an unknown field and a bad format are refused', () => {
    const list = v2Recipe([
      '[params.s]',
      'type = "list"',
      'items = { type = "int" }',
      'default = "1"',
      '[[step]]',
      'name = "a"',
      'kind = "http-probe"',
      'url = "http://127.0.0.1:${s}/"',
    ]);
    expect(() => loadRecipe('p', list)).toThrow(/a list fills only a run command/);
    const badDefault = v2Recipe([
      '[params.n]',
      'type = "int"',
      'max = 5',
      'default = 9',
      '[[step]]',
      'name = "a"',
      'kind = "shell"',
      'run = "echo ${n}"',
    ]);
    expect(() => loadRecipe('p', badDefault)).toThrow(/default is refused/);
    const unknown = v2Recipe([
      '[params.n]',
      'type = "int"',
      'pattern = "^1$"',
      '[[step]]',
      'name = "a"',
      'kind = "shell"',
      'run = "echo ${n}"',
    ]);
    expect(() => loadRecipe('p', unknown)).toThrow(/unknown field/);
    const format = writeRecipe([
      'format = 3',
      'alias = "a"',
      'workdir = "/tmp"',
      '[[step]]',
      'name = "a"',
      'kind = "shell"',
      'run = "true"',
    ]);
    expect(() => loadRecipe('p', format)).toThrow(/expected 1 or 2/);
  });
});
