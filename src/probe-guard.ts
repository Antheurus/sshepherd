import { PROBE_GUARD_MAX_DEPTH } from './limits.ts';
import { writerProblem } from './ops/exec.ts';
import { type ShellCommand, type ShellWord, scanShell } from './shell-scan.ts';

/** What a read-only check makes of shell text: `writes` are commands sshepherd knows change
 *  something (a probe holding one is refused), `unverified` the ones it cannot vouch for. */
export interface GuardReport {
  writes: string[];
  unverified: string[];
}

/** Builtins and programs that cannot write whatever their arguments; a redirection beside one is
 *  judged on its own. */
const PURE = new Set(
  `: [ [[ true false cd pwd echo printf test exit return read local export unset shift break continue
  wait set umask ulimit shopt sync sleep seq which type basename dirname readlink realpath ls cat head tail wc stat du df free
  uptime uname id whoami nproc lscpu lsblk ps pgrep netstat vmstat iostat mpstat lsof grep egrep
  fgrep zgrep zcat cut tr nl rev column paste comm diff cmp md5sum sha1sum sha256sum getent
  printenv jq`.split(/\s+/),
);

/** Words that open or close a compound command and are followed by the command itself. */
const LEAD_WORDS = new Set(['!', '{', '}', 'if', 'then', 'else', 'elif', 'fi', 'do', 'done']);
const LOOP_LEADS = new Set(['while', 'until']);
/** Compound headers whose words are data, not a program to run. */
const HEADERS = new Set(['for', 'case', 'select', 'function']);

interface Wrapper {
  /** Options whose value is the next word. */
  values: string[];
  /** Plain words before the program (`timeout`'s duration, `flock`'s lock file). */
  operands: number;
}

const WRAPPERS: Record<string, Wrapper> = {
  sudo: { values: ['-u', '-g', '-h', '-p', '-C', '-D', '-r', '-t', '-T', '-U'], operands: 0 },
  doas: { values: ['-u', '-C'], operands: 0 },
  nice: { values: ['-n', '--adjustment'], operands: 0 },
  ionice: { values: ['-c', '-n', '-p'], operands: 0 },
  timeout: { values: ['-s', '--signal', '-k', '--kill-after'], operands: 1 },
  nohup: { values: [], operands: 0 },
  setsid: { values: [], operands: 0 },
  stdbuf: { values: ['-i', '-o', '-e'], operands: 0 },
  env: { values: ['-u', '--unset', '-C', '--chdir'], operands: 0 },
  xargs: { values: ['-n', '-P', '-I', '-d', '-E', '-L', '-s', '-a'], operands: 0 },
  flock: { values: ['-w', '--timeout', '-E'], operands: 1 },
  chroot: { values: [], operands: 1 },
  time: { values: [], operands: 0 },
  exec: { values: ['-a'], operands: 0 },
  command: { values: [], operands: 0 },
};

const SHELL_PROGRAMS = new Set(['sh', 'bash', 'dash', 'ash', 'zsh', 'ksh']);

/** Programs that change the host on every run and that `writerProblem` does not name. */
const ALWAYS_WRITES = new Set(
  `reboot shutdown poweroff halt useradd userdel usermod groupadd groupdel passwd chpasswd mkfs
  mkswap swapon swapoff rsync scp`.split(/\s+/),
);

const SQL_WRITE =
  /\b(?:insert\s+into|update\s+[\w."`]+\s+set|delete\s+from|drop\s+(?:table|database|schema|view|index|role|user|function|sequence|type)|truncate\s+|alter\s+(?:table|database|schema|role|user|system|sequence|index)|create\s+(?:or\s+replace\s+)?(?:table|database|schema|view|index|role|user|function|sequence|type|extension)|grant\s+[\w, ]+\s+on|revoke\s+[\w, ]+\s+on|vacuum\s+full)\b/i;

const set = (words: string): Set<string> => new Set(words.split(' '));

interface Verbs {
  /** Global options whose value is the next word, so it is not read as the verb. */
  values: string[];
  writes: Set<string>;
  reads: Set<string>;
}

const GIT: Verbs = {
  values: ['-C', '-c', '--git-dir', '--work-tree', '--namespace'],
  writes: set(
    'push commit pull fetch merge rebase reset checkout switch restore clean add rm mv apply am cherry-pick revert gc prune clone init',
  ),
  reads: set('status log diff show rev-parse describe ls-files ls-remote ls-tree rev-list blame'),
};

const DOCKER: Verbs = {
  values: ['--config', '-c', '--context', '-H', '--host', '-l', '--log-level'],
  writes: set(
    'restart stop start kill rm rmi run create pull push build load import commit tag update pause unpause rename',
  ),
  reads: set('ps logs inspect images stats top port version info events history diff'),
};

const COMPOSE: Verbs = {
  values: ['-f', '--file', '-p', '--project-name', '--env-file', '--profile', '--ansi'],
  writes: set(
    'up down restart start stop kill rm pull push build create run pause unpause scale cp watch',
  ),
  reads: set('ps logs config images top port ls version events'),
};

const DOCKER_OBJECTS = set('system volume network image container builder buildx secret stack');
const DOCKER_OBJECT_WRITES = set(
  'prune rm remove create connect disconnect pull push tag build load restart stop start kill update deploy',
);
const DOCKER_OBJECT_READS = set('ls list inspect df ps logs top stats history');

const SYSTEMCTL: Verbs = {
  values: ['-n', '-o', '-p', '-t', '-H', '-M', '--lines', '--output', '--type', '--state'],
  writes: set(
    'start stop restart reload try-restart reload-or-restart enable disable mask unmask daemon-reload daemon-reexec kill reboot poweroff halt edit set-property reset-failed isolate link revert',
  ),
  reads: set(
    'status is-active is-enabled is-failed is-system-running show cat list-units list-unit-files list-timers list-sockets list-dependencies',
  ),
};

const KUBECTL: Verbs = {
  values: ['-n', '--namespace', '--context', '--kubeconfig'],
  writes: set(
    'apply delete patch scale edit create replace cp drain cordon uncordon label annotate set',
  ),
  reads: set('get describe logs top version explain api-resources'),
};

const PACKAGES: Verbs = {
  values: [],
  writes: set(
    'install remove purge update upgrade dist-upgrade autoremove add del uninstall ci publish require',
  ),
  reads: set('list show search info policy ls outdated view'),
};

const PM2: Verbs = {
  values: [],
  writes: set('start stop restart reload delete kill save startup flush'),
  reads: set('list ls status show describe jlist'),
};

const SUPERVISOR: Verbs = {
  values: ['-c'],
  writes: set('start stop restart reload update add remove shutdown signal'),
  reads: set('status avail pid version'),
};

const VERB_PROGRAMS: Record<string, Verbs> = {
  git: GIT,
  systemctl: SYSTEMCTL,
  kubectl: KUBECTL,
  apt: PACKAGES,
  'apt-get': PACKAGES,
  dnf: PACKAGES,
  yum: PACKAGES,
  apk: PACKAGES,
  npm: PACKAGES,
  pnpm: PACKAGES,
  yarn: PACKAGES,
  bun: PACKAGES,
  pip: PACKAGES,
  pip3: PACKAGES,
  composer: PACKAGES,
  pm2: PM2,
  supervisorctl: SUPERVISOR,
};

const ARTISAN_WRITES =
  /^(?:migrate(?::(?!status).*)?|db:(?:seed|wipe)|down|up|queue:(?:restart|flush|clear|retry|forget)|[\w-]+:(?:clear|cache|prune))$/;

const programName = (word: string): string => word.slice(word.lastIndexOf('/') + 1);

/** `program verb` for a message, the verb only when it is shaped like one: a reason names programs
 *  and verbs, never an argument's value (an inline script, a URL). */
const named = (program: string, verb: string): string =>
  /^[a-z][\w:-]{0,31}$/i.test(verb) ? `${program} ${verb}` : program;

/** The index of the first word of `args` that is not an option or an option's value. */
function verbAt(args: string[], values: string[]): number {
  let at = 0;
  while (at < args.length && (args[at] ?? '').startsWith('-')) {
    at += values.includes(args[at] ?? '') ? 2 : 1;
  }
  return at;
}

const wordsOf = (words: string[]): ShellWord[] => words.map((text) => ({ text, dynamic: false }));

class Guard {
  readonly writes = new Set<string>();
  readonly unverified = new Set<string>();

  script(source: string, depth: number): void {
    if (depth > PROBE_GUARD_MAX_DEPTH) {
      this.unverified.add('shell nested too deeply to read');
      return;
    }
    const scan = scanShell(source, PROBE_GUARD_MAX_DEPTH);
    if (!scan.complete) {
      this.unverified.add('a quote, substitution or heredoc that never closes');
    }
    for (const command of scan.commands) {
      this.command(command, depth);
    }
  }

  private command(command: ShellCommand, depth: number): void {
    for (const { op, target } of command.redirects) {
      const duplicates = op === '>&' && /^(?:\d+|-)$/.test(target.text);
      const reads = op.startsWith('<') && op !== '<>';
      if (!reads && !duplicates && !/^\/dev\/(?:null|stdout|stderr)$/.test(target.text)) {
        this.writes.add(`redirects output into a file (${op})`);
      }
    }
    this.argv(command.words, command.stdin, depth);
  }

  private argv(words: ShellWord[], stdin: string[], depth: number): void {
    let at = 0;
    for (;;) {
      const word = words[at]?.text;
      if (word === undefined) {
        return;
      }
      if (HEADERS.has(word)) {
        return;
      }
      if (LEAD_WORDS.has(word) || LOOP_LEADS.has(word) || /^[A-Za-z_]\w*\+?=/.test(word)) {
        at += 1;
        continue;
      }
      break;
    }
    const head = words[at] as ShellWord;
    if (head.dynamic) {
      this.unverified.add('a program named at run time');
      return;
    }
    const program = programName(head.text);
    const rest = words.slice(at + 1);
    const wrapper = Object.hasOwn(WRAPPERS, program) ? WRAPPERS[program] : undefined;
    if (wrapper !== undefined) {
      this.wrapped(program, wrapper, rest, stdin, depth);
      return;
    }
    this.program(
      program,
      words.slice(at).map((w) => w.text),
      stdin,
      depth,
    );
  }

  private wrapped(
    name: string,
    wrapper: Wrapper,
    rest: ShellWord[],
    stdin: string[],
    depth: number,
  ): void {
    if (name === 'command' && /^-[vV]$/.test(rest[0]?.text ?? '')) {
      return;
    }
    let at = 0;
    let operands = wrapper.operands;
    while (at < rest.length) {
      const item = rest[at]?.text ?? '';
      if (name === 'flock' && item === '-c') {
        this.script(rest[at + 1]?.text ?? '', depth + 1);
        return;
      }
      if (item.startsWith('-')) {
        at += wrapper.values.includes(item) ? 2 : 1;
      } else if (name === 'env' && item.includes('=')) {
        at += 1;
      } else if (operands > 0) {
        operands -= 1;
        at += 1;
      } else {
        break;
      }
    }
    if (at < rest.length) {
      this.argv(rest.slice(at), stdin, depth);
    }
  }

  private program(program: string, argv: string[], stdin: string[], depth: number): void {
    const args = argv.slice(1);
    if (PURE.has(program)) {
      return;
    }
    if (SHELL_PROGRAMS.has(program)) {
      const flag = args.findIndex((item) => /^-[A-Za-z]*c[A-Za-z]*$/.test(item));
      if (flag !== -1) {
        this.script(args[flag + 1] ?? '', depth + 1);
      } else if (stdin.length > 0) {
        this.script(stdin.join('\n'), depth + 1);
      } else {
        this.unverified.add(`${program} running a script sshepherd does not read`);
      }
      return;
    }
    if (program === 'trap') {
      this.script(args[0] ?? '', depth + 1);
      return;
    }
    if (program === 'eval') {
      this.script(args.join(' '), depth + 1);
      this.unverified.add('eval');
      return;
    }
    if (ALWAYS_WRITES.has(program) || program.startsWith('mkfs.')) {
      this.writes.add(`runs ${program}, which changes the host`);
      return;
    }
    if (program === 'docker' || program === 'docker-compose') {
      this.docker(program, args, depth);
      return;
    }
    const known = writerProblem(argv);
    if (known !== null) {
      this.writes.add(known);
      return;
    }
    const verbs = Object.hasOwn(VERB_PROGRAMS, program) ? VERB_PROGRAMS[program] : undefined;
    if (verbs !== undefined) {
      this.verb(program, verbs, args);
      return;
    }
    this.special(program, args, stdin, depth);
  }

  private verb(label: string, verbs: Verbs, args: string[]): void {
    const verb = args[verbAt(args, verbs.values)] ?? '';
    if (verbs.writes.has(verb)) {
      this.writes.add(`runs ${label} ${verb}, which changes something`);
    } else if (!verbs.reads.has(verb)) {
      this.unverified.add(named(label, verb));
    }
  }

  private docker(program: string, args: string[], depth: number): void {
    let verbs = program === 'docker' ? DOCKER : COMPOSE;
    let label = program;
    let rest = args.slice(verbAt(args, verbs.values));
    if (label === 'docker' && rest[0] === 'compose') {
      verbs = COMPOSE;
      label = 'docker compose';
      rest = rest.slice(1);
      rest = rest.slice(verbAt(rest, verbs.values));
    } else if (label === 'docker' && DOCKER_OBJECTS.has(rest[0] ?? '')) {
      const object = rest[0] as string;
      const verb = rest[1] ?? '';
      if (object === 'container' && !DOCKER_OBJECT_READS.has(verb)) {
        rest = rest.slice(1);
      } else {
        if (DOCKER_OBJECT_WRITES.has(verb)) {
          this.writes.add(`runs docker ${object} ${verb}, which changes something`);
        } else if (!DOCKER_OBJECT_READS.has(verb)) {
          this.unverified.add(named(`docker ${object}`, verb));
        }
        return;
      }
    }
    if (rest[0] === 'exec') {
      const inner = rest.slice(1);
      const target = verbAt(inner, [
        '-e',
        '--env',
        '-u',
        '--user',
        '-w',
        '--workdir',
        '--env-file',
        '--index',
        '--detach-keys',
      ]);
      this.argv(wordsOf(inner.slice(target + 1)), [], depth + 1);
      return;
    }
    this.verb(label, verbs, rest);
  }

  private special(program: string, args: string[], stdin: string[], depth: number): void {
    const has = (pattern: RegExp): boolean => args.some((item) => pattern.test(item));
    const writes = (what: string): void => {
      this.writes.add(`runs ${program} ${what}`);
    };
    switch (program) {
      case 'psql':
      case 'mysql':
      case 'mariadb':
      case 'sqlite3': {
        if (SQL_WRITE.test([...args, ...stdin].join('\n'))) {
          writes('with SQL that writes');
        } else {
          this.unverified.add(`${program} (SQL is not run read-only here)`);
        }
        return;
      }
      case 'sed':
        if (has(/^(?:--in-place|-[A-Za-z]*i)/)) {
          writes('-i, which edits files in place');
        } else if (!(args[0] === '-n' && /^[\d$,]+p$/.test(args[1] ?? ''))) {
          this.unverified.add('sed (a script can write files)');
        }
        return;
      case 'sort':
        if (has(/^(?:--output|-[A-Za-z]*o)/)) {
          writes('-o, which writes a file');
        }
        return;
      case 'uniq':
        if (args.filter((item) => !item.startsWith('-')).length > 1) {
          writes('with an output file');
        }
        return;
      case 'find':
        this.find(args, depth);
        return;
      case 'curl':
        this.curl(args);
        return;
      case 'date':
        if (has(/^(?:-s|--set)/)) {
          writes('-s, which sets the clock');
        }
        return;
      case 'hostname':
        if (args.some((item) => !item.startsWith('-'))) {
          writes('with a name, which renames the host');
        }
        return;
      case 'ss':
        if (has(/^(?:--kill|-[A-Za-z]*K)/)) {
          writes('-K, which closes sockets');
        }
        return;
      case 'journalctl':
        if (has(/^--(?:vacuum|rotate|flush|sync|relinquish|setup-keys|update-catalog)/)) {
          writes('with an option that changes the journal');
        }
        return;
      case 'dmesg':
        if (has(/^(?:-[A-Za-z]*[Cc]|--clear|--read-clear|-n|--console)/)) {
          writes('with an option that clears or reconfigures the kernel log');
        }
        return;
      case 'sysctl':
        if (has(/^(?:-w|--write|-p|--load|--system)|=/)) {
          writes('with a setting, which changes the kernel');
        }
        return;
      case 'ip':
        if (has(/^(?:add|del|delete|set|flush|replace|change|append)$/)) {
          writes('with a change verb');
        }
        return;
      case 'crontab':
        if (!args.includes('-l')) {
          writes('without -l, which replaces or removes a crontab');
        }
        return;
      case 'service':
        if (/^(?:start|stop|restart|reload|force-reload)$/.test(args[1] ?? '')) {
          writes(`${args[1]}, which changes a service`);
        } else if (args[1] !== 'status' && args[0] !== '--status-all') {
          this.unverified.add(named('service', args[1] ?? ''));
        }
        return;
      case 'nginx':
        if (args.includes('-s')) {
          writes('-s, which signals the server');
        } else if (!has(/^-[tTvV]$/)) {
          writes('without -t, which starts a server');
        }
        return;
      case 'redis-cli':
        if (has(/^(?:del|unlink|set|flushall|flushdb|expire|rename|shutdown)$/i)) {
          writes('with a command that changes data');
        } else {
          this.unverified.add('redis-cli');
        }
        return;
      case 'php':
        if (args[0] === 'artisan' && ARTISAN_WRITES.test(args[1] ?? '')) {
          writes(`artisan ${args[1]}, which changes the application`);
        } else {
          this.unverified.add(args[0] === 'artisan' ? named('php artisan', args[1] ?? '') : 'php');
        }
        return;
      default:
        this.unverified.add(program);
    }
  }

  private find(args: string[], depth: number): void {
    for (let at = 0; at < args.length; at += 1) {
      const item = args[at] ?? '';
      if (item === '-delete' || /^-f(?:print0?|printf|ls)$/.test(item)) {
        this.writes.add(`runs find ${item}, which changes files`);
      } else if (/^-(?:exec|execdir|ok|okdir)$/.test(item)) {
        const end = args.findIndex((word, index) => index > at && (word === ';' || word === '+'));
        this.argv(wordsOf(args.slice(at + 1, end === -1 ? args.length : end)), [], depth + 1);
        at = end === -1 ? args.length : end;
      }
    }
  }

  private curl(args: string[]): void {
    for (const [index, item] of args.entries()) {
      const next = args[index + 1] ?? '';
      const long = /^--([a-z0-9.-]+)(?:=(.*))?$/.exec(item);
      const short = long === null ? /^-([A-Za-z#]+)(.*)$/.exec(item) : null;
      if (long !== null) {
        const [, name = '', glued] = long;
        const value = glued ?? next;
        if (/^(?:data|form|json|upload-file)/.test(name)) {
          this.writes.add(`runs curl --${name}, which sends data`);
        } else if (name === 'request' && !/^(?:GET|HEAD|OPTIONS)$/i.test(value)) {
          this.writes.add(`runs curl --request ${value}, which changes something`);
        } else if (
          /^(?:output|cookie-jar|dump-header|trace|trace-ascii|stderr)$/.test(name) &&
          value !== '/dev/null' &&
          value !== '-'
        ) {
          this.writes.add(`runs curl --${name}, which writes a file`);
        } else if (/^(?:remote-name|remote-name-all|config|expand-)/.test(name)) {
          this.unverified.add(`curl --${name}`);
        }
      } else if (short !== null) {
        const letters = short[1] ?? '';
        const at = [...letters].findIndex((letter) => 'oXDcdFTKHAebmuwxrC'.includes(letter));
        const flags = at === -1 ? letters : letters.slice(0, at);
        if (flags.includes('O')) {
          this.writes.add('runs curl -O, which writes a file');
        }
        if (at === -1) {
          continue;
        }
        const letter = letters[at] as string;
        const glued = `${letters.slice(at + 1)}${short[2] ?? ''}`;
        const value = glued === '' ? next : glued;
        if ('dFT'.includes(letter)) {
          this.writes.add(`runs curl -${letter}, which sends data`);
        } else if (letter === 'X' && !/^(?:GET|HEAD|OPTIONS)$/i.test(value)) {
          this.writes.add(`runs curl -X ${value}, which changes something`);
        } else if ('oDc'.includes(letter) && value !== '/dev/null' && value !== '-') {
          this.writes.add(`runs curl -${letter}, which writes a file`);
        } else if (letter === 'K') {
          this.unverified.add('curl -K');
        }
      }
    }
  }
}

/** Judges shell text a probe or a lint rule wants to know about: it reads the text only, so it
 *  catches mistakes, never a script built to hide what it does. */
export function guardShell(source: string): GuardReport {
  const guard = new Guard();
  guard.script(source, 0);
  return { writes: [...guard.writes], unverified: [...guard.unverified] };
}
