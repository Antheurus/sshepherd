import { SERVICES_TIMEOUT_SEC } from '../limits.ts';
import {
  arg,
  type ComposePsEntry,
  DRY_RUN_ARG,
  readRecord,
  reqStr,
  shapeComposePsEntry,
} from '../op-args.ts';
import { parseHumanBytesPair, parsePercent } from '../parsers/bytes.ts';
import { type PortMapping, parseInspectPorts } from '../parsers/docker-ports.ts';
import { parseSystemctlShow } from '../parsers/systemctl-show.ts';
import { shellJoin, shq } from '../quote.ts';
import { declaredContainers } from '../targets.ts';
import type { OpContext, OpSpec } from '../types.ts';
import { containerEnvSummaryScript, type EnvKeyEntry, parseEnvKeyLines } from './env.ts';

// ---------------------------------------------------------------------------
// services
// ---------------------------------------------------------------------------

interface ServiceEntry {
  id: string;
  name: string;
  image: string;
  state: string;
  health: string | null;
  restart_count: number;
  oom_killed: boolean;
  exit_code: number | null;
  mem_limit_bytes: number | null;
  nano_cpus: number | null;
  oom_score_adj: number | null;
  restart_policy: string | null;
  ports: PortMapping[];
  compose_project: string | null;
  compose_service: string | null;
}

function shapeServiceEntry(raw: unknown): ServiceEntry | null {
  if (typeof raw !== 'object' || raw === null) {
    return null;
  }
  const record = raw as Record<string, unknown>;
  const state = readRecord(record.State);
  const hostConfig = readRecord(record.HostConfig);
  const networkSettings = readRecord(record.NetworkSettings);
  const config = readRecord(record.Config);
  const labels = readRecord(config.Labels);
  const health = readRecord(state.Health);
  const restartPolicy = readRecord(hostConfig.RestartPolicy);

  const memLimit =
    typeof hostConfig.Memory === 'number' && hostConfig.Memory > 0 ? hostConfig.Memory : null;
  const nanoCpus =
    typeof hostConfig.NanoCpus === 'number' && hostConfig.NanoCpus > 0 ? hostConfig.NanoCpus : null;

  return {
    id: typeof record.Id === 'string' ? record.Id.slice(0, 12) : '',
    name: typeof record.Name === 'string' ? record.Name.replace(/^\//, '') : '',
    image: typeof config.Image === 'string' ? config.Image : '',
    state: typeof state.Status === 'string' ? state.Status : 'unknown',
    health: typeof health.Status === 'string' ? health.Status : null,
    restart_count: typeof record.RestartCount === 'number' ? record.RestartCount : 0,
    oom_killed: state.OOMKilled === true,
    exit_code: typeof state.ExitCode === 'number' ? state.ExitCode : null,
    mem_limit_bytes: memLimit,
    nano_cpus: nanoCpus,
    oom_score_adj: typeof hostConfig.OomScoreAdj === 'number' ? hostConfig.OomScoreAdj : null,
    restart_policy: typeof restartPolicy.Name === 'string' ? restartPolicy.Name : null,
    ports: parseInspectPorts(networkSettings.Ports),
    compose_project:
      typeof labels['com.docker.compose.project'] === 'string'
        ? (labels['com.docker.compose.project'] as string)
        : null,
    compose_service:
      typeof labels['com.docker.compose.service'] === 'string'
        ? (labels['com.docker.compose.service'] as string)
        : null,
  };
}

/** One JSON line per container holding exactly the fields `shapeServiceEntry` reads — never
 *  `Config.Env`, whose values a full `docker inspect` would ship to this process, nor a health
 *  probe's output. The two compose labels are copied only when set; `_` closes the object. */
const PS_TEMPLATE = [
  '{"Id":{{json .Id}},"Name":{{json .Name}},"RestartCount":{{json .RestartCount}}',
  '"State":{"Status":{{json .State.Status}},"OOMKilled":{{json .State.OOMKilled}},"ExitCode":{{json .State.ExitCode}},"Health":{{with index .State "Health"}}{"Status":{{json .Status}}}{{else}}null{{end}}}',
  '"HostConfig":{"Memory":{{json .HostConfig.Memory}},"NanoCpus":{{json .HostConfig.NanoCpus}},"OomScoreAdj":{{json .HostConfig.OomScoreAdj}},"RestartPolicy":{"Name":{{json .HostConfig.RestartPolicy.Name}}}}',
  '"NetworkSettings":{"Ports":{{json .NetworkSettings.Ports}}}',
  '"Config":{"Image":{{json .Config.Image}},"Labels":{ {{with index .Config.Labels "com.docker.compose.project"}}"com.docker.compose.project":{{json .}},{{end}}{{with index .Config.Labels "com.docker.compose.service"}}"com.docker.compose.service":{{json .}},{{end}}"_":null}}}',
].join(',');

const servicesPs: OpSpec<ServiceEntry[]> = {
  group: 'services',
  name: 'ps',
  summary:
    'All containers (running + stopped), each entry merged from docker inspect (health/restarts/oom/limits).',
  args: [],
  mutating: false,
  exposes: 'metadata',
  timeoutSec: SERVICES_TIMEOUT_SEC,
  output: 'ndjson',
  buildRemote: () =>
    shellJoin([
      'sh',
      '-c',
      // A missing `docker` binary must surface as COMMAND_FAILED, not a silently empty
      // list — `command -v` guard runs first so the "no containers" and "no docker"
      // cases stay distinguishable (see phase brief §Concerns).
      `command -v docker >/dev/null 2>&1 || exit 127; c=$(docker ps -aq); if [ -n "$c" ]; then docker inspect --type container --format ${shq(PS_TEMPLATE)} $c; fi`,
    ]),
  shape: (parsed) => {
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.map(shapeServiceEntry).filter((entry): entry is ServiceEntry => entry !== null);
  },
};

interface ServiceStatsEntry {
  container: string;
  name: string;
  cpu_percent: number | null;
  mem_used_bytes: number | null;
  mem_limit_bytes: number | null;
  mem_percent: number | null;
  net_rx_bytes: number | null;
  net_tx_bytes: number | null;
  block_read_bytes: number | null;
  block_write_bytes: number | null;
  pids: number | null;
}

function shapeStatsEntry(raw: unknown): ServiceStatsEntry | null {
  if (typeof raw !== 'object' || raw === null) {
    return null;
  }
  const record = raw as Record<string, unknown>;
  const memPair =
    typeof record.MemUsage === 'string'
      ? parseHumanBytesPair(record.MemUsage)
      : { used_bytes: null, limit_bytes: null };
  const netPair =
    typeof record.NetIO === 'string'
      ? parseHumanBytesPair(record.NetIO)
      : { used_bytes: null, limit_bytes: null };
  const blockPair =
    typeof record.BlockIO === 'string'
      ? parseHumanBytesPair(record.BlockIO)
      : { used_bytes: null, limit_bytes: null };
  const pids = typeof record.PIDs === 'string' ? Number.parseInt(record.PIDs, 10) : Number.NaN;

  return {
    container: typeof record.Container === 'string' ? record.Container : '',
    name: typeof record.Name === 'string' ? record.Name : '',
    cpu_percent: typeof record.CPUPerc === 'string' ? parsePercent(record.CPUPerc) : null,
    mem_used_bytes: memPair.used_bytes,
    mem_limit_bytes: memPair.limit_bytes,
    mem_percent: typeof record.MemPerc === 'string' ? parsePercent(record.MemPerc) : null,
    net_rx_bytes: netPair.used_bytes,
    net_tx_bytes: netPair.limit_bytes,
    block_read_bytes: blockPair.used_bytes,
    block_write_bytes: blockPair.limit_bytes,
    pids: Number.isNaN(pids) ? null : pids,
  };
}

const servicesStats: OpSpec<ServiceStatsEntry[]> = {
  group: 'services',
  name: 'stats',
  summary: 'One-shot resource usage snapshot per container, sizes converted to bytes.',
  args: [],
  mutating: false,
  exposes: 'metadata',
  timeoutSec: SERVICES_TIMEOUT_SEC,
  output: 'ndjson',
  buildRemote: () => shellJoin(['docker', 'stats', '--no-stream', '--format', 'json']),
  shape: (parsed) =>
    (parsed as unknown[])
      .map(shapeStatsEntry)
      .filter((entry): entry is ServiceStatsEntry => entry !== null),
};

interface MountEntry {
  type: string;
  source: string;
  destination: string;
  read_only: boolean;
}

interface NetworkEntry {
  name: string;
  ip_address: string | null;
}

interface ServiceInspectDetail extends ServiceEntry {
  started_at: string | null;
  finished_at: string | null;
  cap_add: string[];
  cap_drop: string[];
  privileged: boolean;
  mounts: MountEntry[];
  /** Networks the container is attached to, each with its address (the scrubber masks it). */
  networks: NetworkEntry[];
  /** `Config.Cmd`, argument by argument (the scrubber masks a secret-shaped one). */
  cmd: string[];
  /** `Config.Env` reduced on the host to key names: values never reach this process. Empty unless
   *  the container is declared for the alias in targets.toml, the gate `env keys --container` has. */
  env: EnvKeyEntry[];
}

function shapeNetworks(raw: unknown): NetworkEntry[] {
  return Object.entries(readRecord(raw))
    .map(([name, value]) => {
      const ip = readRecord(value).IPAddress;
      return { name, ip_address: typeof ip === 'string' && ip.length > 0 ? ip : null };
    })
    .sort((a, b) => a.name.localeCompare(b.name));
}

function shapeMount(raw: unknown): MountEntry {
  const mount = readRecord(raw);
  return {
    type: typeof mount.Type === 'string' ? mount.Type : '',
    source: typeof mount.Source === 'string' ? mount.Source : '',
    destination: typeof mount.Destination === 'string' ? mount.Destination : '',
    read_only: mount.RW === false,
  };
}

function shapeInspectDetail(raw: unknown, env: EnvKeyEntry[]): ServiceInspectDetail | null {
  const base = shapeServiceEntry(raw);
  if (!base || typeof raw !== 'object' || raw === null) {
    return null;
  }
  const record = raw as Record<string, unknown>;
  const state = readRecord(record.State);
  const hostConfig = readRecord(record.HostConfig);
  const config = readRecord(record.Config);
  const networkSettings = readRecord(record.NetworkSettings);
  return {
    ...base,
    started_at: typeof state.StartedAt === 'string' ? state.StartedAt : null,
    finished_at: typeof state.FinishedAt === 'string' ? state.FinishedAt : null,
    cap_add: Array.isArray(hostConfig.CapAdd) ? (hostConfig.CapAdd as string[]) : [],
    cap_drop: Array.isArray(hostConfig.CapDrop) ? (hostConfig.CapDrop as string[]) : [],
    privileged: hostConfig.Privileged === true,
    mounts: Array.isArray(record.Mounts) ? record.Mounts.map(shapeMount) : [],
    networks: shapeNetworks(networkSettings.Networks),
    cmd: Array.isArray(config.Cmd)
      ? config.Cmd.filter((part): part is string => typeof part === 'string')
      : [],
    env,
  };
}

/** The inspect document with `Config.Env` left out: a Go template names every field this op reads,
 *  so the container's variables (values included) are never part of what crosses the wire. */
const INSPECT_TEMPLATE = [
  '{"Id":{{json .Id}},"Name":{{json .Name}},"RestartCount":{{json .RestartCount}}',
  '"State":{{json .State}},"HostConfig":{{json .HostConfig}}',
  '"NetworkSettings":{"Ports":{{json .NetworkSettings.Ports}},"Networks":{{json .NetworkSettings.Networks}}}',
  '"Config":{"Image":{{json .Config.Image}},"Labels":{{json .Config.Labels}},"Cmd":{{json .Config.Cmd}}}',
  '"Mounts":{{json .Mounts}}}',
].join(',');

const ENV_SECTION_MARKER = '__ENV__';

/** Whether `env keys --container` may read this container on the op's alias. */
function envDeclared(ctx: OpContext): boolean {
  return declaredContainers(ctx.alias).includes(reqStr(ctx, 'container'));
}

/** The env section is read on the host only for a declared container. */
function inspectScript(container: string, withEnv: boolean): string {
  return [
    `c=${shq(container)}`,
    'command -v docker >/dev/null 2>&1 || exit 127',
    `docker inspect --type container --format ${shq(`${INSPECT_TEMPLATE}{{"\\n"}}`)} -- "$c" || exit $?`,
    ...(withEnv ? [`echo ${ENV_SECTION_MARKER}`, containerEnvSummaryScript('"$c"')] : []),
  ].join('; ');
}

function parseInspectOutput(stdout: string): { inspect: unknown; env: EnvKeyEntry[] } {
  if (stdout.trim().length === 0) {
    return { inspect: null, env: [] };
  }
  const marker = stdout.indexOf(`\n${ENV_SECTION_MARKER}\n`);
  const document = marker === -1 ? stdout : stdout.slice(0, marker);
  const envText = marker === -1 ? '' : stdout.slice(marker + ENV_SECTION_MARKER.length + 2);
  return { inspect: JSON.parse(document), env: parseEnvKeyLines(envText) };
}

const servicesInspect: OpSpec<ServiceInspectDetail[]> = {
  group: 'services',
  name: 'inspect',
  summary:
    'Full inspect detail for one container — cap audit, mounts, ports, networks, cmd, health, exit-137 evidence and env key names (never values) in one call.',
  args: [arg('container', 'positional', true, 'Container name or ID.')],
  mutating: false,
  exposes: 'metadata',
  timeoutSec: SERVICES_TIMEOUT_SEC,
  output: { parse: parseInspectOutput },
  buildRemote: (ctx) =>
    shellJoin(['sh', '-c', inspectScript(reqStr(ctx, 'container'), envDeclared(ctx))]),
  shape: (parsed, ctx) => {
    const { inspect, env } = parsed as ReturnType<typeof parseInspectOutput>;
    const detail = shapeInspectDetail(inspect, envDeclared(ctx) ? env : []);
    return detail === null ? [] : [detail];
  },
};

const servicesComposePs: OpSpec<ComposePsEntry[]> = {
  group: 'services',
  name: 'compose-ps',
  summary: 'docker compose ps for a given compose file, ports parsed into structured objects.',
  args: [arg('file', 'positional', true, 'Path to the docker-compose file on the remote.')],
  mutating: false,
  exposes: 'metadata',
  timeoutSec: SERVICES_TIMEOUT_SEC,
  output: 'ndjson',
  buildRemote: (ctx) =>
    shellJoin(['docker', 'compose', '-f', reqStr(ctx, 'file'), 'ps', '--format', 'json']),
  shape: (parsed) =>
    (parsed as unknown[])
      .map(shapeComposePsEntry)
      .filter((entry): entry is ComposePsEntry => entry !== null),
};

interface HealthcheckLogEntry {
  start: string | null;
  end: string | null;
  exit_code: number | null;
  output: string | null;
}

interface HealthcheckResult {
  status: string;
  failing_streak: number;
  log: HealthcheckLogEntry[];
}

const servicesHealthcheck: OpSpec<HealthcheckResult> = {
  group: 'services',
  name: 'healthcheck',
  summary: 'Container .State.Health status + failing streak + last probe log.',
  args: [arg('container', 'positional', true, 'Container name or ID.')],
  mutating: false,
  exposes: 'content',
  timeoutSec: SERVICES_TIMEOUT_SEC,
  output: 'native-json',
  buildRemote: (ctx) =>
    shellJoin([
      'docker',
      'inspect',
      '--format',
      '{{json .State.Health}}',
      reqStr(ctx, 'container'),
    ]),
  shape: (parsed) => {
    if (parsed === null || typeof parsed !== 'object') {
      return { status: 'none', failing_streak: 0, log: [] };
    }
    const record = parsed as Record<string, unknown>;
    const log = Array.isArray(record.Log) ? (record.Log as unknown[]) : [];
    return {
      status: typeof record.Status === 'string' ? record.Status : 'unknown',
      failing_streak: typeof record.FailingStreak === 'number' ? record.FailingStreak : 0,
      log: log.map((entry) => {
        const e = readRecord(entry);
        return {
          start: typeof e.Start === 'string' ? e.Start : null,
          end: typeof e.End === 'string' ? e.End : null,
          exit_code: typeof e.ExitCode === 'number' ? e.ExitCode : null,
          output: typeof e.Output === 'string' ? e.Output : null,
        };
      }),
    };
  },
};

const servicesSystemctlStatus: OpSpec<ReturnType<typeof parseSystemctlShow>> = {
  group: 'services',
  name: 'systemctl-status',
  summary:
    'systemd unit status via `systemctl show --property=` (portable across systemd versions).',
  args: [arg('unit', 'positional', true, 'systemd unit name.')],
  mutating: false,
  exposes: 'metadata',
  timeoutSec: SERVICES_TIMEOUT_SEC,
  output: 'raw',
  buildRemote: (ctx) =>
    shellJoin([
      'systemctl',
      'show',
      reqStr(ctx, 'unit'),
      '--property=ActiveState,SubState,LoadState,UnitFileState,MainPID,NRestarts,Result',
    ]),
  shape: (parsed) => parseSystemctlShow(parsed as string),
};

const servicesRestart: OpSpec<{ container: string; restarted: boolean }> = {
  group: 'services',
  name: 'restart',
  summary: 'docker restart a container.',
  args: [arg('container', 'positional', true, 'Container name or ID.'), DRY_RUN_ARG],
  mutating: true,
  exposes: 'none',
  timeoutSec: SERVICES_TIMEOUT_SEC,
  output: 'raw',
  buildRemote: (ctx) => shellJoin(['docker', 'restart', '--', reqStr(ctx, 'container')]),
  shape: (_parsed, ctx) => ({ container: reqStr(ctx, 'container'), restarted: true }),
  plan: (ctx) => ({
    remote_command: servicesRestart.buildRemote(ctx),
    undo: `A restart cannot be undone: the container comes back with the same image and config. If it does not come back healthy, read why with sshepherd logs docker ${ctx.alias} ${reqStr(ctx, 'container')}.`,
  }),
};

/** How each systemctl verb is reversed. */
const SYSTEMCTL_UNDO: Record<
  'start' | 'stop' | 'restart' | 'reload',
  (alias: string, unit: string) => string
> = {
  start: (alias, unit) =>
    `sshepherd services systemctl-stop ${alias} ${unit} --yes stops it again.`,
  stop: (alias, unit) =>
    `sshepherd services systemctl-start ${alias} ${unit} --yes starts it again.`,
  restart: (alias, unit) =>
    `A restart cannot be undone; sshepherd services systemctl-status ${alias} ${unit} shows whether it came back.`,
  reload: (alias, unit) =>
    `A reload cannot be undone; to return to the previous config, put it back and reload again (sshepherd services systemctl-status ${alias} ${unit} shows the unit).`,
};

/** One factory for all four systemctl verbs — variation (the verb) is data, not four near-identical OpSpecs. */
function systemctlVerbOp(
  name: string,
  verb: 'start' | 'stop' | 'restart' | 'reload',
): OpSpec<{ unit: string; action: string }> {
  return {
    group: 'services',
    name,
    summary: `systemctl ${verb} a unit.`,
    args: [arg('unit', 'positional', true, 'systemd unit name.'), DRY_RUN_ARG],
    mutating: true,
    exposes: 'none',
    timeoutSec: SERVICES_TIMEOUT_SEC,
    output: 'raw',
    buildRemote: (ctx) => shellJoin(['systemctl', verb, '--', reqStr(ctx, 'unit')]),
    shape: (_parsed, ctx) => ({ unit: reqStr(ctx, 'unit'), action: verb }),
    plan: (ctx) => ({
      remote_command: shellJoin(['systemctl', verb, '--', reqStr(ctx, 'unit')]),
      undo: SYSTEMCTL_UNDO[verb](ctx.alias, reqStr(ctx, 'unit')),
    }),
  };
}

const servicesSystemctlStart = systemctlVerbOp('systemctl-start', 'start');
const servicesSystemctlStop = systemctlVerbOp('systemctl-stop', 'stop');
const servicesSystemctlRestart = systemctlVerbOp('systemctl-restart', 'restart');
const servicesSystemctlReload = systemctlVerbOp('systemctl-reload', 'reload');

export const servicesOps = [
  servicesPs,
  servicesStats,
  servicesInspect,
  servicesComposePs,
  servicesHealthcheck,
  servicesSystemctlStatus,
  servicesRestart,
  servicesSystemctlStart,
  servicesSystemctlStop,
  servicesSystemctlRestart,
  servicesSystemctlReload,
] as OpSpec[];
