/** Every timeout and cap sshepherd applies, one number each with its reason. Per-op defaults
 *  are what an op gets with no `--timeout`; `MAX_TIMEOUT_SEC` bounds any override. */

/** Cheap read-only probes (uptime, listing, one-shot status) finish well inside this. */
export const DEFAULT_TIMEOUT_SEC = 12;
/** `docker logs` / `journalctl` tails over a busy host. */
export const LOG_TIMEOUT_SEC = 20;
/** One file read/write through the allowlist (hash + base64 round trip). */
export const FILE_TIMEOUT_SEC = 25;
/** `check` ops: `du` and `docker system df` on a large volume need headroom. */
export const CHECK_TIMEOUT_SEC = 30;
/** `services` ops: a compose/systemd restart waits for the unit to settle. */
export const SERVICES_TIMEOUT_SEC = 20;
/** `db` ops: a catalog query or EXPLAIN over a loaded container exec. */
export const DB_TIMEOUT_SEC = 60;
/** `hosts test` is a liveness probe — a host that cannot echo in 10 s is down for our purposes. */
export const HOSTS_TEST_TIMEOUT_SEC = 10;
/** `deploy run`/`migrate`/`rollback`: a whole recipe (pull, build, up, health check). */
export const DEPLOY_TIMEOUT_SEC = 300;
/** Ceiling for any `--timeout`: room for a slow one-off migration, low enough that a typo
 *  (`--timeout 9999999999`) cannot hold a session open for days. */
export const MAX_TIMEOUT_SEC = 3_600;
/** ssh `-o ConnectTimeout`: an unreachable host fails in 10 s instead of the OS's ~2 min. */
export const CONNECT_TIMEOUT_SEC = 10;
/** How long an idle ControlMaster stays up after the last invocation, so back-to-back
 *  `sshepherd` calls reuse one authenticated connection (5 min of agent-driven work). */
export const CONTROL_PERSIST_SEC = 300;
/** Grace between the remote `timeout` TERM and its KILL. */
export const KILL_AFTER_SEC = 10;
/** Partial stdout returned with a `COMMAND_TIMEOUT` — 64 KiB keeps an envelope readable. */
export const MAX_PARTIAL_STDOUT_CHARS = 65_536;
/** Hard ceiling on stdout read from one ssh call. Past it the client is killed (or, for a
 *  mutating op, the rest is drained unread): 2 MiB is far more than any envelope can carry,
 *  low enough that a runaway `docker logs` cannot exhaust the process. */
export const MAX_STDOUT_BYTES = 2 * 1_024 * 1_024;
/** Largest file `files download` fetches; the remote side refuses anything bigger before sending. */
export const DOWNLOAD_MAX_BYTES = 10_485_760;
/** `files download`'s own stdout read ceiling, in place of `MAX_STDOUT_BYTES`: the base64 of a
 *  `DOWNLOAD_MAX_BYTES` file (13,981,016 bytes) plus 64 bytes for the `__OK__:<size>` header line.
 *  The payload goes to a local file, never into the envelope, so it does not compete with `--max-bytes`. */
export const DOWNLOAD_MAX_STDOUT_BYTES = Math.ceil(DOWNLOAD_MAX_BYTES / 3) * 4 + 64;
/** One log or tail line, cut after the scrubber: 4 KiB holds a stack-trace frame or a JSON log
 *  record, while a 100 KB minified blob on one line can no longer crowd out every other line. */
export const MAX_LINE_BYTES = 4_096;
/** `session_id` kept in an audit row: a UUID is 36 chars, 128 leaves room for any client's id
 *  format without letting an arbitrary env value bloat every row. */
export const MAX_SESSION_ID_CHARS = 128;
/** Default size of the JSON an invocation prints (`--max-bytes`): 64 KiB is roughly 16k tokens,
 *  the most an agent can usefully read from one call. */
export const DEFAULT_MAX_BYTES = 65_536;
/** Lowest `--max-bytes`: leaves room for the error block (2 KiB stderr tail, hint, next, sql_error). */
export const MIN_MAX_BYTES = 8_192;
/** Highest `--max-bytes`: nothing larger than the transport read ceiling can exist anyway. */
export const CEILING_MAX_BYTES = MAX_STDOUT_BYTES;
/** `--tail N` on any op: 5,000 lines already exceed `DEFAULT_MAX_BYTES` for typical log lines. */
export const MAX_TAIL_LINES = 5_000;
/** `--limit N` ceiling: more items than this cannot fit under `CEILING_MAX_BYTES` anyway. */
export const MAX_LIMIT_ITEMS = 100_000;
/** Audit log rotates when the active file reaches 50 MiB: ~250k rows, months of agent use. */
export const AUDIT_ROTATE_BYTES = 50 * 1_024 * 1_024;
/** Files kept including the active one (active + 4 archives = at most 250 MiB on disk). */
export const AUDIT_KEEP_FILES = 5;
/** `audit tail` rows when `--n` is absent. */
export const DEFAULT_AUDIT_TAIL = 50;
/** `audit tail --n` ceiling: 1,000 rows of ~500 bytes fit under `DEFAULT_MAX_BYTES` x 8. */
export const MAX_AUDIT_TAIL = 1_000;
/** A dotless target hostname shorter than this (`db`, `app`, `web1`) is not masked as a bare word:
 *  it is too common a word to mask in prose, and on its own it names no reachable machine. */
export const MIN_BARE_HOSTNAME_CHARS = 6;
/** A target user name shorter than this is not masked: two letters match too much (`id`, `pi`
 *  aside, nothing real is that short) and say nothing about who connects. */
export const MIN_MASKED_USER_CHARS = 3;
/** `recipe lint` reads a literal run shorter than this as no secret: shorter ones are flags, ports
 *  and words. */
export const MIN_SECRET_CHARS = 6;
/** Blanks allowed between an identity keyword and its value (`for  opsuser`, `-p   2222`): a
 *  bound keeps the context rules linear on a line of spaces; real output never pads more than 8. */
export const MAX_IDENTITY_GAP_CHARS = 8;
/** How far a psql error's type name may run (`invalid input syntax for type <t>: "`): Postgres caps
 *  an identifier at 63 bytes, and a multi-word type (`timestamp with time zone`) is far shorter, so
 *  64 holds every real one while a long line with no `: "` is never rescanned past it. */
export const MAX_PSQL_TYPE_NAME_CHARS = 64;
/** How many assignments deep a value is searched for another one: `CMD="--opt=--password=v"` is
 *  two, `K8S_ARGS=--set=env=JAVA_OPTS=-Ddb.password=v` four, and a secret query parameter in a URL
 *  nested in another URL's query (`CB=https://a/?r=https://b/?token=v`) counts each `https:` too.
 *  8 doubles the deepest real one seen; each level rescans only its own value, so the cost grows
 *  with the cap, never with the chain (a 200,000-deep `a=b=c=...` chain stays linear). */
export const MAX_NESTED_ASSIGNMENT_DEPTH = 8;
/** How far past `user@` the scrubber reads to decide it is a login (`app@web-01`) and not a
 *  version or digest (`app@2.0.0`): 253 is the longest DNS name, and the bound keeps it linear. */
export const MAX_HOSTNAME_CHARS = 253;
/** Hex digits allowed between the last non-hex letter of a `word:` and an IPv6 literal after it
 *  (`src:` has 2, `ipv6:` 1): 16 covers every real label, and the bound keeps the lookbehind linear. */
export const MAX_LABEL_HEX_TAIL_CHARS = 16;
/** `--grep` pattern on a `logs *` op: 512 characters holds any real regular expression an agent
 *  writes, while a pasted log line or a runaway generator cannot ride in as a "pattern". */
export const MAX_GREP_PATTERN_CHARS = 512;
/** `--context N` lines either side of a `--grep` match: 20 shows a stack trace's surroundings and
 *  still fits `--max-lines` several times over. */
export const MAX_LOG_CONTEXT_LINES = 20;
/** `--max-lines` on a `logs *` op when absent: 500 lines of typical log output is about the 64 KiB
 *  `DEFAULT_MAX_BYTES`, so the line bound and the byte bound bite at the same place. */
export const DEFAULT_LOG_MAX_LINES = 500;
/** Lines a `logs *` op scans for a `--grep` match when `--tail` is absent: 200,000 lines is tens of
 *  MiB, read by a niced process inside `LOG_TIMEOUT_SEC`; past it the newest matches still win. */
export const LOG_GREP_SCAN_LINES = 200_000;
/** `nice -n` of every `check *` and `logs *` remote command: 10 yields to the host's real work
 *  without starving the probe (19 can wait minutes on a busy box). `ionice -c3` goes with it. */
export const HEAVY_NICE_LEVEL = 10;
/** One network stage of `hosts test --diagnose` (dns, tcp, banner): 5 s is past any healthy
 *  answer, so a stage that is still silent is the hang being looked for. */
export const DIAGNOSE_STAGE_TIMEOUT_SEC = 5;
/** The ssh login of `hosts test --diagnose` (auth + echo): `CONNECT_TIMEOUT_SEC` for the
 *  connection plus the same again for key exchange and the echo. */
export const DIAGNOSE_SSH_TIMEOUT_SEC = 20;
/** Upper edges of the coarse `length_bucket` an env key reports (`0`, `1-8`, `9-32`, `33+`): three
 *  cuts are enough to tell a flag from a token from a connection string, too few for a length to
 *  single out one value. */
export const ENV_LENGTH_BUCKET_BOUNDS = [8, 32] as const;
/** `files grep` pattern: a regex longer than this is a pasted blob, not a search; 256 holds any
 *  real alternation of log markers. */
export const MAX_FILES_GREP_PATTERN_CHARS = 256;
/** `files find --name` glob: file names are at most 255 bytes, a glob over half that is already odd. */
export const MAX_FIND_NAME_CHARS = 128;
/** Matching lines `files grep` returns (the remote stops one past it to say `truncated`): 500 lines
 *  of typical log text fit under `DEFAULT_MAX_BYTES`. */
export const MAX_GREP_MATCH_LINES = 500;
/** Paths `files find` returns, same ceiling and reason as `MAX_GREP_MATCH_LINES`. */
export const MAX_FIND_RESULTS = 500;
/** `files grep --context`: five lines either side shows the surrounding stack frame; more is `files head`. */
export const MAX_GREP_CONTEXT_LINES = 5;
/** `files head` lines when `--n` is absent: the top of a file (imports, a config header) is a screen long. */
export const DEFAULT_HEAD_LINES = 100;
/** `files head --n` ceiling, the same as `MAX_TAIL_LINES`. */
export const MAX_HEAD_LINES = 5_000;
/** `db query`/`describe`/`count`/`migrations`: server-side `statement_timeout`. Postgres cancels a
 *  runaway statement itself (an unindexed scan, a cross join), so the backend stops working instead
 *  of running on after the ssh session is gone. */
export const DB_STATEMENT_TIMEOUT_SEC = 60;
/** Room between `statement_timeout` and the ssh budget for the connect, `docker exec`, psql startup
 *  and the result transfer, so the database's own cancel fires first and names its cause. */
export const DB_STATEMENT_GRACE_SEC = 15;
/** `db query`'s ssh budget: the statement limit plus its grace (75 s). */
export const DB_QUERY_TIMEOUT_SEC = DB_STATEMENT_TIMEOUT_SEC + DB_STATEMENT_GRACE_SEC;
/** `lock_timeout` on every bounded db read: a read queued behind a migration's lock gives up in 2 s
 *  instead of waiting with it and blocking every query that queues behind the read. */
export const DB_LOCK_TIMEOUT_SEC = 2;
/** Rows `db query` returns when `--max-rows` is absent: 500 rows of a typical table already fill
 *  `DEFAULT_MAX_BYTES`; past it the envelope says `truncated: true`. */
export const DB_QUERY_ROW_LIMIT = 500;
/** `db query --max-rows` ceiling: 10,000 narrow rows are about 1 MiB, inside `MAX_STDOUT_BYTES`. */
export const DB_QUERY_MAX_ROWS = 10_000;
/** Rows `db migrations` returns per migrations table, newest first: the recent history is what
 *  says whether a deploy applied, and 50 rows stay far under `DEFAULT_MAX_BYTES`. */
export const DB_MIGRATIONS_LIMIT = 50;
/** `temp_file_limit` the read-only role SQL sets (superuser-only, so the role cannot lift it): one
 *  unbounded sort spilled 2 GB in 5 s on a shared database; 256 MiB fits any sensible ad hoc read. */
export const DB_RO_ROLE_TEMP_FILE_LIMIT_MB = 256;
/** A reused ControlMaster older than this gets a fresh strict host-key check first (one key
 *  exchange, no authentication): a master authenticates once, so a key that changed or left
 *  known_hosts would otherwise go unseen while it lives. 300 s is `CONTROL_PERSIST_SEC`'s idle life,
 *  so a busy master is rechecked about as often as an idle one would be reopened. */
export const MASTER_HOST_KEY_RECHECK_SEC = 300;
/** `tunnel open` waits this long for ssh to authenticate and set up the forward, or to exit: the
 *  connect limit plus 5 s for the key exchange and the forward request. */
export const TUNNEL_OPEN_WAIT_SEC = CONNECT_TIMEOUT_SEC + 5;
/** Lines a lone private-key END (its BEGIN cut off) looks back for the body lines its own log prefix
 *  wrote, skipping other writers' lines in between: an 8192-bit RSA key is about 100 body lines, and
 *  400 leaves room for three interleaved lines per body line while keeping the pass linear. */
export const MAX_PEM_LONE_END_SCAN_LINES = 400;
/** Bytes a `logs *` page read forward from `--since` may print: whole lines stop short of the
 *  transport read ceiling (`MAX_STDOUT_BYTES` less 64 KiB), so the ceiling never cuts the oldest
 *  lines off a page that is meant to keep them. */
export const LOG_PAGE_MAX_BYTES = MAX_STDOUT_BYTES - 65_536;
/** `hosts test --diagnose`'s `ssh -O check` on sshepherd's own ControlMaster: a local socket round
 *  trip answers in milliseconds, so a master still silent after 3 s is hung, and every op that
 *  reuses it would stall behind it. */
export const DIAGNOSE_MASTER_CHECK_TIMEOUT_SEC = 3;
/** `db migrations --dir`: applied names read and directory entries listed for the pending
 *  comparison. 10,000 migrations is decades of a busy app; past it the comparison would be cut,
 *  so the op refuses instead of reporting a partial `pending`. */
export const DB_MIGRATIONS_COMPARE_MAX = 10_000;
/** `files head|tail|cat --lines A:B`: the widest range one call returns, the same as `MAX_HEAD_LINES`. */
export const MAX_FILES_LINE_SPAN = 5_000;
/** `deploy run` output: this many `KEY=value` / `KEY = value` lines in a row (comment and blank
 *  lines between them allowed) read as an env file a step printed, and every value in the run is
 *  masked whatever its key is called. Three, because a build prints a lone `BUILD_ID=123` or a
 *  pair now and then, while a `.env` dump holds many; build output that happens to look like
 *  three assignments in a row is masked too, a cost the user accepted. */
export const ENV_BLOCK_MIN_LINES = 3;

/** PEM marker lines (`-----BEGIN ...-----` / `-----END ...-----`) `files grep` and `files head|tail
 *  --lines` read from the whole file to tell which returned lines sit inside a private-key block: a
 *  bundle of a few dozen certificates and keys stays far under it, and past it every returned line
 *  of that file is masked rather than judged from a partial list. */
export const MAX_PEM_MARKER_LINES = 256;

/** `http get|send`: curl's `--max-time` for one request to a localhost service. A local service
 *  that has not finished answering in 30 s is hung, not slow. */
export const HTTP_REQUEST_TIMEOUT_SEC = 30;
/** `http get|send`: curl's `--connect-timeout`. A localhost port answers its SYN in microseconds,
 *  so 5 s only ever expires on a host too loaded to schedule the listener. */
export const HTTP_CONNECT_TIMEOUT_SEC = 5;
/** `http get|send`'s ssh budget: the request limit plus 10 s for the session, the credential
 *  lookup and the reply. */
export const HTTP_OP_TIMEOUT_SEC = HTTP_REQUEST_TIMEOUT_SEC + 10;
/** Response body bytes `http get|send` returns (the rest is only counted): 64 KiB is a full JSON
 *  page or health payload and leaves the envelope room under `CEILING_MAX_BYTES`. */
export const HTTP_BODY_MAX_BYTES = 65_536;
/** `http send --json` body: it travels base64 inside the remote command line (64 KiB is 87 KiB of
 *  base64), under Linux's 128 KiB limit on one argument. */
export const HTTP_REQUEST_BODY_MAX_BYTES = 65_536;
/** `wait for --timeout` when absent: ten minutes covers an image build plus a slow healthcheck. */
export const WAIT_DEFAULT_TIMEOUT_SEC = 600;
/** `wait for --timeout` ceiling: the same hour every other op's budget stops at. */
export const WAIT_MAX_TIMEOUT_SEC = MAX_TIMEOUT_SEC;
/** `wait for --timeout` floor: the poll stops `WAIT_REPLY_GRACE_SEC` before the budget, so a
 *  budget under 10 s would leave almost no polling time. */
export const WAIT_MIN_TIMEOUT_SEC = 10;
/** The `wait for` poll gives up this long before its ssh budget, so its own "not met" answer (with
 *  attempts and elapsed) gets back instead of the session being cut: at least one url probe
 *  (`WAIT_URL_PROBE_TIMEOUT_SEC`, 5 s) plus one poll sleep (`WAIT_POLL_INTERVAL_SEC`, 2 s), the most
 *  one loop turn can run past the deadline. */
export const WAIT_REPLY_GRACE_SEC = 7;
/** Seconds between two `wait for` checks: a healthcheck or a log line is seen within 2 s, and one
 *  `docker inspect` every 2 s is no load on the host. */
export const WAIT_POLL_INTERVAL_SEC = 2;
/** curl `--max-time` of one `wait for --until url:` probe: a probe longer than the poll interval
 *  would stretch the interval itself. */
export const WAIT_URL_PROBE_TIMEOUT_SEC = 5;
/** `wait for --until log-contains:<re>`: the same ceiling as `MAX_FILES_GREP_PATTERN_CHARS`. */
export const MAX_WAIT_PATTERN_CHARS = 256;
/** `git log` commits when `--n` is absent: a screen of recent history answers "what is deployed". */
export const GIT_LOG_DEFAULT_COMMITS = 20;
/** `git log --n` ceiling: 200 one-line commits stay far under `DEFAULT_MAX_BYTES`. */
export const GIT_LOG_MAX_COMMITS = 200;
/** Changed files `git diff-stat` lists (the remote stops one past it to say `truncated`), the same
 *  ceiling and reason as `MAX_FIND_RESULTS`. */
export const GIT_DIFF_STAT_MAX_FILES = 500;
/** `git head|log|diff-stat` ssh budget: `git status` on a large worktree with a cold cache can take
 *  several seconds; 25 s matches `FILE_TIMEOUT_SEC`. */
export const GIT_TIMEOUT_SEC = 25;

/** `setup ssh-alias adopt-env` reads a project's `.env` only up to this size: a real one is a few KiB,
 *  and 1 MiB still fits a file carrying several PEM keys inline, while a stray multi-GB file is
 *  refused instead of read into memory. */
export const ADOPT_ENV_MAX_FILE_BYTES = 1_048_576;
/** Host groups one `adopt-env` run adopts: each installs a key one after the other (up to about 45 s
 *  of connect and install timeouts per host), so 32 hosts stay inside about 25 minutes. */
export const ADOPT_ENV_MAX_HOSTS = 32;
/** `doctor hosts` probes this many aliases at once: each probe is one credential-free key exchange,
 *  and 8 at once finishes 15 aliases in two rounds without flooding the local ssh client. */
export const DOCTOR_HOSTS_CONCURRENCY = 8;
/** Local kill for one `doctor hosts` probe: ssh's own `CONNECT_TIMEOUT_SEC` plus 5 s for the key
 *  exchange and the server's list of auth methods. */
export const DOCTOR_HOSTS_PROBE_TIMEOUT_SEC = CONNECT_TIMEOUT_SEC + 5;
/** Aliases `doctor hosts` probes in one run: 200 at `DOCTOR_HOSTS_CONCURRENCY` is at most about 6
 *  minutes against unreachable hosts; any beyond it are reported unchecked, never silently dropped. */
export const DOCTOR_HOSTS_MAX_ALIASES = 200;

/** `tunnel open`'s ssh asks the server for a reply after this many idle seconds: a frozen or
 *  unplugged host otherwise stays a listed tunnel until its duration (up to a day) runs out. */
export const TUNNEL_SERVER_ALIVE_INTERVAL_SEC = 10;
/** Unanswered keepalives before the tunnel's ssh gives up and exits, so a dead host leaves
 *  `tunnel list` within 30 s (10 s x 3); three rides out one dropped packet on a lossy link. */
export const TUNNEL_SERVER_ALIVE_COUNT_MAX = 3;
/** Bytes of ssh's stderr a tunnel supervisor keeps in its (unlinked) stderr file before the forward
 *  is up; after the forward-ready line it keeps none. That file exists only for `tunnel open` to
 *  classify a failure, and DEBUG1 otherwise adds a line per forwarded connection for up to a day.
 *  4 KiB holds ssh's error lines and a short server banner; debug lines other than the ready line
 *  are never kept. */
export const TUNNEL_STDERR_MAX_BYTES = 4_096;

/** `exec run|change` budget when `--timeout` is absent: a declared one-shot command (an artisan
 *  status, a cache clear, a queue restart) finishes in seconds; 120 s leaves room for a cold
 *  container start without letting a hung command hold the session. `--timeout` raises it. */
export const EXEC_TIMEOUT_SEC = 120;
/** Params one `exec` call passes and one definition declares: a named command takes a handful of
 *  typed values, and 16 bounds how much caller input one argv can carry (roadmap P3.2). */
export const EXEC_MAX_PARAMS = 16;
/** Bytes of one `exec --param` value: names, ids, paths and short patterns fit in 512, while a value
 *  big enough to smuggle a payload does not (roadmap P3.2). */
export const EXEC_MAX_PARAM_BYTES = 512;
/** Elements of one definition's argv: a real command line is under 20 words; 64 refuses a
 *  generated or pasted script dressed as argv. */
export const EXEC_MAX_ARGV_ITEMS = 64;
/** Size of one `exec/<alias>.toml`: 200 definitions of a few lines each are far under 256 KiB, and a
 *  stray large file is refused instead of parsed on every call. */
export const EXEC_MAX_DEF_FILE_BYTES = 262_144;
/** Definitions one `exec/<alias>.toml` may hold: keeps `exec list` one readable page. */
export const EXEC_MAX_DEFS = 200;

/** `db exec`'s ssh budget when `--timeout` is absent: a governed data change (a backfill, a bulk
 *  UPDATE) can run minutes; 5 minutes bounds one without holding row locks for an hour, and
 *  `statement_timeout` follows it less `DB_STATEMENT_GRACE_SEC`. */
export const DB_EXEC_TIMEOUT_SEC = 300;
/** `db exec --file` size: every statement travels inside the one remote command line, which Linux
 *  caps at 128 KiB per argument; 64 KiB of SQL leaves room for the quoting and the psql wrapper. */
export const DB_EXEC_MAX_SQL_BYTES = 65_536;
/** Statements one `db exec` file may hold: each is its own psql buffer plus a row-count echo, and
 *  500 covers any hand-written change file while refusing a generated dump fed in by mistake. */
export const DB_EXEC_MAX_STATEMENTS = 500;
/** Table names one `db exec` audit row and envelope carry: enough to say what a change touched,
 *  never a row that grows with the file. */
export const DB_EXEC_MAX_TABLES = 100;
/** Days a `db exec` SQL side file (the scrubbed text its audit row's `sql_sha256` names) is kept
 *  under the state dir; older files are deleted on the next write (A4: 90 days). */
export const DB_EXEC_SQL_KEEP_DAYS = 90;
/** Total bytes of `db exec` SQL side files; past it the oldest go first, the one just written never
 *  (A4: 200 MB). */
export const DB_EXEC_SQL_DIR_MAX_BYTES = 200 * 1_024 * 1_024;
/** `db backup`'s ssh budget: `pg_dump -Fc` of a multi-GB database plus the checksum and the archive
 *  listing; 30 minutes is about 5 GiB on a slow disk. */
export const DB_BACKUP_TIMEOUT_SEC = 1_800;
/** `db backup-verify`'s ssh budget: a restore of the same dump into a throwaway database plus a
 *  `count(*)` of every table on both sides, which takes about as long as the dump itself. */
export const DB_BACKUP_VERIFY_TIMEOUT_SEC = 1_800;
/** Dumps `db backup` keeps per pg-target when neither `--keep` nor `backup_keep` says otherwise: a
 *  week of daily backups. */
export const DB_BACKUP_KEEP_DEFAULT = 7;
/** `--keep` / `backup_keep` ceiling: 100 dumps is three months of dailies; more belongs in real
 *  backup storage, not the database host's disk. */
export const DB_BACKUP_KEEP_MAX = 100;
/** Total bytes of one pg-target's dumps when `backup_max_bytes` is absent: past it the oldest are
 *  pruned (never the dump just made), so retention cannot fill the database host's disk. */
export const DB_BACKUP_MAX_BYTES_DEFAULT = 5 * 1_024 * 1_024 * 1_024;
/** Tables `db backup-verify` counts on each side: 2,000 per-table rows stay inside
 *  `MAX_STDOUT_BYTES`; a database with more is refused instead of half verified. */
export const DB_BACKUP_VERIFY_MAX_TABLES = 2_000;

/** Private-key line ranges the host's PEM membership pass reports for one file (`files head|tail|
 *  grep`, `files cat --lines`): one range per key block, so a bundle of a few dozen keys stays far
 *  under it while the answer stays under 6 KiB (`start-end ` each); past it every returned line of
 *  that file is masked rather than judged from a partial list. */
export const MAX_PEM_SECRET_RANGES = 256;

/** Body bytes `http get|send` reads past `HTTP_BODY_MAX_BYTES` so the scrubber sees a secret that
 *  straddles the cut whole before the body is cut back: 16 KiB holds a 4096-bit PEM private key
 *  (about 3.2 KiB) or a large JWT several times over. */
export const HTTP_BODY_SCRUB_MARGIN_BYTES = 16_384;
/** curl `--max-time` of one recipe `http-probe` attempt: a health endpoint that has not answered in
 *  10 s is failing, and the step's `retries` and `interval` decide how long it keeps trying. */
export const RECIPE_HTTP_PROBE_TIMEOUT_SEC = 10;
/** Params one format-2 recipe declares and one `deploy` call passes: a deploy takes a tag, a
 *  service list and a few switches; 16 matches `EXEC_MAX_PARAMS`, the same bound on caller input. */
export const RECIPE_MAX_PARAMS = 16;
/** Bytes of one recipe param value (a whole list param included): a tag, a ref or a service list
 *  fits in 512, matching `EXEC_MAX_PARAM_BYTES`, while a smuggled script does not. */
export const RECIPE_MAX_PARAM_BYTES = 512;
/** Items of one `list` param: a compose project rarely names more than a dozen services, and 32
 *  keeps one substituted command line readable in a `--dry-run` plan. */
export const RECIPE_MAX_LIST_ITEMS = 32;
/** Largest `duration` param value: a deploy wait or timeout past 24 hours is a typo, never a plan. */
export const RECIPE_MAX_DURATION_SEC = 86_400;
/** Aliases one `hosts = [...]` header names: a recipe shared by a staging and a few prod boxes;
 *  64 refuses a pasted inventory, which is fan-out, not this header's job. */
export const RECIPE_MAX_HOSTS = 64;
/** Bytes of one recipe `upload` or `image-load` source: every byte travels base64 in staging calls
 *  of `FILES_SYNC_CHUNK_BYTES`, so 128 MiB is 2,048 calls, about two minutes over a warm ssh
 *  master; a small app image fits, and a bigger one belongs in a registry. */
export const RECIPE_UPLOAD_MAX_BYTES = 128 * 1_024 * 1_024;
/** Bytes of one recipe `script` file: its text rides inside the deploy script's one `sh -c`
 *  argument, whose 131,072-byte limit (MAX_ARG_STRLEN) it shares with every other step. */
export const RECIPE_SCRIPT_MAX_BYTES = 32_768;
/** Seconds one upload staging call may take: it carries 87 KiB of base64 into a file under /tmp,
 *  which a healthy link does in well under a second; 30 s is a stalled connection. */
export const RECIPE_STAGE_CALL_TIMEOUT_SEC = 30;
/** `snapshot-tag` records kept per recipe in `runs/<recipe>.json`: rollback goes back a few
 *  deploys at most, and 20 bounds the file at a few KiB while covering a busy week of deploys. */
export const RECIPE_RUNS_KEEP = 20;
/** Rows a recipe `sql` step returns when it sets no `max_rows`: a deploy check reads a handful of
 *  rows, and 200 keeps the step's result readable inside the run's envelope. */
export const RECIPE_SQL_MAX_ROWS = 200;
/** Seconds a recipe `sql` step gets when it sets no `timeout`: a deploy-time read or small write
 *  answers in well under that, and the whole run shares `DEPLOY_TIMEOUT_SEC`. */
export const RECIPE_SQL_TIMEOUT_SEC = 30;
/** Seconds a recipe `wait-until` step polls when it sets no `timeout`: a container build or a
 *  service coming up is minutes at most, and it leaves room inside `DEPLOY_TIMEOUT_SEC`. */
export const RECIPE_WAIT_UNTIL_TIMEOUT_SEC = 120;

/** Age at which a `sshepherd_verify_<epoch>_<hex>` database is a leftover the next
 *  `db backup-verify` drops before it starts: the longest budget a verify can run
 *  (`MAX_TIMEOUT_SEC` plus the `KILL_AFTER_SEC` grace) and 15 minutes for clock skew between this
 *  machine (which stamps the name) and the database (which judges the age), so a verify still
 *  running from another machine is never swept. Also the most seconds the remote watchdog waits
 *  for its verify to end before dropping the throwaway. */
export const DB_BACKUP_VERIFY_STALE_SEC = MAX_TIMEOUT_SEC + KILL_AFTER_SEC + 900;
/** Attempts, 1 s apart, to drop a throwaway database: the restore's own connection takes a moment
 *  to end after `pg_terminate_backend`, and DROP fails while it is still there. */
export const DB_VERIFY_DROP_TRIES = 10;

/** Levels of JSON string escaping the scrubber unwraps to find a secret pair (`{"msg":"{\"token\"
 *  :\"v\"}"}` is one, a log line that re-encodes it is two, a shipper that wraps that line again
 *  three): each level is one more linear pass of the keyed-inline rule, run only while an escaped
 *  quote remains, so four costs four passes on the rare text that nests that deep and nothing on
 *  the rest. */
export const SCRUB_MAX_JSON_ESCAPE_LEVELS = 4;
/** Ceiling of a named-exec definition's own `timeout`: half an hour holds a slow one-off migration
 *  or report; a per-call `--timeout` still overrides it up to `MAX_TIMEOUT_SEC`. */
export const EXEC_DEF_MAX_TIMEOUT_SEC = 1_800;
/** `path` params one exec definition may declare: each is held open on its own descriptor 3-9 for
 *  the command (`sh` redirects single-digit descriptors only), so seven is the ceiling. */
export const EXEC_MAX_PATH_PARAMS = 7;

/** Levels of `%XX` encoding the scrubber decodes to find a secret pair in a URL: one is a query
 *  value, two is a redirect URL carried inside another redirect's query (`%253D`), three leaves one
 *  more wrap; each level is one linear pass, run only while an encoded `=` remains. */
export const SCRUB_MAX_PERCENT_DECODE_LEVELS = 3;
/** Seconds `db exec`'s watchdog waits, polling once a second, between asking a backend still running
 *  past the budget to cancel and terminating it: a cancelled statement ends in well under a second,
 *  so five covers a loaded server, and the lock it holds is gone at most five seconds later. */
export const DB_EXEC_CANCEL_GRACE_SEC = 5;
/** Bytes the lock wrapper adds in front of a mutating op's remote command (its script and argv
 *  prefix, about 1.6 KiB); `DB_EXEC_MAX_COMMAND_BYTES` leaves room for it inside the one-argument
 *  limit of the login shell. */
export const REMOTE_LOCK_WRAPPER_MAX_BYTES = 2_048;
/** Bytes `db exec`'s remote command may take: Linux runs it as ONE argument of the login shell,
 *  capped at 131,072 (`MAX_ARG_STRLEN`), less 1 KiB for the transport's `timeout` prefix and
 *  `REMOTE_LOCK_WRAPPER_MAX_BYTES` for the remote lock wrapped around it. Every
 *  statement adds its quoted text, its pin and a row-count echo, and each quote in it costs four
 *  bytes once quoted, so a file under `DB_EXEC_MAX_SQL_BYTES` can still not fit; it is refused
 *  here with its size instead of failing remotely as "Argument list too long". */
export const DB_EXEC_MAX_COMMAND_BYTES = 130_048 - REMOTE_LOCK_WRAPPER_MAX_BYTES;

/** How long a mutating op waits for another run's remote lock on the same alias before it answers
 *  `LOCK_HELD`: none. A held lock means another session is changing that host right now, and the
 *  caller should see that (with the holder's run_id) before it stacks a second change on one it has
 *  not seen; it runs again once the holder is done. */
export const REMOTE_LOCK_WAIT_SEC = 0;
/** A lock older than its holder's own timeout plus this many seconds is stale and the next run
 *  reclaims it (and audits the reclaim): GNU `timeout` signals the holder's whole process group and
 *  KILLs it `KILL_AFTER_SEC` after its budget, so there no live run is still inside it 60 s past
 *  the budget, with room for clock steps. busybox `timeout` signals only the lock's own shell: a
 *  timed-out op's command can outlive the KILL, its EXIT trap never runs, and the lock stays held
 *  (naming that run) until this margin passes, when it is reclaimed even if the orphan still runs.
 *  POSIX sh has no process group of its own for a background job without job control, so the
 *  wrapper cannot reach that orphan's children to make the release safe. */
export const REMOTE_LOCK_STALE_MARGIN_SEC = 60;
/** A lock this young with no holder record yet belongs to a run that has just taken it and is
 *  writing the record (microseconds after its `mkdir`): the next run waits this long for the record,
 *  so its `LOCK_HELD` names the holder's run_id instead of `unknown`. */
export const REMOTE_LOCK_RECORD_WAIT_SEC = 2;
/** The timeout a lock is judged by when its holder record is missing or unreadable (a run that
 *  crashed between taking the lock and writing the record), and the most any record's own timeout
 *  is believed: the longest any run can hold it (`MAX_TIMEOUT_SEC` plus the kill grace), so such a
 *  lock is never taken from a live run and is still reclaimed once that much time and the stale
 *  margin have passed. */
export const REMOTE_LOCK_TIMEOUT_SEC = MAX_TIMEOUT_SEC + KILL_AFTER_SEC;
/** Digits a holder record's start or timeout may have before it counts as missing: epoch seconds
 *  stay at 10 digits until the year 2286 and a timeout is at most 4, while a longer number overflows
 *  the remote shell's arithmetic (dash stops with `Illegal number`, busybox wraps it). */
export const REMOTE_LOCK_RECORD_MAX_DIGITS = 10;
/** Seconds a holder record's start may lie ahead of the host's clock before the lock is judged by
 *  its directory's mtime instead (and by now when that is ahead too): none, because the record is
 *  written by that same clock right after the lock is taken, so a start in the future is a clock
 *  step back or a forged record, and trusting it would hold the lock until the clock catches up. */
export const REMOTE_LOCK_START_AHEAD_MAX_SEC = 0;
/** Seconds a lock directory's mtime may lie ahead of the host's clock before its age counts as
 *  unknown: the directory is stamped by that same clock, so a lead past a slewing NTP correction or
 *  a network `/tmp`'s skew (2 s) means the clock stepped back. The waiter then stamps the directory
 *  with now, so the lock ages from that moment and is reclaimed after `REMOTE_LOCK_TIMEOUT_SEC` plus
 *  the stale margin, instead of holding until the clock catches up with the old stamp. */
export const REMOTE_LOCK_FUTURE_MTIME_MARGIN_SEC = 2;
/** Bytes of a holder record the wrapper reads: the longest valid record (a 36-char run_id, two
 *  fields of `REMOTE_LOCK_RECORD_MAX_DIGITS` digits, their separators and the newline) plus one, so
 *  a longer field still reads as too long. A record is read only from a regular file, never a FIFO
 *  or symlink, and a capped read keeps a file someone planted in `/tmp` from stalling the wait. */
export const REMOTE_LOCK_RECORD_MAX_BYTES = 36 + 2 * (1 + REMOTE_LOCK_RECORD_MAX_DIGITS) + 2;

/** `files sync` total when `--max-size` is absent: 500 MiB is a built site or an asset tree many
 *  times over, while a home directory or a dataset synced by mistake is refused before anything
 *  is sent. */
export const FILES_SYNC_DEFAULT_MAX_BYTES = 500 * 1_024 * 1_024;
/** `files sync --max-size` ceiling: every byte travels base64 inside command lines of
 *  `FILES_SYNC_CHUNK_BYTES`, one ssh call each, so 2 GiB is about 32,000 calls; more belongs to
 *  rsync or an image, not this op. */
export const FILES_SYNC_MAX_BYTES_CEILING = 2 * 1_024 * 1_024 * 1_024;
/** Files and directories one `files sync` may carry: the per-file compare and the apply pass run
 *  one shell loop each over the manifest, and 10,000 entries stay inside their budget on a slow
 *  disk. */
export const FILES_SYNC_MAX_ENTRIES = 10_000;
/** Raw bytes one `files sync` staging call carries: 64 KiB is 87,384 bytes of base64, inside the
 *  128 KiB one-argument limit of the login shell with room for the staging script around it. */
export const FILES_SYNC_CHUNK_BYTES = 65_536;
/** Whole command bytes of one `files sync` staging call, script around every piece included (each
 *  file is one `printf | base64 -d` line of ~70 bytes beside its payload): 96 KiB stays under the
 *  131,072-byte one-argument limit (MAX_ARG_STRLEN) of the login shell's `-c` with 32 KiB for the
 *  ssh `timeout` wrapper and quoting. Measured: 2,500 one-byte files stage in 5 calls and 10,000 in
 *  19 (the manifest's own calls included), the largest 98,579 bytes of ssh argv. */
export const FILES_SYNC_CALL_MAX_BYTES = 98_304;
/** ssh budget of one `files sync` staging or compare call: one chunk written, or one hash pass. */
export const FILES_SYNC_STEP_TIMEOUT_SEC = 60;
/** ssh budget of the `files sync` apply call (it holds the remote lock): every staged file hashed,
 *  moved into place, and every destination file hashed again; two passes over 500 MiB at 20 MB/s
 *  is under a minute, and 300 s leaves room for a busy disk. */
export const FILES_SYNC_APPLY_TIMEOUT_SEC = 300;
/** Paths `files sync` lists per kind (added, overwritten, mismatched); the counts stay exact. */
export const FILES_SYNC_MAX_LISTED_PATHS = 500;
/** `git pull`'s ssh budget: a fetch over a slow link plus the fast-forward checkout; 120 s, as a
 *  pull that has not finished by then is waiting on a network that is not coming back. */
export const GIT_PULL_TIMEOUT_SEC = 120;

// -- probe run / recipe lint -----------------------------------------------------------------

/** ssh budget of one `probe run`: a probe only reads, and the slowest reading ones (a disk walk, a
 *  log scan over a day) finish within two minutes; `--timeout` raises it. */
export const PROBE_TIMEOUT_SEC = 120;
/** Nesting the read-only guard reads (`sh -c` inside `$(...)` inside `docker exec` ...): a real
 *  script uses 3 or 4 levels; deeper text is reported as unverified instead of recursed into. */
export const PROBE_GUARD_MAX_DEPTH = 8;
/** Distinct scripts the read-only guard reads for one command: a hand-written step holds a handful,
 *  so 256 only stops a generated one from costing seconds; the rest is reported as unverified. */
export const PROBE_GUARD_MAX_SCRIPTS = 256;
/** `PROBE_READONLY_UNVERIFIED` warnings one run carries: warnings are outside `--max-bytes`
 *  trimming, so 20 steps keep them a few KiB; the rest are counted in the last one. */
export const PROBE_MAX_WARNINGS = 20;
/** `recipe lint`: a step longer than this belongs in a `script` file, where it is pinned by sha256
 *  and can be read and tested on its own. 1,500 characters is about a screen of shell. */
export const RECIPE_LINT_MAX_STEP_CHARS = 1_500;
/** Budget `recipe lint` declares: it reads local files and never opens ssh, so this only bounds the
 *  registry entry; a few thousand small files parse well inside it. */
export const RECIPE_LINT_TIMEOUT_SEC = 60;
/** Recipe files one `recipe lint --all` reads: far above any hand-written set, and it bounds the
 *  work when `SSHEPHERD_RECIPES_DIR` points at the wrong directory. */
export const RECIPE_LINT_MAX_FILES = 2_000;

// -- deploy lifecycle (detach, wait, run state) -----------------------------------------------

/** Seconds a `deploy run --detach` may run on the host before `timeout` stops it: the longest any
 *  op may hold the remote lock, which the detached run holds until it ends. */
export const DEPLOY_DETACH_MAX_SEC = MAX_TIMEOUT_SEC;
/** Seconds the launching call waits for the detached run to take the lock and begin its first
 *  step, so a held lock is answered by the launch itself. */
export const DEPLOY_DETACH_START_WAIT_SEC = 10;
/** ssh budget of the `--detach` launch: the start wait above plus writing the run script. */
export const DEPLOY_DETACH_LAUNCH_TIMEOUT_SEC = 30;
/** `deploy wait` without `--timeout`: ten minutes covers an image build and recreate. */
export const DEPLOY_WAIT_DEFAULT_TIMEOUT_SEC = 600;
/** Seconds between two `deploy wait` checks of the exit marker. */
export const DEPLOY_WAIT_POLL_INTERVAL_SEC = 2;
/** Bytes `deploy wait` reads from the end of each of the detached run's output and error logs. */
export const DEPLOY_LOG_TAIL_READ_BYTES = 65_536;
/** `error.stderr_tail` and a failed run's `data.tail_stderr`: the last 20 lines of stderr, then at
 *  most their last 2 KiB; enough for the error and its context lines, never a dump of a chatty
 *  command. */
export const STDERR_TAIL_MAX_LINES = 20;
export const STDERR_TAIL_MAX_BYTES = 2_048;
/** Milliseconds a run waits for the local run-state lock (its holder rewrites one small file)
 *  before writing anyway, and the age at which a lock left by a killed process is broken. */
export const RUNS_STATE_LOCK_WAIT_MS = 2_000;
export const RUNS_STATE_LOCK_STALE_MS = 10_000;
/** Milliseconds between two tries for that lock: a holder is done in a few, and 10 keeps the wait
 *  to at most 200 tries. */
export const RUNS_STATE_LOCK_POLL_MS = 10;
/** Each log of a `deploy run --detach` (output and errors): the first 1 MiB is written as it comes
 *  and the last 4 MiB when the run ends (a failure is at the end), as for a `build` step's log.
 *  Step status lines are kept on top of that. */
export const DEPLOY_DETACH_LOG_HEAD_BYTES = 1_048_576;
export const DEPLOY_DETACH_LOG_TAIL_BYTES = 4_194_304;
/** Lines of that end the capping awk holds: a ring of fixed slots (deleting array entries is ten
 *  times slower in mawk), enough for 4 MiB of 42-byte lines; shorter lines keep fewer bytes. */
export const DEPLOY_DETACH_LOG_TAIL_SLOTS = 100_000;

/** Longest encoded recipe name used as a run-state file stem: a file name holds 255 bytes and the
 *  write adds `.json.<pid>.tmp`, so 200 leaves room. Past it the stem is the first
 *  `RUN_STATE_LONG_STEM_KEPT_CHARS` (enough to recognise the recipe) and the name's sha256. */
export const RUN_STATE_MAX_STEM_CHARS = 200;
export const RUN_STATE_LONG_STEM_KEPT_CHARS = 100;

// -- deploy list / deploy gc ------------------------------------------------------------------

/** `--older-than` when absent: two months without a run or an edit. */
export const DEPLOY_GC_DEFAULT_AGE_DAYS = 60;
/** Bounds of `--older-than`: one day keeps today's runs (a detached run is capped at an hour) out
 *  of reach; ten years is a typo past that. */
export const DEPLOY_GC_MIN_AGE_DAYS = 1;
export const DEPLOY_GC_MAX_AGE_DAYS = 3_650;
/** Recipe files `deploy list`/`gc` read: bounds the work when the recipes directory is wrong. */
export const DEPLOY_LIST_MAX_FILES = 2_000;
/** Run directories one `deploy gc --alias` call reports or removes; the rest wait for the next
 *  call (`more: true`). 200 `find` + `du` passes fit the call's budget and its output cap. */
export const DEPLOY_GC_REMOTE_MAX_DIRS = 200;
/** ssh budget of that call. */
export const DEPLOY_GC_REMOTE_TIMEOUT_SEC = 60;
/** The log of a `build` step, which keeps running after the step returns: the first 1 MiB and the
 *  last 4 MiB are kept (a failure is at the end), so one build never writes more than 5 MiB. */
export const DEPLOY_BUILD_LOG_HEAD_BYTES = 1_048_576;
export const DEPLOY_BUILD_LOG_TAIL_BYTES = 4_194_304;

// -- recipe migrate ---------------------------------------------------------------------------

/** A recipe file untouched this long is listed as stale (listed only, never archived for it): the
 *  age `deploy gc` uses by default. */
export const RECIPE_MIGRATE_STALE_DAYS = DEPLOY_GC_DEFAULT_AGE_DAYS;
/** Budget of one `recipe migrate --verify`: the probe's 120 s twice, old steps then new. */
export const RECIPE_MIGRATE_TIMEOUT_SEC = 240;
/** Differing lines one `--verify` returns: enough to see the cause without echoing both outputs. */
export const RECIPE_MIGRATE_MAX_DIFF_LINES = 40;

// -- reading, parsing and masking bounds ------------------------------------------------------

/** Rounds of cap-then-recount: a recount moves the size by a few bytes, so a re-cap settles it in
 *  a round or two; the bound only stops a pathological value from looping. */
export const RECOUNT_MAX_ROUNDS = 4;
/** `hosts test --diagnose`'s `ssh -G`: it only reads local config, so 5 s means a hung `Match exec`. */
export const SSH_CONFIG_PROBE_MS = 5_000;
/** Largest file `files cat` prints whole: 1 MiB; a bigger one is read with `head`, `tail` or `--lines`. */
export const FILE_CAT_MAX_BYTES = 1_048_576;
/** ssh budget of `files download`: `DOWNLOAD_MAX_BYTES` as base64 needs under 0.5 MB/s to finish in it. */
export const DOWNLOAD_TIMEOUT_SEC = 30;
/** OpenSSH's own nesting limit for `Include` (READCONF_MAX_DEPTH). */
export const MAX_INCLUDE_DEPTH = 16;
/** Code points of an unrecognised `SSHEPHERD_PROFILE` echoed back: enough to see the typo, and cut
 *  by code point so an emoji is never split into a lone surrogate a strict JSON parser rejects. */
export const PROFILE_VALUE_MAX_CHARS = 32;
/** How far a quoted value may run looking for its closing quote: an unclosed quote would
 *  otherwise rescan to the end of the text from every such line. 16 KiB holds a PEM key kept
 *  in one env var (a 4096-bit RSA key is ~3.3 KB); a longer quoted value is masked to end of line. */
export const MAX_QUOTED_VALUE_CHARS = 16_384;
/** How far a URL's password may run looking for the last `@` before the host: a bound keeps the
 *  rule linear on a long run with many `scheme://user:` starts and no `@`. 512 chars is far past
 *  any real password in a connection string. The password never runs across another `://` (a URL
 *  in the query string) and never starts with a port (`localhost:3000/api?email=a@b` has no userinfo). */
export const MAX_URL_PASSWORD_CHARS = 512;
/** How far a sudo log line may run from `<user> :` to its `TTY=`/`PWD=`/`COMMAND=` field: sudo's
 *  own line is far shorter, and the bound keeps the lookahead linear. */
export const MAX_SUDO_LINE_CHARS = 512;
/** Share of a decoded blob that may be non-text before it counts as binary (a key, a digest). */
export const MAX_BINARY_SHARE = 0.1;
/** Longest run a key body line holds: PEM wraps at 64 columns, OpenSSH keys at 70. A longer run
 *  ending a line is something else (a JWT, a minified blob) and is never read as one. */
export const MAX_PEM_BODY_LINE_CHARS = 70;
/** How far past the END line's own prefix a line's prefix may run and still be compared with it
 *  (a timestamp's digit runs vary in length: Go trims trailing zeros of its nanoseconds). */
export const MAX_PREFIX_SLACK_CHARS = 64;
/** Names a `did_you_mean` offers: past three it is a listing, not a suggestion. */
export const MAX_SUGGESTIONS = 3;
/** Between two reads of a tunnel's ssh stderr for the forward-ready line: unnoticeable to a caller, cheap on the machine. */
export const FORWARD_POLL_MS = 100;
