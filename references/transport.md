# Transport — the zero-knowledge SSH model

Deep reference for `src/transport.ts`. Read this before touching anything that talks to a
remote host, or when debugging a `SshErrorCode` that doesn't look right.

## Why shell out to `ssh`, never `ssh2`

sshepherd shells out to the system `ssh` binary via `Bun.spawn` — it does not use the
`ssh2` npm library. Two independent reasons, both load-bearing:

1. **Credential handling stays outside this process entirely.** Key material, ssh-agent
   handshakes, and `~/.ssh/config` resolution (including `Include`/`Match`/`ProxyJump`)
   all happen inside OpenSSH's own trusted code path. sshepherd never reads a private key,
   never negotiates auth itself, never even resolves the alias to a host/user/port in a
   variable it could accidentally serialize. This is the entire basis of the
   zero-knowledge claim — it isn't a redaction layer bolted onto a client that *could* see
   credentials, it's a design that structurally never has them.
2. **`ssh2` doesn't parse `~/.ssh/config` the way OpenSSH does**, and its optional native
   addon (`cpu-features`, a `.node` binary) breaks `bun build --compile` (this bit
   real projects: `oven-sh/bun#11947`, `opennextjs-cloudflare#1226`). Shelling out avoids
   both problems for free.

`ssh-agent` works via the inherited `SSH_AUTH_SOCK` environment variable — sshepherd wires
nothing for it.

## ControlMaster lifecycle

Every alias reuses one multiplexed connection instead of reconnecting per op:

```
# open (or reuse) the master — background, no command:
ssh -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR \
    -o ControlMaster=auto -o ControlPath=<socket> -o ControlPersist=300 \
    -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -M -N -f <alias>

# every op reuses it:
ssh -o BatchMode=yes -o LogLevel=ERROR -o ControlPath=<socket> <alias> -- timeout -k 10 <n> <remote-cmd>

# `hosts disconnect <alias>` (or --all) tears it down:
ssh -o ControlPath=<socket> -O exit <alias>
```

`ensureMaster` (`transport.ts`) checks the socket first (`-O check`); a socket whose master
died is cleared (`-O exit`) before a fresh one is opened. A reused master older than 300 s is
rechecked against `known_hosts` with a fresh key exchange that offers no authentication.
`resolveAlias` runs `ssh -G <alias>` first. The hostname, user and port it prints are kept only
so the scrubber can mask them in remote output; they are never returned.

Socket path rules, all load-bearing:

- Lives under `$XDG_RUNTIME_DIR/sshepherd` (falls back to the OS tmpdir).
- Named from a sha256 prefix of the alias: opaque, short, deterministic per alias. **Never**
  `%h`/`%r`/`%p` tokens (those literally embed host/user/port into the filename).
- Must stay under 100 characters total — macOS caps a Unix-domain socket path at ~104
  bytes (Linux at 108); `socketPath()` throws rather than silently truncating.
- The socket directory is created `0700` (private).

`ControlPersist=300` keeps the master for 5 idle minutes, so the next `sshepherd` call reuses it.

## The remote command itself

Every op's command is wrapped in a remote `timeout -k 10 <timeoutSec>` — this kills a genuinely
hung remote process, not just local abandonment of the connection. Local wall-clock abort
adds a small buffer (`LOCAL_TIMEOUT_BUFFER_MS`) on top of the remote timeout so the local
side never fires first.

`-o BatchMode=yes` is mandatory on every invocation: a spawned child process can't answer
an interactive prompt (password, host-key confirmation, passphrase), so BatchMode makes
ssh fail fast instead of hanging forever. For the same reason sshepherd never passes `-t`
(no pseudo-tty). Every connection (ControlMaster open, command, tunnel) passes
`-o StrictHostKeyChecking=yes`, which beats whatever the ssh config says: an unknown or changed
host key fails the call, never `no` or `accept-new`. A key is fetched only by `hosts fingerprints` and
`hosts trust`, which connect once with `accept-new` into a throwaway known_hosts,
`PreferredAuthentications=none` (nothing authenticates or runs on the unverified host) and
`ControlPath=none`, `hosts trust` then records the key in the alias's real `UserKnownHostsFile` only when
`--fingerprint` matches it (`--yes`), replacing that host's older plain or hashed entries.

## Error classification (`classify` in `transport.ts`)

`ssh` exits **255** for its own transport failures; any other non-zero exit is the *remote
command's* exit code, passed straight through.

| `SshErrorCode` | Detected when |
|---|---|
| `UNKNOWN_ALIAS` | `ssh -G <alias>` fails or returns nothing — checked before any connection |
| `CONNECT_TIMEOUT` | exit 255 + stderr matches `connection timed out\|operation timed out` |
| `HOST_KEY_CHANGED` | exit 255 + stderr matches `remote host identification has changed\|host key for … has changed` (tested first: that banner also ends in "Host key verification failed") |
| `HOST_KEY_UNKNOWN` | exit 255 + stderr matches `host key verification failed\|no … host key is known for` |
| `AUTH_FAILED` | exit 255 + stderr matches `permission denied\|too many authentication failures` |
| `SSH_TRANSPORT_ERROR` | exit 255, none of the above — an unclassified transport failure |
| `COMMAND_FAILED` | any other non-zero exit code — `error.remote_exit` carries it |
| `COMMAND_TIMEOUT` | the local wall-clock timer fired (`timedOut: true`) |
| `CONFIRMATION_REQUIRED` | a mutating op ran without `--yes` — `confirmGate` refuses before any ssh call at all, so this code never touches the classifier |
| `PROFILE_DENIED` | the op needs a higher `SSHEPHERD_PROFILE` (or a target `max_profile` caps it) — `profileDenial` refuses before the confirm gate and before any ssh call |

Classification reads `raw.transportStderr` **only** to pick the code — never to build the
`ErrorInfo.message`. `ERROR_MESSAGES` in `transport.ts` is a fixed per-code string; the raw
stderr text is discarded immediately after classification runs. There is deliberately no
redaction allowlist here: OpenSSH's stderr phrasing varies by version and locale, so any
allowlist would eventually miss a hostname or IP buried in an unfamiliar message. Discard
entirely is the only shape that can't leak.

`RawResult.transportStderr` vs `RawResult.commandStderr`: `run()` only populates
`transportStderr` when ssh itself exited 255 (its own failure); for any other exit code
that same stderr text is treated as the *remote command's* stderr and stored in
`commandStderr` instead — which an op's `shapeError` may read (from `raw.stdout`, not
stderr) for structured failure context, but `commandStderr` itself is still never copied
into an `ErrorInfo` or an `Envelope`.

## Gates before and around a command

- **The zero-knowledge surface.** The agent passes an ssh alias, a pg-target or a recipe name, each
  declared beforehand. No op takes or returns a connection tuple, with one exception: `setup
  ssh-alias status <alias>` echoes the `host`/`user`/`port` that `register` was given, plus `hasKey`
  (`setup ssh-alias list` stays names only). `tunnel open --remote/--local` name the forward target
  as seen from the alias's network, not the alias's own connection identity.
- **Profiles.** `SSHEPHERD_PROFILE` caps what a caller may run, checked before any ssh call: `read`
  (the reads and any `--dry-run`; `db backup-verify` needs `deploy` and `recipe migrate` needs `admin`), `deploy` (adds services, config, files, deploy and
  tunnel changes), `admin` (adds `security harden` and `hosts trust`). Unset means `admin`; any
  other value is `PROFILE_DENIED`. A pg-target's `max_profile` caps every db op on it.
- **Confirmation.** A mutating op without `--yes` is `CONFIRMATION_REQUIRED` before ssh.
- **Remote lock.** A mutating op holds one lock per alias on the host, a directory under `/tmp`. A
  second change through the same alias, from any machine, gets `LOCK_HELD` with the holder's
  `run_id` and runs nothing. A lock older than its holder's timeout plus 60 s is reclaimed and the
  audit row says `lock_reclaimed`. When the lock cannot be created at all (`/tmp` not writable,
  read-only or full) the code is also `LOCK_HELD`, with `retryable: false`. Reads never lock.
- **Dry run.** `--dry-run` contacts nothing for any mutating op (see `output-shapes.md`).

## The alias-only hygiene rule

Nothing in this codebase lets a hostname, IP, username, or port
escape the transport layer — not a log line, not an error message, not a field on the
`Envelope`. The only identity string that crosses the boundary back to a caller is the
alias itself, which the caller supplied in the first place. If a future change needs to
surface *any* connection detail (a resolved IP for a status page, say), that is a
deliberate architecture change requiring explicit sign-off — not an incremental addition,
because it breaks the zero-knowledge guarantee this whole transport layer exists to
provide.
