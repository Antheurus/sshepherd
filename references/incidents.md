# Incidents and the behaviour they left behind

Four behaviours that look odd until you know why. The numbers are the ones `SKILL.md` used for its
gotchas, and source comments still cite them.

## 9 — `setup`'s only wall is `install`'s credential entry, and it tries two bypasses first

Every `setup` action is agent-invocable and gated by `--yes` like any other change; only the
credential entry inside `setup ssh-alias install` (and `setup host add`, which runs it) needs a
human. Before `install` opens anything it runs two non-interactive pre-checks, in order:

1. a raw-socket Tailscale-SSH banner peek: such a target refuses a key install outright
   (`TAILSCALE_SSH_DETECTED`), since Tailscale SSH does not use `authorized_keys`;
2. an already-trusted probe with no new credential: if the key is already authorized, `install`
   returns `data.method: "already_trusted"` and no form opens.

Only when both come back negative does it open a one-shot local browser form where a *human*
supplies a password or a pasted private key (`INVALID_PRIVATE_KEY` if it does not parse,
`PASSPHRASE_PROTECTED_KEY_UNSUPPORTED` if it has a passphrase). The agent may trigger `install` and
wait on it, but never sees, logs or relays either credential: both go from the browser submission
into the install flow, and the agent receives only the result or a typed error code.

## 10 — `files download` once inlined the whole file into the envelope

An agent ran `files download <alias> <remote .env path> /tmp/dest.tmp` expecting scp. The old op
took one positional (the remote path); the local destination was silently dropped, and the whole
file came back base64-encoded in `data.content_base64` on stdout, which is the agent's context. No
`.env` masking applied.

Fixed: the op takes `<path>` (remote) and `<local_path>` (local), writes the decoded bytes straight
to disk, and returns `{found, truncated, size_bytes, written, local_path}`, never the content.
Secret-shaped files are masked in the written copy too, unless `--reveal` names a key. If a binary's
`files download` answers with a `content_base64` key, it predates the fix: do not point it at any
env, key or credential file.

## 11 — `files` and `--reveal` are fail-closed

`files download`/`upload` once had no allowlist, and `--reveal` could unmask any key the agent
typed, `DB_PASSWORD` included (found by an external review).

Now every `files` op checks the path against `~/.config/sshepherd/files-allowlist.toml` (a missing
file refuses every path), `config` ops check `config-allowlist.toml`, and `--reveal` clears two
gates: a hardcoded secret-name denylist (`PASSWORD`, `PASSWD`, `SECRET`, `TOKEN`, `PRIVATE_KEY`,
`CREDENTIAL`, `API_KEY`, trailing `_KEY`/`_PASS`) and then `reveal-allowlist.toml`. The denylist
wins even over an allowlisted key. On a fresh alias run `setup files-allowlist scaffold` (and
`setup reveal-allowlist scaffold` if a value must be revealed) first. The gate is enforced in one
place, `executeOp`, before any op builds its remote command.

## 12 — `tunnel open` supervises itself, and `tunnel list` is not side-effect-free

GNU `timeout` is not reliably present on macOS, so `--duration` is enforced by `sshepherd` starting
itself again in a hidden `tunnel __supervise` mode that holds the timer and kills the `ssh`
process group when it fires.

- `tunnel open` waits for ssh to report the forward as up. A forward that cannot be set up, or a
  host key or auth failure, is returned as that error and no tunnel is recorded.
- `tunnel list` removes records whose supervisor is gone and force-kills a tunnel past its expiry
  whose timer has not fired. Treat it as able to end a process, although it needs no `--yes`.
- Known limitation: a tunnel's local state is keyed on the PID alone. If the supervisor exits and
  the OS reuses that PID for an unrelated process-group leader, `tunnel close`/`list` could signal
  the wrong group. Accepted for a single-operator tool; start-time verification is not built.
