import { shq } from './quote.ts';

/** Command-valued keys with a fixed name, each switched off on every read-only git call. What the
 *  git read ops (rev-parse, symbolic-ref, log, status, rev-list, remote, diff --numstat) and a
 *  def's read-only subcommand can otherwise start: the fsmonitor hook or daemon, hooks
 *  (post-index-change), a pager, the signature verifier `log` runs under log.showSignature, an
 *  external diff, and — never reached offline, closed anyway — a credential helper, askpass, ssh
 *  command, alternate-refs command and any remote transport. */
export const GIT_READ_OVERRIDES: readonly string[] = [
  'core.fsmonitor=false',
  'core.hooksPath=/dev/null',
  'core.pager=cat',
  'log.showSignature=false',
  'diff.external=',
  'credential.helper=',
  'core.askPass=',
  'core.sshCommand=',
  'core.alternateRefsCommand=',
  'protocol.allow=never',
];

/** Every signature verifier's program, which `--format=%G?` would start: a def writes its own
 *  format, so exec switches these off beside `GIT_READ_OVERRIDES`. */
export const GIT_SIGNER_OVERRIDES: readonly string[] = [
  'gpg.program=false',
  'gpg.openpgp.program=false',
  'gpg.x509.program=false',
  'gpg.ssh.program=false',
];

/** `entries` as git's `-c <key=value>` words, each value quoted for the remote shell. */
export function gitConfigWords(entries: readonly string[]): string[] {
  return entries.flatMap((entry) => ['-c', shq(entry)]);
}

/** The environment exported before a read-only git call: no optional index lock (`git status`
 *  would otherwise rewrite the index), no prompt, no pager, and no transport at all — an empty
 *  `GIT_ALLOW_PROTOCOL` outranks every `protocol.<name>.allow` a repository sets, which
 *  `-c protocol.allow=never` does not, so a partial clone's lazy fetch of a missing blob (which
 *  would run the repository's uploadpack or an `ext::` url) fails instead; `GIT_NO_LAZY_FETCH`
 *  stops it earlier on git 2.44 and newer. `machineConfig` `ignored` also drops the system and
 *  global config (exec, whose def may name any read-only subcommand); the git ops trust them. */
export function gitReadExport(machineConfig: 'trusted' | 'ignored'): string {
  return [
    'export GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0 GIT_PAGER=cat',
    ...(machineConfig === 'ignored' ? ['GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null'] : []),
    'GIT_ALLOW_PROTOCOL= GIT_NO_LAZY_FETCH=1',
  ].join(' ');
}

/** The command-valued keys whose name a repository chooses (`filter.<driver>.clean|smudge|process`,
 *  which `status` and `diff` run on worktree files; `diff.<driver>.textconv|command`), read from
 *  `git config --list --name-only` (every scope git reads, includes followed) and each emptied, plus
 *  `filter.<driver>.required=false` so an emptied filter is skipped rather than fatal. A `-c` splits
 *  at the first `=`, so a driver whose name holds one cannot be named: the awk program then prints
 *  `refusal` and the caller refuses the run. */
export function gitDriverAwk(refusal: string): string {
  return String.raw`
/^filter\..+\.(clean|smudge|process)$/ || /^diff\..+\.(textconv|command)$/ { k = $0 "=" }
/^filter\..+\.required$/ { k = $0 "=false" }
k != "" { if (index($0, "=") > 0) bad = 1; else print k; k = "" }
END { if (bad) print "${refusal}" }
`;
}

/** The `git` a fast-forward pull runs as: no prompt, hooks, fsmonitor, pager or external diff, and
 *  the ext and fd transports switched off. The fetch needs the host's own credential helper and
 *  ssh command (global and system config), so the read overrides are not applied to it, and the
 *  caller sets `GIT_ALLOW_PROTOCOL` to the transports the upstream needs. */
export const GIT_PULL_COMMAND =
  'GIT_TERMINAL_PROMPT=0 git --no-pager -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.pager=cat -c diff.external= -c protocol.ext.allow=never -c protocol.fd.allow=never';
