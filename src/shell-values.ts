import { shq } from './quote.ts';

/** Characters a remote shell (or a shell the command itself starts) gives meaning to. Quoting makes
 *  each harmless on sshepherd's own command line; refusing them keeps a value from becoming code
 *  in whatever the declared command hands it to next. */
export const SHELL_METACHARS = /[;&|`$<>(){}[\]*?!~#'"\\]/;

/** A NUL, line break, tab, escape or any other C0 control character, or DEL. */
export function hasControlChar(value: string): boolean {
  return [...value].some((char) => {
    const code = char.codePointAt(0) ?? 0;
    return code <= 0x1f || code === 0x7f;
  });
}

/** Sets the shell variable `variable` to the path `call` prints (a `realpath` run), read through
 *  an `x` sentinel so a name ending in a newline survives command substitution, then the one
 *  newline realpath adds removed. `onMissing` runs when the call fails, `onNewline` when the
 *  resolved path still holds a newline. The script must have set `nl` to a newline first. */
export function realpathRead(
  variable: string,
  call: string,
  onMissing: string,
  onNewline: string,
): string[] {
  return [
    `${variable}=$(${call} && echo x) || ${onMissing}`,
    `${variable}=\${${variable}%x}`,
    `${variable}=\${${variable}%"$nl"}`,
    `case "$${variable}" in *"$nl"*) ${onNewline} ;; esac`,
  ];
}

/** `onEscape` unless the shell word `subject` (a quoted variable or command substitution) is the
 *  resolved root held in `rootVariable` or lies under it. */
export function insideRoot(subject: string, rootVariable: string, onEscape: string): string {
  return `case ${subject} in "$${rootVariable}"|"$${rootVariable}"/*) ;; *) ${onEscape} ;; esac`;
}

/** The shell functions `ownerWalk` calls, for a command `asUser` (a sudo lead) starts as `target`
 *  (a quoted user name): `tu` is the target's uid (`onIdFail` when `id` fails), `tw <uid>` succeeds
 *  for a trusted writer (root, the target, or unless `strictWriters` a system account: a uid below
 *  the host's `UID_MIN` in /etc/login.defs, read once when first needed, 1000 when it names none, that `getent passwd` knows and
 *  that is not `nobody`/65534), `gt <gid>` succeeds when everyone in that group is a trusted writer
 *  (by `getent group` and `getent passwd`), and `ck <path>` returns 0 for a component only trusted
 *  writers can change, 1 for one someone else can change (or that cannot be listed), and 2 where
 *  the login user cannot list it and its parent lets no one else through, which ends the walk.
 *  `inPlace` is the prefix that runs a command where the program runs (`'docker' 'exec'
 *  '<container>' `, or empty). */
export function ownerWalkHelpers(
  inPlace: string,
  asUser: string,
  target: string,
  onIdFail: string,
  strictWriters = false,
): string[] {
  return [
    `tu=$(${inPlace}id -u ${target}) || ${onIdFail}`,
    ...(strictWriters
      ? ['um=0', 'ul() { :; }']
      : [
          'um=',
          `ul() { [ -z "$um" ] || return 0; um=1000; ld=$(${inPlace}sed -n 's/^UID_MIN[[:space:]]\\{1,\\}\\([^[:space:]]*\\).*/\\1/p' /etc/login.defs 2>/dev/null) && [ -n "$ld" ] || return 0; um=\${ld##*"$nl"}; case "$um" in ''|*[!0-9]*) um=0 ;; esac; }`,
        ]),
    'pw=; pk=',
    `pf() { [ -z "$pk" ] || return 0; pw=$(${inPlace}getent passwd 2>/dev/null) || return 1; pk=1; }`,
    'tw() {',
    '  [ "$1" = 0 ] || [ "$1" = "$tu" ] && return 0',
    `  case "$1" in ''|*[!0-9]*) return 1 ;; esac`,
    '  ul; [ "$1" != 65534 ] && [ "$1" -lt "$um" ] 2>/dev/null && pf || return 1',
    `  printf '%s\\n' "$pw" | { while IFS=: read -r n x u x; do [ "$u" = "$1" ] || continue; [ "$n" != nobody ] && exit 0; exit 1; done; exit 1; }`,
    '}',
    `nu() { printf '%s\\n' "$pw" | { while IFS=: read -r n x u x; do [ "$n" = "$1" ] && printf '%s' "$u" && exit 0; done; exit 1; }; }`,
    'gt() {',
    `  e=$(${inPlace}getent group "$1" 2>/dev/null) && [ -n "$e" ] || return 1`,
    `  a=$(${inPlace}getent group 2>/dev/null) || return 1`,
    '  ul; pf || return 1',
    `  printf '%s\\n%s\\n' "$e" "$a" | { while IFS= read -r l; do`,
    `    r=\${l#*:}; r=\${r#*:}; [ "\${r%%:*}" = "$1" ] || continue`,
    `    case "$r" in *:*) m=\${r#*:} ;; *) m= ;; esac`,
    `    IFS=,; for w in $m; do [ "$w" = ${target} ] || tw "$(nu "$w")" || exit 1; done`,
    '  done; exit 0; } || return 1',
    `  printf '%s\\n' "$pw" | while IFS=: read -r w x u g x; do [ "$g" != "$1" ] || tw "$u" || exit 1; done`,
    '}',
    'ck() {',
    `  if m=$(${inPlace}ls -ldn -- "$1" 2>/dev/null); then :; else`,
    '    [ -n "$pm" ] || return 1',
    '    case "$pm" in ?????????[xt]*) ;; ??????[xs]*) gt "$pg" && return 2 ;; *) return 2 ;; esac',
    `    m=$(${asUser} ls -ldn -- "$1" 2>/dev/null) || return 1`,
    '  fi',
    '  set -- $m',
    '  pm=$1; pg=$4',
    '  case "$1" in ????????w*|??????????+*) return 1 ;; esac',
    '  tw "$3" || return 1',
    '  case "$1" in ?????w*) gt "$4" || return 1 ;; esac',
    '}',
  ];
}

/** Walks every component of the resolved path in `variable` from `/` down with `ck`
 *  (`ownerWalkHelpers`), running `onWritable(<component word>)` at the first one a writer `tw`
 *  does not trust could change, so no one else can swap a directory on the way. */
export function ownerWalk(variable: string, onWritable: (component: string) => string): string[] {
  return [
    'pm=; pg=; k=0',
    'ck / || k=$?',
    `[ "$k" = 1 ] && ${onWritable('/')}`,
    `c=; s=\${${variable}#/}`,
    'while [ "$k" = 0 ] && [ -n "$s" ]; do',
    `  c=$c/\${s%%/*}`,
    '  ck "$c" || k=$?',
    `  [ "$k" = 1 ] && ${onWritable('"$c"')}`,
    `  case "$s" in */*) s=\${s#*/} ;; *) s= ;; esac`,
    'done',
  ];
}

/** What a remote path check does when the path is missing, holds a newline, resolves outside its
 *  root, or passes a component someone else can write. */
export interface PathCheckFailures {
  missing: string;
  newline: string;
  escape: string;
  writable: (component: string) => string;
}

/** The check for one path under `root` (an absolute directory): both resolved by
 *  `<run> realpath -e --` into `<rootVariable>` and `<variable>` (`realpathRead`), the path refused
 *  unless it is the root or lies under it (`insideRoot`), then every component walked
 *  (`ownerWalk`, which needs `ownerWalkHelpers` emitted once before). `run` is the prefix the
 *  program itself starts with (a sudo lead, or empty to resolve as the login user). */
export function pathUnderRoot(
  root: string,
  value: string,
  rootVariable: string,
  variable: string,
  run: string,
  fail: PathCheckFailures,
): string[] {
  return [
    ...realpathRead(rootVariable, `${run} realpath -e -- ${shq(root)}`, fail.missing, fail.newline),
    ...realpathRead(variable, `${run} realpath -e -- ${shq(value)}`, fail.missing, fail.newline),
    insideRoot(`"$${variable}"`, rootVariable, fail.escape),
    ...ownerWalk(variable, fail.writable),
  ];
}
