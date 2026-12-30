// Pure policy for the lab guard: options, patterns, decisions and audit entries.
// Nothing here imports OpenCode or touches the network; index.ts wires it to the permission hook.

import { appendFileSync, mkdirSync } from "node:fs"
import { dirname } from "node:path"

export type Effect = "allow" | "ask" | "deny"
export type Mode = "deny" | "ask"

/**
 * `skip` blanks the mentions a rule tolerates before the rule is tested. It matches forward and consumes what it
 * reads, so testing stays linear. `blank` receives the whole match and the capture groups.
 */
export type ShellRule = { id: string; source: string; regex: RegExp; skip?: { regex: RegExp; blank: (match: string, ...groups: string[]) => string } }
export type PathPattern = { source: string; test: (path: string) => boolean }

export type GuardOptions = {
  dryRun: boolean
  mode: Mode
  exemptAgents: string[]
  /** Absolute, normalized. When empty, every edit is allowed unless a protected pattern matches. */
  allowedWriteRoots: string[]
  protectedWritePatterns: PathPattern[]
  denyReadPatterns: PathPattern[]
  deniedShellRegexes: ShellRule[]
  auditLog?: string
  log?: (line: string) => void
}

export type Validation =
  | { ok: true; options: GuardOptions }
  | { ok: false; errors: string[] }

/** The fields of OpenCode's PermissionEvaluation that the decision reads. */
export type PermissionEventLike = {
  agent?: string
  action: string
  resources: readonly unknown[]
  effect: Effect
}

export type Decision = {
  /** A rule matched the event. */
  matched: boolean
  /** The hook should write effect and message to the event. */
  apply: boolean
  /** The effect to write when apply is true; otherwise the event's own. */
  effect: Effect
  message?: string
  ruleId?: string
  resourceIndex?: number
}

export type AuditEntry = {
  ts: string
  action: string
  rule: string
  effect: Effect | "invalid"
  agent: string | null
  dryRun: boolean
  applied: boolean
}

export const OPTION_KEYS = [
  "dryRun",
  "mode",
  "exemptAgents",
  "allowedWriteRoots",
  "protectedWritePatterns",
  "denyReadPatterns",
  "deniedShellRegexes",
  "auditLog",
  "log",
] as const

export const DEFAULT_PROTECTED_WRITE_PATTERNS = [
  "/etc/**",
  "/usr/**",
  "/var/**",
  "/boot/**",
  "~/.config/opencode/**",
  "~/.local/state/opencode/**",
  "~/.local/share/opencode/**",
]

export const DEFAULT_DENY_READ_PATTERNS = [
  "**/.env",
  "**/.env.*",
  "**/servers.json",
  "**/.ssh/**",
]

/** Files named here are never denied as reads, whatever the read patterns say. */
export const READ_ALLOWLIST_BASENAMES = [".env.example"]

export type ShellRuleSpec = { id: string; regex: string; skip?: ShellRule["skip"] }

/**
 * Where a command word can start: at the beginning of the resource, after a separator (`;`, `&`, `|`, a newline, `(`,
 * `{` or a backtick, written \x60) or after `$(`, with optional whitespace.
 */
const START = String.raw`(?:^|(?<=[\n;&|({\x60])|\$\()\s*`
/**
 * What may stand between that start and the command word: `env` with options and assignments, plain `NAME=value`
 * assignments, and the wrappers `nohup`, `time`, `exec` and `nice` with theirs.
 */
const OPT = String.raw`--?[A-Za-z0-9][\w.-]*(?:=[^\s]*)?`
const WORD = String.raw`(?:"[^"]*"|'[^']*'|[^\s]+)`
const ASSIGN = String.raw`[A-Za-z_]\w*=${WORD}`
const LEAD = String.raw`(?:(?:${ASSIGN}|env(?:\s+(?:${ASSIGN}|${OPT}))*|(?:nohup|time|exec)(?:\s+${OPT})*|nice(?:\s+(?:${OPT}|\d+))*|xargs(?:\s+${OPT})*)\s+)*`
/** A command word at command position. */
const CMD = `${START}${LEAD}`
/** The start of the pipe-to-shell rule: a download on the left of a pipe, then `sudo` or `doas` if any. */
const PIPE = String.raw`\b(?:curl|wget)\b[^|;&]*\|\s*(?:(?:sudo|doas)\s+)*`
/** What may stand between the pipe and the interpreter: `env` with options, and a directory in front of either. */
const VIA = String.raw`(?:(?:\/(?:usr\/)?(?:local\/)?bin\/)?env(?:\s+-\S+)*\s+)?(?:\/(?:usr\/)?(?:local\/)?bin\/)?`
/**
 * A token that names a program for an interpreter: a flag carrying `m`, `c` or `e`, or a script file (a path, or one
 * of the usual extensions). Without one, `python3`, `node`, `perl`, `ruby` and `php` run what arrives on stdin.
 */
const FIXED_PROGRAM = String.raw`(?:\s-{1,2}[A-Za-z-]*[mceE][A-Za-z-]*(?=[\s=]|$)|\s(?!(?:\/dev\/(?:stdin|fd\/0))(?=\s|$))(?:[^\s<>-][^\s<>]*\/[^\s<>]*|[^\s<>-]*\.(?:py|js|mjs|cjs|ts|pl|rb|php))(?=[\s<>]|$))`

/** Rule ids are stable: they appear in messages and the audit log, never the command. */
/**
 * Roots the shell write rule protects: the system directories and OpenCode's own, each as a whole directory or below.
 * Unlike the edit globs it leaves `/var/tmp` alone as scratch, in any spelling that does not climb back out with `..`.
 */
const SHELL_ROOT = String.raw`(?:\/(?:etc|usr|boot|var(?!\/tmp(?![^\s"'|;&)]*\.\.)(?:[\/\s"'|;&)]|$)))(?=[\/\s"'|;&)]|$)|["']?(?:~|\$HOME|\$\{HOME\})["']?\/\.(?:config|local\/(?:state|share))\/opencode(?=[\/\s"'|;&)]|$))`
/** What may follow the destination operand of `cp`, `install` or `ln` before the command ends: flags, redirects, nothing. */
const OPERAND_TAIL = String.raw`(?:["']?(?:\s+(?:-{1,2}\S*|\d*[<>]\S*))*\s*(?:$|[|;&\n]))`
/**
 * A protected write through the shell: a redirect straight into a root; `tee`, `rm`, `mv`, `chmod`, `chown` or
 * `truncate` with a root among its operands; `cp`, `install` or `ln` whose destination is a root, as the last operand
 * or with `-t`; or a hard link, which would put a protected file somewhere writable.
 */
const PROTECTED_WRITE = String.raw`(?:\d*>>?\s*["']?\s*${SHELL_ROOT}|${START}(?:tee|chmod|chown|truncate|rm|mv)\b[^\n;&|]*${SHELL_ROOT}|${START}(?:cp|mv|install|ln)\b[^\n;&|]*\s(?:-t|--target-directory)(?:=|\s+["']?)${SHELL_ROOT}|${START}(?:cp|install|ln)\b(?![^\n;&|]*\s--?t(?:arget-directory)?(?=[\s=]|$))(?=[^\n;&|]*${SHELL_ROOT}[^\s|;&"']*${OPERAND_TAIL})|${START}ln\b(?![^\n;&|]*\s--?[A-Za-z]*s[A-Za-z]*(?=\s|$))(?![^\n;&|]*\s--sym[A-Za-z-]*(?=\s|$))(?=[^\n;&|]*${SHELL_ROOT}))`
const SECRET_PATH = String.raw`(?:^|[\s'"=<])(?:\S*\/)?(?:\.env(?![.\w])|\.env\.(?!example(?:\b|$))[A-Za-z0-9_.-]+|(?:\S*\/)?\.ssh(?:\/|\b)|\S*servers\.json\b|\S*opencode\.db\b)`

export const DEFAULT_DENIED_SHELL_REGEXES: ShellRuleSpec[] = [
  { id: "shell-pipe-to-shell", regex: String.raw`${PIPE}(?:${VIA}(?:bash|sh|zsh|dash|ksh)\b(?:\s|$)|${VIA}(?:python[0-9.]*|node|perl|ruby|php)\b(?![^|;&\n]*${FIXED_PROGRAM})(?:\s|$)|su\s+-c\s+(?:\S+\s+)*(?:bash|sh|zsh|dash|ksh)\b(?:\s|$))|<\(\s*(?:(?:sudo|doas)\s+)*(?:curl|wget)\b` },
  { id: "shell-sudo", regex: String.raw`${CMD}(?:sudo|doas|su)(?!\s+[A-Za-z_]\w*=)(\s|$)` },
  {
    id: "shell-system-package",
    regex: String.raw`${CMD}(?:(?:sudo|doas)\s+)?${LEAD}(?:(?:apt|apt-get|dnf|yum|brew|snap)\s+(?:-\S+\s+)*(?:install|reinstall|remove|purge|erase|update|upgrade|add|uninstall|autoremove|dist-upgrade|full-upgrade|groupinstall|groupupdate|distro-sync|swap|refresh|revert)(\s|$)|\bpacman\b[^\n;&|]*(?:--(?:remove|upgrade|sync|refresh|sysupgrade)\b|(?<!\S)-[A-Za-z]*[RU][A-Za-z]*(?=\s|$)|(?<!\S)-[A-Za-z]*S(?![A-Za-z]*[si])[A-Za-z]*(?=\s|$)))`,
  },
  { id: "shell-rm-rf", regex: String.raw`${CMD}rm\b(?=[^|;&\n]*(?:\s-[A-Za-z]*[rR][A-Za-z]*\b|\s--recursive\b))(?=[^|;&\n]*(?:\s-[A-Za-z]*f[A-Za-z]*\b|\s--force\b))` },
  { id: "shell-git-reset-hard", regex: String.raw`\bgit\s+(-C\s+\S+\s+|-\S+\s+)*reset\b[^|;&]*--hard\b` },
  { id: "shell-git-clean", regex: String.raw`\bgit\s+(-C\s+\S+\s+|-\S+\s+)*clean\b[^|;&]*(\s-[A-Za-z]*f[A-Za-z]*|\s--force)(\s|$)` },
  { id: "shell-power", regex: String.raw`${CMD}(?:(?:sudo|doas)\s+)?(?:shutdown|reboot|poweroff|halt)(\s|$)` },
  { id: "shell-mkfs-dd", regex: String.raw`${CMD}dd\s+[^|;&]*\bof=|${CMD}dd\s+[^|;&]*>|\bmkfs(?:\.[\w-]+)?\b` },
  { id: "shell-systemctl", regex: String.raw`${CMD}(?:(?:sudo|doas)\s+)?systemctl\b` },
  { id: "shell-opencode-service", regex: String.raw`\bopencode\s+(-\S+\s+)*service\s+(-\S+\s+)*(?:restart|stop)(\s|$)` },
  { id: "shell-opencode-state", regex: String.raw`\b(?:servers\.json|opencode\.db)\b` },
  {
    id: "shell-secret-path",
    regex: String.raw`${SECRET_PATH}`,
    // `ls`, `stat`, `test`, `[`, the path tools and git's name listings cannot show a file's content: a `.env` (or a
    // `.env.*`) named right after them, as their operand, is tolerated. Not when the command's output is piped on,
    // which would hand the name to whatever comes next (`ls .env | xargs cat`). Any other mention is not. The tail
    // up to the command's end is consumed with the operand (`>&` is a redirect, not a separator), so the command is
    // read once however many listers it names.
    skip: {
      regex: /(\b(?:ls|stat|test|realpath|basename|dirname|check-ignore|ls-files)|\[\[?)\s+(?:-{1,2}[\w.-]+\s+)*(?:\S*\/)?\.env(?=[.\s"']|$)((?:[^|;&\n]*>\s*&)*[^|;&\n]*(?:[|;&\n]|$))/g,
      /** Blanks the listed operand (group 1) unless group 2 ends in a pipe, which keeps the mention. */
      blank: (match, listed, tail) => (tail.endsWith("|") ? match : `${listed}.listed${tail}`),
    },
  },
  { id: "shell-protected-write", regex: String.raw`${PROTECTED_WRITE}` },
]

/** A glob for paths: `**` spans directories, `*` and `?` stay inside one, everything else is literal. */
export function globToRegExp(pattern: string): RegExp {
  const segments = pattern.split("/")
  let source = "^"
  segments.forEach((segment, index) => {
    const last = index === segments.length - 1
    if (segment === "**") {
      source += last ? "(?:.*)" : "(?:.*/)?"
      return
    }
    source += segment.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]")
    if (!last) source += "/"
  })
  return new RegExp(source + "$")
}

const DRIVE = /^[A-Za-z]:\//
const DRIVE_OR_SLASH = /^(?:\/|[A-Za-z]:[\\/])/
const DRIVE_ROOT = /^[A-Za-z]:$/

/** `~` and `$HOME` expanded, backslashes to slashes, `.` and `..` collapsed, no trailing slash. Symlinks are not followed. */
export function normalizePath(input: string, home: string, cwd?: string): string {
  let path = input.trim()
  if (path === "~" || path === "$HOME") path = home
  else if (path.startsWith("~/")) path = home + path.slice(1)
  else if (path.startsWith("$HOME/")) path = home + path.slice(5)
  path = path.replace(/\\/g, "/")
  if (!path.startsWith("/") && !DRIVE.test(path) && cwd) path = cwd.replace(/\\/g, "/").replace(/\/+$/, "") + "/" + path
  const rooted = path.startsWith("/")
  const parts: string[] = []
  for (const part of path.split("/")) {
    if (part === "" || part === ".") continue
    if (part === "..") {
      if (parts.length > 0 && !(parts.length === 1 && DRIVE_ROOT.test(parts[0]))) parts.pop()
      continue
    }
    parts.push(part)
  }
  const joined = parts.join("/")
  return rooted ? "/" + joined : joined || "."
}

function underRoot(path: string, root: string): boolean {
  return root === "/" || path === root || path.startsWith(root + "/")
}

function stringArray(value: unknown, key: string, errors: string[]): string[] {
  if (!Array.isArray(value)) {
    errors.push(`${key}: must be an array of strings`)
    return []
  }
  const out: string[] = []
  value.forEach((item, index) => {
    if (typeof item !== "string" || item.trim() === "") errors.push(`${key}[${index}]: must be a non-empty string`)
    else out.push(item.trim())
  })
  return out
}

function compilePatterns(sources: string[], home: string, key: string, errors: string[]): PathPattern[] {
  const patterns: PathPattern[] = []
  const normHome = home.replace(/\\/g, "/").replace(/\/+$/, "")
  sources.forEach((source, index) => {
    const rooted = source.startsWith("/") || source.startsWith("~") || source.startsWith("$HOME") || source.startsWith("**") || DRIVE_OR_SLASH.test(source)
    if (!rooted) {
      errors.push(`${key}[${index}]: must start with /, ~, $HOME or **`)
      return
    }
    if (source.length > 1 && (source.endsWith("/") || source.endsWith("\\"))) {
      errors.push(`${key}[${index}]: must not end with /`)
      return
    }
    const expanded = (
      source === "~" || source.startsWith("~/") ? normHome + source.slice(1) : source.startsWith("$HOME/") ? normHome + source.slice(5) : source
    ).replace(/\\/g, "/")
    try {
      const regex = globToRegExp(expanded)
      patterns.push({ source, test: (path: string) => regex.test(path) })
    } catch {
      errors.push(`${key}[${index}]: not a valid path pattern`)
    }
  })
  return patterns
}

/** Strict: an unknown key, a wrong type or an invalid pattern is an error. Arrays replace their defaults. */
export function validateOptions(raw: unknown, env: { home: string; cwd?: string }): Validation {
  const errors: string[] = []
  if (raw !== undefined && (typeof raw !== "object" || raw === null || Array.isArray(raw))) {
    return { ok: false, errors: ["options: must be an object"] }
  }
  const input = (raw ?? {}) as Record<string, unknown>
  for (const key of Object.keys(input)) {
    if (!(OPTION_KEYS as readonly string[]).includes(key)) errors.push(`${key}: unknown option`)
  }
  const dryRun = input.dryRun ?? false
  if (typeof dryRun !== "boolean") errors.push("dryRun: must be a boolean")
  const mode = input.mode ?? "deny"
  if (mode !== "deny" && mode !== "ask") errors.push("mode: must be \"deny\" or \"ask\"")
  const exemptAgents = stringArray(input.exemptAgents ?? [], "exemptAgents", errors)
  const roots = stringArray(input.allowedWriteRoots ?? [], "allowedWriteRoots", errors)
  const allowedWriteRoots: string[] = []
  roots.forEach((root, index) => {
    if (!root.startsWith("/") && !root.startsWith("~") && !root.startsWith("$HOME/") && !root.startsWith("$HOME") && !DRIVE_OR_SLASH.test(root)) {
      errors.push(`allowedWriteRoots[${index}]: must be an absolute path or start with ~`)
    } else allowedWriteRoots.push(normalizePath(root, env.home, env.cwd))
  })
  const protectedWritePatterns = compilePatterns(stringArray(input.protectedWritePatterns ?? DEFAULT_PROTECTED_WRITE_PATTERNS, "protectedWritePatterns", errors), env.home, "protectedWritePatterns", errors)
  const denyReadPatterns = compilePatterns(stringArray(input.denyReadPatterns ?? DEFAULT_DENY_READ_PATTERNS, "denyReadPatterns", errors), env.home, "denyReadPatterns", errors)
  const deniedShellRegexes: ShellRule[] = []
  const regexes = stringArray(input.deniedShellRegexes ?? DEFAULT_DENIED_SHELL_REGEXES.map((rule) => rule.regex), "deniedShellRegexes", errors)
  regexes.forEach((source, index) => {
    const known = DEFAULT_DENIED_SHELL_REGEXES.find((rule) => rule.regex === source)
    try {
      deniedShellRegexes.push({ id: known ? known.id : `shell-custom-${index + 1}`, source, regex: new RegExp(source), skip: known?.skip })
    } catch {
      errors.push(`deniedShellRegexes[${index}]: not a valid regular expression`)
    }
  })
  let auditLog: string | undefined
  if (input.auditLog !== undefined) {
    if (typeof input.auditLog !== "string" || (input.auditLog as string).trim() === "") errors.push("auditLog: must be a non-empty path")
    else auditLog = normalizePath((input.auditLog as string).trim(), env.home, env.cwd)
  }
  let log: ((line: string) => void) | undefined
  if (input.log !== undefined) {
    if (typeof input.log !== "function") errors.push("log: must be a function")
    else log = input.log as (line: string) => void
  }
  if (errors.length > 0) return { ok: false, errors }
  return { ok: true, options: { dryRun, mode, exemptAgents, allowedWriteRoots, protectedWritePatterns, denyReadPatterns, deniedShellRegexes, auditLog, log } }
}

const pass = (event: PermissionEventLike): Decision => ({ matched: false, apply: false, effect: event.effect })

const WHAT: Record<string, string> = { shell: "shell command", edit: "edit path", read: "read path" }

/**
 * The decision for one permission event. An event already denied is never touched; an exempt agent is never touched;
 * otherwise the first matching rule wins. Protected edit patterns come before the allowed roots.
 */
export function decide(options: GuardOptions, event: PermissionEventLike, env: { home: string; cwd?: string }): Decision {
  if (event.effect === "deny") return pass(event)
  if (event.agent !== undefined && options.exemptAgents.includes(event.agent)) return pass(event)
  const resources = event.resources.map((resource) => (typeof resource === "string" ? resource : ""))
  let ruleId: string | undefined
  let resourceIndex: number | undefined
  const hit = (id: string, index: number) => {
    if (ruleId === undefined) {
      ruleId = id
      resourceIndex = index
    }
  }
  if (event.action === "shell") {
    resources.forEach((command, index) => {
      for (const rule of options.deniedShellRegexes) {
        if (command !== "" && rule.regex.test(rule.skip ? command.replace(rule.skip.regex, rule.skip.blank) : command)) hit(rule.id, index)
      }
    })
  } else if (event.action === "edit" && resources.length > 0) {
    resources.forEach((resource, index) => {
      if (resource === "") return
      const path = normalizePath(resource, env.home, env.cwd)
      if (options.protectedWritePatterns.some((pattern) => pattern.test(path))) hit("edit-protected", index)
      else if (options.allowedWriteRoots.length > 0 && !options.allowedWriteRoots.some((root) => underRoot(path, root))) hit("edit-outside-roots", index)
    })
  } else if (event.action === "read") {
    resources.forEach((resource, index) => {
      if (resource === "") return
      const path = normalizePath(resource, env.home, env.cwd)
      const base = path.slice(path.lastIndexOf("/") + 1)
      if (READ_ALLOWLIST_BASENAMES.includes(base)) return
      if (options.denyReadPatterns.some((pattern) => pattern.test(path))) hit("read-denied", index)
    })
  }
  if (ruleId === undefined) return pass(event)
  const effect: Effect = options.mode
  const apply = !options.dryRun && effect !== event.effect
  const what = WHAT[event.action] ?? event.action
  const message =
    effect === "deny"
      ? `Blocked by lab-guard: ${what} matches rule "${ruleId}"${options.dryRun ? " (dry run)" : ""}`
      : `Lab-guard: ${what} matches rule "${ruleId}"; confirm before it runs`
  return { matched: true, apply, effect, message, ruleId, resourceIndex }
}

/** The audit line for a decision: a timestamp, the action, the rule, the effect, the agent. Nothing else. */
export function auditEntry(decision: Decision, event: PermissionEventLike, options: GuardOptions): AuditEntry {
  return {
    ts: new Date().toISOString(),
    action: event.action,
    rule: decision.ruleId ?? "none",
    effect: decision.matched ? decision.effect : event.effect,
    agent: event.agent ?? null,
    dryRun: options.dryRun,
    applied: decision.apply,
  }
}

/** Appends one JSON line per entry. A write failure is reported through `log` and never blocks the decision. */
export function createAuditWriter(path: string, log?: (line: string) => void): (entry: AuditEntry) => void {
  return (entry) => {
    try {
      mkdirSync(dirname(path), { recursive: true })
      appendFileSync(path, JSON.stringify(entry) + "\n", "utf-8")
    } catch {
      log?.("[lab-guard] audit_write_failed")
    }
  }
}
