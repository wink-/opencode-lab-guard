// The OpenCode V2 server plugin: one permission hook that applies the policy in logic.ts.
// Tested against OpenCode 2.6.7. A best-effort policy guard, not an operating-system sandbox.
import { Plugin } from "@opencode/plugin"
import { homedir } from "node:os"
import { auditEntry, createAuditWriter, decide, validateOptions, type PermissionEventLike } from "./logic.ts"

type Evaluation = {
  sessionID: string
  agent?: string
  action: string
  resources: readonly string[]
  effect: "allow" | "ask" | "deny"
  message?: string
}

type GuardContext = {
  options?: unknown
  location?: { directory?: string }
  permission: { hook(name: "evaluate", handler: (event: Evaluation) => Promise<void>): Promise<unknown> }
}

/** One line to the server log: reason codes only, never a command or a path. */
function report(line: string): void {
  console.error(`[lab-guard] ${line}`)
}

export default Plugin.define({
  id: "opencode.lab-guard",
  async setup(ctx) {
    const context = ctx as GuardContext
    const env = { home: process.env.HOME || homedir(), cwd: context.location?.directory }
    const validation = validateOptions(context.options ?? {}, env)
    if (!validation.ok) {
      // Fail closed: until the options are fixed, every allow or ask becomes a deny, for every agent.
      for (const error of validation.errors) report(`invalid_options ${error}`)
      await context.permission.hook("evaluate", async (event) => {
        if (event.effect === "deny") return
        event.effect = "deny"
        event.message = "Blocked by lab-guard: its options are invalid; fix them in opencode.json (the server log names the option keys)"
      })
      report(`fail_closed errors=${validation.errors.length}`)
      return
    }
    const options = validation.options
    const write = options.auditLog ? createAuditWriter(options.auditLog, report) : undefined
    const log = options.log ?? report
    await context.permission.hook("evaluate", async (event) => {
      const decision = decide(options, event as PermissionEventLike, env)
      if (decision.matched) {
        if (write) write(auditEntry(decision, event as PermissionEventLike, options))
        log(
          `decision action=${event.action} rule=${decision.ruleId} effect=${decision.effect} agent=${event.agent ?? "default"} applied=${decision.apply}`,
        )
      }
      if (decision.apply) {
        event.effect = decision.effect
        event.message = decision.message
      }
    })
    report(
      `active mode=${options.mode} dryRun=${options.dryRun} exempt=${options.exemptAgents.length} roots=${options.allowedWriteRoots.length} shell_rules=${options.deniedShellRegexes.length} audit=${options.auditLog ? "on" : "off"}`,
    )
  },
})
