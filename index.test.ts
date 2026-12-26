// The plugin's wiring, with a mock @opencode/plugin and a mock context: no server, no credentials, no network.
import { afterEach, describe, expect, mock, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const definitions: any[] = []
mock.module("@opencode/plugin", () => ({ Plugin: { define(definition: any) { definitions.push(definition); return definition } } }))
const plugin = (await import("./index.ts")).default as any

const tempDirs: string[] = []
afterEach(() => {
  while (tempDirs.length) rmSync(tempDirs.pop()!, { recursive: true, force: true })
})

/** Loads the plugin against a mock context and returns its evaluate hook with the lines it logged. */
async function load(options?: unknown) {
  const hooks: Record<string, (event: any) => Promise<void>> = {}
  const lines: string[] = []
  const logged = async (work: () => Promise<unknown>) => {
    const original = console.error
    console.error = (line: string) => { lines.push(String(line)) }
    try {
      return await work()
    } finally {
      console.error = original
    }
  }
  await logged(() => plugin.setup({ options, location: { directory: "/path/to/lab" }, permission: { async hook(name: string, handler: any) { hooks[name] = handler } } }))
  const evaluate = hooks.evaluate
  if (!evaluate) throw new Error("the plugin registered no evaluate hook")
  const run = (action: string, resources: string[], effect: "allow" | "ask" | "deny" = "allow", agent?: string) => {
    const event = { sessionID: "ses_test", action, resources, effect, ...(agent ? { agent } : {}) }
    return logged(() => evaluate(event)).then(() => event)
  }
  return { evaluate, run, lines }
}

describe("the plugin", () => {
  test("defines itself as opencode.lab-guard and registers one evaluate hook", async () => {
    expect(plugin.id).toBe("opencode.lab-guard")
    expect(typeof plugin.setup).toBe("function")
    const { lines } = await load()
    expect(lines).toEqual(["[lab-guard] active mode=deny dryRun=false exempt=0 roots=0 shell_rules=13 audit=off"])
  })

  test("a matching command is denied with a reason that names the rule and nothing of the command", async () => {
    process.env.HOME = "/home/tester"
    const { run, lines } = await load()
    const event = await run("shell", ["sudo apt install hunter2-secret"])
    expect(event.effect).toBe("deny")
    expect(event.message).toBe('Blocked by lab-guard: shell command matches rule "shell-sudo"')
    expect(lines.join("\n")).not.toContain("hunter2")
    expect(lines.at(-1)).toBe("[lab-guard] decision action=shell rule=shell-sudo effect=deny agent=default applied=true")
  })

  test("a denied read under the home directory is matched by its expanded pattern", async () => {
    process.env.HOME = "/home/tester"
    const { run } = await load()
    const event = await run("read", ["~/.ssh/id_ed25519", "README.md"], "allow", "free")
    expect(event.effect).toBe("deny")
    expect(event.message).toBe('Blocked by lab-guard: read path matches rule "read-denied"')
    expect(event.message).not.toContain("id_ed25519")
  })

  test("dry run leaves the effect alone and logs the intended decision", async () => {
    process.env.HOME = "/home/tester"
    const { run, lines } = await load({ dryRun: true })
    const event = await run("edit", ["/etc/passwd"])
    expect(event.effect).toBe("allow")
    expect(event.message).toBeUndefined()
    expect(lines.at(-1)).toBe("[lab-guard] decision action=edit rule=edit-protected effect=deny agent=default applied=false")
  })

  test("an event already denied is passed through untouched", async () => {
    process.env.HOME = "/home/tester"
    const { run } = await load()
    const event = await run("shell", ["sudo reboot"], "deny")
    expect(event).toEqual({ sessionID: "ses_test", action: "shell", resources: ["sudo reboot"], effect: "deny" })
  })

  test("ask mode turns an allowed command into a question with the rule as its message", async () => {
    process.env.HOME = "/home/tester"
    const { run } = await load({ mode: "ask", exemptAgents: ["explore"] })
    const asked = await run("shell", ["git clean -fd"], "allow", "build")
    expect(asked.effect).toBe("ask")
    expect(asked.message).toBe('Lab-guard: shell command matches rule "shell-git-clean"; confirm before it runs')
    const exempt = await run("shell", ["git clean -fd"], "allow", "explore")
    expect(exempt.effect).toBe("allow")
    expect(exempt.message).toBeUndefined()
  })

  test("invalid options fail closed: everything is denied and the log names the keys, not the values", async () => {
    process.env.HOME = "/home/tester"
    const { run, lines } = await load({ mode: "yolo-secret", allowedWriteRoots: [42] })
    expect(lines[0]).toBe('[lab-guard] invalid_options mode: must be "deny" or "ask"')
    expect(lines[1]).toBe("[lab-guard] invalid_options allowedWriteRoots[0]: must be a non-empty string")
    expect(lines[2]).toBe("[lab-guard] fail_closed errors=2")
    const event = await run("edit", ["README.md"])
    expect(event.effect).toBe("deny")
    expect(event.message).toBe("Blocked by lab-guard: its options are invalid; fix them in opencode.json (the server log names the option keys)")
    expect(lines.join("\n")).not.toContain("yolo-secret")
  })

  test("the audit log receives one JSON line per match and nothing of the command", async () => {
    process.env.HOME = "/home/tester"
    const dir = mkdtempSync(join(tmpdir(), "lab-guard-hook-"))
    tempDirs.push(dir)
    const path = join(dir, "audit.jsonl")
    const { run } = await load({ auditLog: path })
    await run("shell", ["mkfs.ext4 /dev/sda1", "ls"], "allow", "free")
    await run("shell", ["ls"])
    const lines = readFileSync(path, "utf-8").trim().split("\n")
    expect(lines).toHaveLength(1)
    expect(JSON.parse(lines[0])).toMatchObject({ action: "shell", rule: "shell-mkfs-dd", effect: "deny", agent: "free", applied: true, dryRun: false })
    expect(lines[0]).not.toContain("sda1")
  })

  test("a custom log function receives the decision line instead of the server log", async () => {
    process.env.HOME = "/home/tester"
    const seen: string[] = []
    const { run, lines } = await load({ log: (line: string) => seen.push(line) })
    await run("shell", ["shutdown now"])
    expect(seen).toEqual(["decision action=shell rule=shell-power effect=deny agent=default applied=true"])
    expect(lines).toHaveLength(1)
  })
})
