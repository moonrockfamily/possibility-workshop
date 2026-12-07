import { spawnSync } from "node:child_process";
import { win32 } from "node:path";
import { fileURLToPath } from "node:url";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { pageSchema } from "../src/collector.js";
import { createServer } from "../src/server.js";

// Test-only server: every remote provider is replaced by the PowerShell harness.
await serveStdio(() => createServer({
  targets: [{ id: "lab-web", computerName: "web01.example.test" }],
}, async request => {
  const executable = win32.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const result = spawnSync(executable, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File",
    fileURLToPath(new URL("../../test/powershell-harness.ps1", import.meta.url))], {
    input: JSON.stringify(request), encoding: "utf8", timeout: 15_000,
    env: { ...process.env, INVENTORY_TEST_FAILURE: "" },
  });
  if (result.status !== 0) throw new Error(`Fixture query failed: ${result.stderr}`);
  return pageSchema.parse(JSON.parse(result.stdout));
}));
