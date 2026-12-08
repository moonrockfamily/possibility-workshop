import { fileURLToPath } from "node:url";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { executePowerShell } from "../src/collector.js";
import { createServer } from "../src/server.js";

// Test-only server: every remote provider is replaced by the PowerShell harness.
await serveStdio(() => createServer({
  targets: [{ id: "lab-web", computerName: "web01.example.test" }],
}, (request, signal) => executePowerShell(request, signal,
  fileURLToPath(new URL("../../test/powershell-harness.ps1", import.meta.url)))));
