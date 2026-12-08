import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, win32 } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

test("pipe bridge rejects the wrong server identity and relays MCP messages", { skip: process.platform !== "win32", timeout: 30_000 }, async () => {
  const powershell = win32.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const whoami = spawnSync("whoami.exe", [], { encoding: "utf8" });
  assert.equal(whoami.status, 0, whoami.stderr);
  const account = whoami.stdout.trim();
  const directory = await mkdtemp(join(tmpdir(), "inventory-pipe-test-"));
  const config = join(directory, "targets.json");
  await writeFile(config, JSON.stringify({ targets: [{ id: "lab-web", computerName: "web01.example.test" }] }));
  const pipe = `windows-inventory-test-${process.pid}`;
  const hostScript = fileURLToPath(new URL("../../powershell/PipeHost.ps1", import.meta.url));
  const proxyScript = fileURLToPath(new URL("../../powershell/PipeProxy.ps1", import.meta.url));
  const serverScript = fileURLToPath(new URL("../src/index.js", import.meta.url));
  const host = spawn(powershell, [
    "-NoLogo", "-NoProfile", "-NonInteractive", "-File", hostScript,
    "-PipeName", pipe, "-ServerAccount", account, "-ClientAccount", account,
    "-NodePath", process.execPath, "-ServerPath", serverScript, "-ConfigPath", config,
    "-MaxConnections", "2",
  ], { stdio: ["ignore", "pipe", "pipe"] });
  let diagnostics = "";
  let hostOutput = "";
  host.stdout.on("data", (chunk: Buffer) => { hostOutput += chunk.toString(); });
  const ready = new Promise<void>((resolve, reject) => {
    host.stderr.on("data", (chunk: Buffer) => {
      diagnostics += chunk.toString();
      if (diagnostics.includes("Waiting for a local MCP client")) resolve();
    });
    host.once("error", reject);
    host.once("exit", code => {
      if (!diagnostics.includes("Waiting for a local MCP client")) reject(new Error(`Pipe host exited ${code}: ${diagnostics}`));
    });
  });
  const exited = new Promise<number | null>(resolve => host.once("close", resolve));
  try {
    await ready;
    const denied = spawnSync(powershell, [
      "-NoLogo", "-NoProfile", "-NonInteractive", "-File", proxyScript,
      "-PipeName", pipe, "-ServerAccount", "unexpected\\account",
    ], { input: "sensitive request", encoding: "utf8", timeout: 10_000 });
    assert.notEqual(denied.status, 0);
    assert.match(denied.stderr, /identity does not match/);
    assert.equal(denied.stdout, "");

    const transport = new StdioClientTransport({
      command: powershell,
      args: ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", proxyScript, "-PipeName", pipe, "-ServerAccount", account],
      stderr: "pipe",
    });
    transport.stderr?.on("data", () => {});
    const client = new Client({ name: "pipe-test", version: "1.0.0" });
    try {
      await client.connect(transport);
      assert.ok((await client.listTools()).tools.some(tool => tool.name === "windows_list_targets"));
      const result = await client.callTool({ name: "windows_list_targets", arguments: {} });
      assert.deepEqual(result.structuredContent, { targets: [{ id: "lab-web", computerName: "web01.example.test" }] });
    } finally {
      await client.close();
    }
    assert.equal(await exited, 0, diagnostics);
    assert.match(diagnostics, /Ready to help: inventory bridge is starting/);
    for (const session of [1, 2]) {
      assert.match(diagnostics, new RegExp(`Client connected \\(session ${session}\\)`));
      assert.match(diagnostics, new RegExp(`Session ${session} ended after \\d{2}:\\d{2}:\\d{2}`));
    }
    assert.match(diagnostics, /Inventory server is running \(PID \d+\)/);
    assert.match(diagnostics, /All done: served 2 session\(s\)/);
    assert.ok(!diagnostics.includes("sensitive request"));
    assert.equal(hostOutput, "");
  } finally {
    if (host.exitCode === null && host.pid !== undefined) {
      spawnSync(powershell, ["-NoProfile", "-NonInteractive", "-Command", `Stop-Process -Id ${host.pid} -ErrorAction Stop`]);
    }
    await rm(directory, { recursive: true });
  }
});
