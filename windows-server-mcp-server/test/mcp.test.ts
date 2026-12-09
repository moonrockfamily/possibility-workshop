import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { operations, resultSchema, type Result } from "../src/collector.js";

test("real stdio MCP lists schemas and targets and rejects unapproved input without network access", async () => {
  const directory = await mkdtemp(join(tmpdir(), "windows-inventory-test-"));
  const path = join(directory, "targets.json");
  await writeFile(path, JSON.stringify({ targets: [{ id: "lab-web", computerName: "web01.example.test" }] }));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [fileURLToPath(new URL("../src/index.js", import.meta.url)), "--config", path],
    stderr: "pipe",
  });
  transport.stderr?.on("data", () => {});
  const client = new Client({ name: "inventory-test", version: "1.0.0" });
  try {
    await client.connect(transport);
    const result = await client.listTools();
    assert.equal(result.tools.length, operations.length + 1);
    for (const tool of result.tools) {
      assert.equal(tool.annotations?.readOnlyHint, true);
      assert.ok(tool.outputSchema, tool.name);
      assert.ok(!JSON.stringify(tool.inputSchema).includes('"password"'));
      assert.ok(!JSON.stringify(tool.inputSchema).includes('"command"'));
    }
    const targets = await client.callTool({ name: "windows_list_targets", arguments: {} });
    assert.deepEqual(targets.structuredContent, { targets: [{ id: "lab-web", computerName: "web01.example.test" }] });
    const denied = await client.callTool({ name: "windows_get_services", arguments: { target: "unapproved" } });
    assert.equal(denied.isError, true);
    const invalid = await client.callTool({ name: "windows_get_events", arguments: { target: "lab-web", log_name: "Security" } });
    assert.equal(invalid.isError, true);
    const injected = await client.callTool({ name: "windows_get_system", arguments: { target: "lab-web", command: "whoami" } });
    assert.equal(injected.isError, true);
    const unsafe = await client.callTool({
      name: "windows_get_task_actions",
      arguments: { target: "lab-web", include_arguments: true },
    });
    assert.equal(unsafe.isError, true);
  } finally {
    await client.close();
    await rm(directory, { recursive: true });
  }
});

test("MCP collection succeeds end to end through every mocked PowerShell query", { skip: process.platform !== "win32" }, async () => {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [fileURLToPath(new URL("./fixture-server.js", import.meta.url))],
    stderr: "pipe",
  });
  transport.stderr?.on("data", () => {});
  const client = new Client({ name: "inventory-fixture-test", version: "1.0.0" });
  const results = new Map<string, Result>();
  try {
    await client.connect(transport);
    for (const operation of operations) {
      const output = await client.callTool({ name: `windows_get_${operation}`, arguments: { target: "lab-web", limit: 2 } });
      assert.notEqual(output.isError, true, operation);
      const parsed = resultSchema.parse(output.structuredContent);
      const text = output.content.find(content => content.type === "text");
      assert.ok(text && text.type === "text");
      assert.deepEqual(JSON.parse(text.text), parsed);
      assert.equal(parsed.operation, operation);
      assert.equal(parsed.target, "lab-web");
      assert.ok(!text.text.includes("SENSITIVE_SENTINEL"));
      results.set(operation, parsed);
    }
    const rows = (operation: string) => results.get(operation)!.items;
    const row = (operation: string) => rows(operation)[0]!;

    // Reference answers for the synthetic evaluation scenarios.
    const processId = row("tcp_connections").OwningProcess;
    assert.equal(rows("processes").find(item => item.Id === processId)?.Name, "worker");
    assert.equal(rows("services").find(item => item.ProcessId === processId)?.Name, "svc1");
    const pool = row("iis_sites").ApplicationPool;
    assert.equal(rows("iis_app_pools").find(item => item.Name === pool)?.RuntimeVersion, "v4.0");
    assert.equal(rows("iis_app_pools").find(item => item.Name === pool)?.State, "Started");
    assert.equal(row("iis_sites").Name, "Main");
    assert.equal(row("iis_sites").Protocols, "https");
    assert.equal(row("network_adapters").Addresses, row("tcp_connections").LocalAddress);
    assert.equal(row("network_adapters").DnsServers, "192.0.2.53");
    assert.equal(row("network_adapters").Gateways, "192.0.2.254");
    assert.equal(row("system").Name, "WEB01");
    assert.equal(row("system").LogicalProcessors, 4);
    assert.equal(row("scheduled_tasks").MissedRuns, 0);
    assert.equal(row("disks").FreeSpace, 250);
    const next = await client.callTool({
      name: "windows_get_services",
      arguments: { target: "lab-web", offset: results.get("services")!.next_offset!, limit: 2 },
    });
    const finalPage = resultSchema.parse(next.structuredContent);
    assert.equal(finalPage.items[0]?.Name, "svc3");
    assert.equal(finalPage.has_more, false);
  } finally {
    await client.close();
  }
});

test("MCP reports categorized IIS and remoting errors without remote details", { skip: process.platform !== "win32" }, async () => {
  for (const [failure, expected] of [
    ["missing-iis-module", "IIS_MANAGEMENT_MODULE_MISSING"],
    ["iis-import", "IIS_MODULE_IMPORT_FAILED"],
    ["iis-access", "ACCESS_DENIED"],
    ["iis-query", "REMOTE_COLLECTION_FAILED"],
    ["remote", "REMOTING_FAILED"],
  ]) {
    const env = Object.fromEntries(Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined));
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [fileURLToPath(new URL("./fixture-server.js", import.meta.url))],
      env: { ...env, INVENTORY_TEST_FAILURE: failure! },
      stderr: "pipe",
    });
    transport.stderr?.on("data", () => {});
    const client = new Client({ name: "inventory-error-test", version: "1.0.0" });
    try {
      await client.connect(transport);
      const output = await client.callTool({ name: "windows_get_iis_app_pools", arguments: { target: "lab-web" } });
      assert.equal(output.isError, true, failure);
      const text = output.content.find(content => content.type === "text");
      assert.ok(text && text.type === "text");
      assert.ok(text.text.includes(expected!), text.text);
      assert.ok(!text.text.includes("SENSITIVE_SENTINEL"), text.text);
    } finally {
      await client.close();
    }
  }
});
