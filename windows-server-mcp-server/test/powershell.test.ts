import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { win32 } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { executePowerShell, operations, pageSchema, type Request } from "../src/collector.js";

const executable = win32.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
const harness = fileURLToPath(new URL("../../test/powershell-harness.ps1", import.meta.url));
function run(operation: string, extra: Record<string, unknown> = {}, failure = "") {
  return spawnSync(executable, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", harness], {
    input: JSON.stringify({ computerName: "web01.example.test", operation, offset: 0, limit: 2, logName: "System", hours: 24, ...extra }),
    encoding: "utf8", timeout: 15_000, env: { ...process.env, INVENTORY_TEST_FAILURE: failure },
  });
}

test("Windows PowerShell 5.1 executes all fixed queries with remoting mocked and sensitive fields excluded", { skip: process.platform !== "win32" }, () => {
  for (const operation of operations) {
    const result = run(operation);
    assert.equal(result.status, 0, `${operation}: ${result.stderr} ${result.error ?? ""}`);
    const page = pageSchema.parse(JSON.parse(result.stdout));
    assert.ok(Array.isArray(page.items), operation);
    assert.ok(page.items.length > 0 && page.items.length <= 2, operation);
    assert.equal(page.has_more, operation === "services" || operation === "events", operation);
    assert.ok(!result.stdout.includes("SENSITIVE_SENTINEL"), operation);
  }
});

test("PowerShell scheduled-task rows preserve null run timestamps", { skip: process.platform !== "win32" }, () => {
  for (const [failure, nullField, presentField] of [
    ["null-last-run", "LastRunUtc", "NextRunUtc"],
    ["null-next-run", "NextRunUtc", "LastRunUtc"],
  ]) {
    const result = run("scheduled_tasks", {}, failure);
    assert.equal(result.status, 0, result.stderr);
    const page = pageSchema.parse(JSON.parse(result.stdout));
    const task = page.items[0];
    assert.ok(task);
    assert.equal(task[nullField!], null);
    assert.equal(typeof task[presentField!], "string");
  }
});

test("PowerShell IIS site rows expose bindings, host names, IP addresses and ports", { skip: process.platform !== "win32" }, () => {
  const result = run("iis_sites");
  assert.equal(result.status, 0, result.stderr);
  const page = pageSchema.parse(JSON.parse(result.stdout));
  assert.deepEqual(page.items[0], {
    Name: "Main",
    Id: 1,
    State: "Started",
    ApplicationPool: "MainPool",
    Protocols: "https",
    BindingInformation: "*:443:main.example.test",
    Bindings: "https|*|443|main.example.test",
    HostNames: "main.example.test",
    IPAddresses: "*",
    Ports: "443",
  });
  assert.ok(!result.stdout.includes("SENSITIVE_SENTINEL"));
});

test("PowerShell pagination, empty event logs and failure responses", { skip: process.platform !== "win32" }, () => {
  const second = run("services", { offset: 2 });
  assert.equal(second.status, 0, second.stderr);
  assert.deepEqual(pageSchema.parse(JSON.parse(second.stdout)), {
    items: [{ Name: "svc3", DisplayName: "Service 3", State: "Running", StartMode: "Auto", ProcessId: 3 }],
    has_more: false,
  });
  const empty = run("events", {}, "empty-events");
  assert.equal(empty.status, 0, empty.stderr);
  assert.deepEqual(JSON.parse(empty.stdout), { items: [], has_more: false });
  for (const [operation, failure, diagnostic] of [
    ["events", "events", "ACCESS_DENIED"],
    ["iis_sites", "missing-iis-module", "IIS_MANAGEMENT_MODULE_MISSING"],
    ["iis_app_pools", "missing-iis-module", "IIS_MANAGEMENT_MODULE_MISSING"],
    ["iis_sites", "iis-import", "IIS_MODULE_IMPORT_FAILED"],
    ["iis_app_pools", "iis-access", "ACCESS_DENIED"],
    ["iis_app_pools", "iis-query", "REMOTE_COLLECTION_FAILED"],
    ["system", "remote", "REMOTING_FAILED"],
  ]) {
    const result = run(operation!, {}, failure);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, new RegExp(`INVENTORY_ERROR=${diagnostic}`));
    assert.ok(!result.stderr.includes("SENSITIVE_SENTINEL"));
  }
});

test("PowerShell rejects unknown operations, injected targets and invalid bounds before remoting", { skip: process.platform !== "win32" }, () => {
  for (const extra of [
    { operation: "execute_powershell" }, { computerName: "web01.example.test; whoami" },
    { limit: 201 }, { offset: -1 }, { logName: "Security" }, { hours: 169 },
  ]) {
    const result = run("system", extra);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, "");
    if ("computerName" in extra) assert.match(result.stderr, /INVENTORY_ERROR=INVALID_REQUEST/);
  }
});

test("production process runner surfaces validation failures and cancellation without contacting a target", { skip: process.platform !== "win32" }, async () => {
  const request: Request = {
    computerName: "invalid-fqdn", operation: "system",
    offset: 0, limit: 1, logName: "System", hours: 24,
  };
  await assert.rejects(executePowerShell(request, new AbortController().signal), /PowerShell collector rejected the inventory request/);
  const cancelled = new AbortController();
  cancelled.abort();
  await assert.rejects(executePowerShell(request, cancelled.signal), /cancelled/);
});
