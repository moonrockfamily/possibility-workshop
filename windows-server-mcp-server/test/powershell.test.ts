import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { win32 } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { createCollector, executePowerShell, operations, pageSchema, type Request } from "../src/collector.js";

const executable = win32.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
const harness = fileURLToPath(new URL("../../test/powershell-harness.ps1", import.meta.url));
const additions = ["iis_workers", "iis_applications", "installed_software", "runtimes", "windows_updates",
  "update_history", "restart_pending", "service_details", "service_dependencies", "task_actions",
  "process_details", "listener_ownership", "memory_health", "windows_features", "security_posture",
  "iis_security", "iis_certificates"] as const;
function run(operation: string, extra: Record<string, unknown> = {}, failure = "") {
  return spawnSync(executable, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", harness], {
    input: JSON.stringify({ computerName: "web01.example.test", operation, offset: 0, limit: 2, logName: "System", hours: 24, ...extra }),
    encoding: "utf8", timeout: 15_000, env: { ...process.env, INVENTORY_TEST_FAILURE: failure },
  });
}

test("Windows PowerShell 5.1 executes all fixed queries with remoting mocked and sensitive fields excluded", { skip: process.platform !== "win32" }, () => {
  for (const operation of new Set([...operations, ...additions])) {
    const result = run(operation);
    assert.equal(result.status, 0, `${operation}: ${result.stderr} ${result.error ?? ""}`);
    const page = pageSchema.parse(JSON.parse(result.stdout));
    assert.ok(Array.isArray(page.items), operation);
    assert.ok(page.items.length > 0 && page.items.length <= 2, operation);
    assert.equal(page.has_more, ["services", "events", "iis_applications", "installed_software", "runtimes",
      "restart_pending", "service_details", "security_posture", "iis_security"].includes(operation), operation);
    assert.ok(!result.stdout.includes("SENSITIVE_SENTINEL"), operation);
  }
});

test("new inventory operations page sources, omit secrets and distinguish ambiguous paths", { skip: process.platform !== "win32" }, () => {
  const page = (operation: string, extra = {}) => {
    const result = run(operation, extra);
    assert.equal(result.status, 0, `${operation}: ${result.stderr}`);
    assert.ok(!result.stdout.includes("SENSITIVE_SENTINEL"));
    return pageSchema.parse(JSON.parse(result.stdout));
  };
  const services = page("service_details");
  assert.equal(services.items[0]?.ExecutablePath, "C:\\Program Files\\service.exe");
  assert.equal(services.items[1]?.ExecutablePath, null);
  assert.equal(services.items[1]?.PathStatus, "unsafe_or_ambiguous");
  const actions = page("task_actions");
  assert.equal(actions.items[0]?.ExecutablePath, "C:\\Apps\\job.exe");
  assert.equal(actions.items[1]?.ExecutablePath, null);
  assert.equal(actions.items[1]?.PathStatus, "unsafe_or_ambiguous");
  const user = page("installed_software", { offset: 2 });
  assert.equal(user.items[0]?.Scope, "loaded_user");
  assert.equal(user.items[0]?.UserSid, "S-1-5-21-1-2-3-1001");
  assert.equal(page("iis_applications").items[1]?.VirtualPath, "/app/files");
  assert.equal(page("service_dependencies").items[0]?.DependsOn, "svc1");
  assert.equal(page("listener_ownership").items[0]?.Service, "svc1");
  assert.equal(page("security_posture").items[1]?.Status, "provider_unavailable");
  const process = page("process_details").items[0];
  assert.equal(process?.SignatureStatus, "no_embedded_signature");
  assert.equal(process?.Version, "1.2.3");
  assert.equal(process?.Publisher, "Example Publisher");
  assert.equal(process?.MetadataStatus, "local_version_resource_unverified");
  const reparse = run("process_details", {}, "reparse");
  assert.equal(reparse.status, 0, reparse.stderr);
  assert.equal(pageSchema.parse(JSON.parse(reparse.stdout)).items[0]?.MetadataStatus, "reparse_point");
  assert.equal(pageSchema.parse(JSON.parse(reparse.stdout)).items[0]?.SignatureStatus, "not_checked");
  assert.ok(!reparse.stdout.includes("SENSITIVE_SENTINEL"));
  const certificate = run("iis_certificates", {}, "certificate");
  assert.equal(certificate.status, 0, certificate.stderr);
  const cert = pageSchema.parse(JSON.parse(certificate.stdout)).items[0];
  assert.equal(cert?.Subject, "CN=main.example.test");
  assert.equal(cert?.Status, "available");
  assert.ok(!certificate.stdout.includes("SENSITIVE_SENTINEL"));
});

test("offline embedded signer metadata is unverified and failures remain distinct", { skip: process.platform !== "win32" }, () => {
  for (const [failure, status] of [["signed", "embedded_signer_unverified"], ["signed-pe32", "embedded_signer_unverified"],
    ["signature-error", "signature_unavailable"], ["signature-malformed", "signature_unavailable"]]) {
    const result = run("process_details", {}, failure);
    assert.equal(result.status, 0, result.stderr);
    const row = pageSchema.parse(JSON.parse(result.stdout)).items[0];
    assert.equal(row?.SignatureStatus, status);
    if (failure === "signed" || failure === "signed-pe32") {
      assert.equal(row?.SignerSubject, "CN=Synthetic Signer");
      assert.match(String(row?.SignerThumbprint), /^[0-9A-F]{40}$/);
    } else {
      assert.equal(row?.SignerSubject, null);
      assert.equal(row?.SignerThumbprint, null);
    }
    assert.ok(!result.stdout.includes("SENSITIVE_SENTINEL"));
    assert.ok(!result.stderr.includes("SENSITIVE_SENTINEL"));
  }
});

test("listeners without a matching service are still returned", { skip: process.platform !== "win32" }, () => {
  const result = run("listener_ownership", { limit: 50 }, "unowned-listener");
  assert.equal(result.status, 0, result.stderr);
  const row = pageSchema.parse(JSON.parse(result.stdout)).items.find(item => item.LocalPort === 8080);
  assert.equal(row?.ProcessId, 999);
  assert.equal(row?.Service, null);
});

test("task action paths expand only approved variables and identify non-executable actions", { skip: process.platform !== "win32" }, () => {
  const result = run("task_actions", { limit: 20 }, "action-types");
  assert.equal(result.status, 0, result.stderr);
  const rows = pageSchema.parse(JSON.parse(result.stdout)).items;
  assert.equal(rows[0]?.ExecutablePath, `${process.env.SystemRoot}\\System32\\job.exe`);
  assert.equal(rows[1]?.ExecutablePath, `${process.env.SystemRoot}\\System32\\job.exe`);
  assert.equal(rows[2]?.ExecutablePath, null);
  assert.equal(rows[2]?.PathStatus, "unsafe_or_ambiguous");
  assert.equal(rows[3]?.ActionType, "com_handler");
  assert.equal(rows[3]?.PathStatus, "not_applicable");
  assert.equal(rows[4]?.ActionType, "unsupported");
  assert.equal(rows[4]?.PathStatus, "unsupported_action");
  assert.ok(!result.stdout.includes("SENSITIVE_SENTINEL"));
  const iis = run("iis_applications", { limit: 20 }, "iis-variable-path");
  assert.equal(iis.status, 0, iis.stderr);
  const root = pageSchema.parse(JSON.parse(iis.stdout)).items.find(row => row.VirtualPath === "/");
  assert.equal(root?.PhysicalPath, `${process.env.SystemDrive}\\Sites\\Main`);
  assert.equal(root?.PathStatus, "available");
});

test("IIS authentication failures retain other site results without leaking errors", { skip: process.platform !== "win32" }, () => {
  const result = run("iis_security", { limit: 20 }, "iis-security-partial");
  assert.equal(result.status, 0, result.stderr);
  const rows = pageSchema.parse(JSON.parse(result.stdout)).items;
  assert.equal(rows.filter(row => row.Site === "Main" && row.Status === "effective_at_site").length, 4);
  assert.equal(rows.filter(row => row.Site === "Unavailable" && row.Status === "unavailable").length, 4);
  assert.ok(!result.stdout.includes("SENSITIVE_SENTINEL"));
});

test("runtime release is not a version and unsafe software names are retained as redacted", { skip: process.platform !== "win32" }, () => {
  const runtimes = run("runtimes");
  assert.equal(runtimes.status, 0, runtimes.stderr);
  const [release, version] = pageSchema.parse(JSON.parse(runtimes.stdout)).items;
  assert.equal(release?.ValueKind, "Release");
  assert.equal(release?.Release, "528040");
  assert.equal(release?.Version, null);
  assert.equal(version?.ValueKind, "Version");
  assert.equal(version?.Version, "3.5.30729");
  assert.equal(version?.Release, null);
  const software = run("installed_software", { limit: 20 }, "software-redacted");
  assert.equal(software.status, 0, software.stderr);
  const rows = pageSchema.parse(JSON.parse(software.stdout)).items;
  const redacted = rows.filter(row => row.NameStatus === "redacted_unsafe_name");
  assert.ok(redacted.length > 0);
  for (const row of redacted) {
    assert.equal(row.Name, null);
    assert.equal(row.Version, null);
    assert.equal(row.Publisher, null);
  }
  assert.ok(!software.stdout.includes("SENSITIVE_SENTINEL"));
});

test("bounded local update history reaches pagination_limited on 200-row pages", { skip: process.platform !== "win32" }, async () => {
  const result = run("update_history", { offset: 4999 }, "history-truncated");
  assert.equal(result.status, 0, result.stderr);
  const page = pageSchema.parse(JSON.parse(result.stdout));
  assert.equal(page.items.length, 1);
  assert.equal(page.has_more, true);
  assert.equal(page.items[0]?.Coverage, "latest_5000_history_not_installed_state");
  const collect = createCollector({ targets: [{ id: "test", computerName: "web01.example.test" }] }, async request => {
    const result = run("update_history", { offset: request.offset, limit: request.limit }, "history-truncated");
    assert.equal(result.status, 0, result.stderr);
    return pageSchema.parse(JSON.parse(result.stdout));
  });
  const signal = new AbortController().signal;
  const last = await collect("update_history", { target: "test", offset: 4800, limit: 200 }, signal);
  assert.equal(last.count, 200);
  assert.equal(last.next_offset, 5000);
  assert.equal(last.pagination_limited, false);
  const overflow = await collect("update_history", { target: "test", offset: 5000, limit: 200 }, signal);
  assert.equal(overflow.count, 0);
  assert.equal(overflow.has_more, true);
  assert.equal(overflow.pagination_limited, true);
  assert.equal(overflow.next_offset, null);
});

test("antivirus provider reports observed, absent, denied and unavailable distinctly", { skip: process.platform !== "win32" }, () => {
  for (const [failure, status] of [["", "observed"], ["av-empty", "no_products_reported"],
    ["av-access", "access_denied"], ["av-missing", "provider_unavailable_or_error"]]) {
    const result = run("security_posture", { limit: 50 }, failure);
    assert.equal(result.status, 0, result.stderr);
    const rows = pageSchema.parse(JSON.parse(result.stdout)).items;
    const product = rows.find(row => row.Setting === "antivirus_product");
    assert.equal(product?.Status, status);
    if (failure === "") assert.equal(product?.Value, "397312");
    assert.ok(!result.stdout.includes("SENSITIVE_SENTINEL"));
  }
  const malformed = run("security_posture", { limit: 50 }, "http-malformed");
  assert.equal(malformed.status, 0, malformed.stderr);
  const setting = pageSchema.parse(JSON.parse(malformed.stdout)).items.find(row => row.Setting === "EnableHttp2Tls");
  assert.equal(setting?.Status, "invalid_type");
  assert.equal(setting?.Value, null);
  const rows = pageSchema.parse(JSON.parse(malformed.stdout)).items;
  for (const name of ["EnableHttp2Tls", "EnableHttp2Cleartext", "DisableServerHeader"]) {
    assert.equal(rows.filter(row => row.Scope === "HTTP.sys" && row.Setting === name).length, 1, name);
  }
  assert.ok(!malformed.stdout.includes("SENSITIVE_SENTINEL"));
});

test("new providers fail closed without leaking provider exceptions", { skip: process.platform !== "win32" }, () => {
  for (const [operation, failure, code] of [
    ["installed_software", "registry-access", "ACCESS_DENIED"],
    ["installed_software", "partial", "REMOTE_COLLECTION_FAILED"],
    ["iis_applications", "missing-iis-module", "IIS_MANAGEMENT_MODULE_MISSING"],
    ["iis_security", "iis-import", "IIS_MODULE_IMPORT_FAILED"],
    ["iis_workers", "provider", "REMOTE_COLLECTION_FAILED"],
    ["iis_workers", "worker-missing", "IIS_WORKER_PROVIDER_MISSING"],
    ["iis_workers", "worker-denied", "ACCESS_DENIED"],
  ]) {
    const result = run(operation!, {}, failure);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, new RegExp(`INVENTORY_ERROR=${code}`));
    assert.ok(!result.stderr.includes("SENSITIVE_SENTINEL"));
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
