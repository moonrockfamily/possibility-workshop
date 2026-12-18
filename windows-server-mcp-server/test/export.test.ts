import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { exportInventory } from "../src/export.js";
import { configSchema } from "../src/config.js";
import { operations, type Request } from "../src/collector.js";

const config = configSchema.parse({ targets: [
  { id: "lab-a", computerName: "a.example.test" },
  { id: "lab-b", computerName: "b.example.test" },
] });

test("export collects every target/category, follows pages and keeps event logs separate", async () => {
  const requests: Request[] = [];
  const report = await exportInventory(config, 12, async request => {
    requests.push(request);
    if (request.operation === "events") {
      return { items: [{ RecordId: 1 }, { RecordId: request.offset ? 2 : 1 }], has_more: request.offset === 0 };
    }
    return { items: [{ Name: request.computerName }], has_more: request.operation === "services" && request.offset === 0 };
  });
  assert.equal(report.complete, true);
  assert.equal(report.collections.length, config.targets.length * (operations.length + 1));
  assert.deepEqual(report.scope.event_logs, ["System", "Application"]);
  for (const target of config.targets) {
    assert.equal(report.collections.filter(c => c.target === target.id).length, operations.length + 1);
    for (const operation of operations) {
      assert.ok(report.collections.some(c => c.target === target.id && c.operation === operation), operation);
    }
    const services = report.collections.find(c => c.target === target.id && c.operation === "services")!;
    assert.deepEqual(services.pages.map(p => p.offset), [0, 200]);
    for (const log of ["System", "Application"]) {
      const events = report.collections.find(c => c.target === target.id && c.log_name === log)!;
      assert.deepEqual(events.items, [{ RecordId: 1 }, { RecordId: 2 }]);
      assert.equal(events.hours, 12);
      assert.equal(events.count, 2);
    }
  }
  assert.ok(requests.every(r => r.hours === 12 && r.limit === 200));
  const nextRun = await exportInventory(config, 24, async () => ({ items: [], has_more: false }));
  assert.notEqual(nextRun.run_id, report.run_id);
  assert.ok(nextRun.collections.every(c => c.count === 0));
});

test("export preserves partial data on failure, reports caps and continues other categories", async () => {
  const report = await exportInventory(config, 24, async request => {
    if (request.operation === "services" && request.offset > 0) throw new Error("Collection timed out.");
    if (request.operation === "iis_sites") throw new Error("IIS_MANAGEMENT_MODULE_MISSING");
    return { items: [{ Name: "row" }], has_more: request.operation === "services" || request.operation === "tcp_connections" };
  });
  assert.equal(report.complete, false);
  for (const target of config.targets) {
    const collections = report.collections.filter(c => c.target === target.id);
    const services = collections.find(c => c.operation === "services")!;
    assert.equal(services.status, "error");
    assert.equal(services.error, "Collection timed out.");
    assert.equal(services.count, 1);
    assert.equal(services.next_offset, 200);
    const connections = collections.find(c => c.operation === "tcp_connections")!;
    assert.equal(connections.status, "truncated");
    assert.equal(connections.pages.at(-1)!.offset, 5000);
    assert.equal(connections.pages.at(-1)!.pagination_limited, true);
    assert.equal(connections.next_offset, null);
    assert.equal(collections.find(c => c.log_name === "Application")!.status, "complete");
  }
});

test("new diagnostics are included by default and provider failures make the export incomplete", async () => {
  const report = await exportInventory(config, 24, async request => {
    if (request.operation === "iis_workers") throw new Error("IIS provider unavailable.");
    if (request.operation === "update_history" && request.offset > 0) throw new Error("History unavailable.");
    return {
      items: [{ Name: request.operation }],
      has_more: request.operation === "update_history",
    };
  });
  assert.equal(report.complete, false);
  for (const target of config.targets) {
    const workers = report.collections.find(c => c.target === target.id && c.operation === "iis_workers")!;
    const history = report.collections.find(c => c.target === target.id && c.operation === "update_history")!;
    const apps = report.collections.find(c => c.target === target.id && c.operation === "iis_applications")!;
    assert.equal(workers.status, "error");
    assert.equal(workers.error, "IIS provider unavailable.");
    assert.equal(history.status, "error");
    assert.equal(history.count, 1);
    assert.equal(history.next_offset, 200);
    assert.equal(apps.status, "complete");
  }
});

test("per-item provider failures preserve all pages and do not look like a complete export", async () => {
  const report = await exportInventory(config, 24, async request => {
    if (request.operation !== "security_posture") return { items: [], has_more: false };
    if (request.computerName === "b.example.test") {
      return { items: [{ Status: "no_products_reported" }, { Status: "default_unknown" }], has_more: false };
    }
    return request.offset === 0
      ? { items: [{ Status: "provider_unavailable" }], has_more: true }
      : { items: [{ Status: "observed" }], has_more: false };
  });
  assert.equal(report.complete, false);
  const partial = report.collections.find(c => c.target === "lab-a" && c.operation === "security_posture")!;
  assert.equal(partial.status, "partial");
  assert.equal(partial.error, null);
  assert.match(partial.warnings[0]!, /requested evidence was unavailable/);
  assert.deepEqual(partial.items.map(item => item.Status), ["provider_unavailable", "observed"]);
  assert.equal(partial.pages.length, 2);
  const empty = report.collections.find(c => c.target === "lab-b" && c.operation === "security_posture")!;
  assert.equal(empty.status, "complete");
});

test("redacted software names and inaccessible signatures mark their collections incomplete", async () => {
  const report = await exportInventory(config, 24, async request => {
    if (request.operation === "installed_software") {
      return { items: [{ Name: null, NameStatus: "redacted_unsafe_name" }], has_more: false };
    }
    if (request.operation === "process_details") {
      return { items: [{ MetadataStatus: "local_version_resource_unverified", SignatureStatus: "signature_unavailable" }], has_more: false };
    }
    return { items: [], has_more: false };
  });
  assert.equal(report.complete, false);
  for (const target of config.targets) {
    for (const operation of ["installed_software", "process_details"] as const) {
      const collection = report.collections.find(c => c.target === target.id && c.operation === operation)!;
      assert.equal(collection.status, "partial");
      assert.equal(collection.items.length, 1);
      assert.equal(collection.warnings.length, 1);
    }
  }
});

test("partial evidence warnings survive a later pagination cap or query failure", async () => {
  const report = await exportInventory(config, 24, async request => {
    if (request.operation !== "iis_security") return { items: [], has_more: false };
    if (request.computerName === "b.example.test" && request.offset > 0) throw new Error("Page failed");
    return { items: [{ Status: "unavailable" }], has_more: true };
  });
  const capped = report.collections.find(c => c.target === "lab-a" && c.operation === "iis_security")!;
  const failed = report.collections.find(c => c.target === "lab-b" && c.operation === "iis_security")!;
  assert.equal(capped.status, "truncated");
  assert.equal(capped.warnings.length, 1);
  assert.equal(failed.status, "error");
  assert.equal(failed.error, "Page failed");
  assert.equal(failed.warnings.length, 1);
  assert.equal(report.schema_version, 2);
  assert.equal(report.complete, false);
});

test("invalid lookbacks dispatch nothing", async () => {
  for (const hours of [0, 169, 1.5, NaN]) {
    await assert.rejects(exportInventory(config, hours, async () => {
      assert.fail("Invalid hours must not dispatch");
    }));
  }
});

test("CLI rejects overwrites and invalid options before collection", async () => {
  const directory = await mkdtemp(join(tmpdir(), "inventory-export-"));
  try {
    const configPath = join(directory, "targets.json");
    const outputPath = join(directory, "inventory.json");
    await writeFile(configPath, JSON.stringify(config));
    await writeFile(outputPath, "keep existing report");
    for (const extra of [[], ["--hours", "169"], ["--unknown", "value"]]) {
      const result = spawnSync(process.execPath, [
        fileURLToPath(new URL("../src/export-cli.js", import.meta.url)),
        "--config", configPath, "--output", outputPath, ...extra,
      ], { encoding: "utf8" });
      assert.equal(result.status, 1);
      assert.ok(result.stderr.length > 0);
      assert.equal(await readFile(outputPath, "utf8"), "keep existing report");
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
