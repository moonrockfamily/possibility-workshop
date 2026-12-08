import assert from "node:assert/strict";
import test from "node:test";
import { configSchema } from "../src/config.js";
import { createCollector, type Page, type Request } from "../src/collector.js";

const config = configSchema.parse({ targets: [{ id: "lab-web", computerName: "web01.example.test" }] });
const signal = () => new AbortController().signal;

test("configuration rejects endpoints, IPs, credentials, duplicate aliases and unknown settings", () => {
  for (const computerName of ["localhost", "127.0.0.1", "::1", "http://host.example", "host.example:5985", "host.example;whoami", "host.example/"]) {
    assert.equal(configSchema.safeParse({ targets: [{ id: "lab", computerName }] }).success, false, computerName);
  }
  assert.equal(configSchema.safeParse({ targets: [...config.targets, ...config.targets] }).success, false);
  assert.equal(configSchema.safeParse({ targets: [{ ...config.targets[0], password: "not-a-real-secret" }] }).success, false);
});

test("only configured aliases dispatch, without accepting command or hostname overrides", async () => {
  const requests: Request[] = [];
  const collect = createCollector(config, async request => {
    requests.push(request);
    return { items: [], has_more: false };
  });
  await assert.rejects(collect("services", { target: "another-host" }, signal()), /not allowlisted/);
  await assert.rejects(collect("services", { target: "lab-web", computerName: "evil.example" }, signal()));
  await assert.rejects(collect("services", { target: "lab-web", command: "Get-Process" }, signal()));
  await assert.rejects(collect("services", { target: "lab-web", limit: 201 }, signal()));
  assert.equal(requests.length, 0);
  await collect("services", { target: "lab-web" }, signal());
  assert.deepEqual(requests[0], {
    computerName: "web01.example.test", operation: "services",
    offset: 0, limit: 50, hours: 24, logName: "System",
  });
});

test("pagination preserves single and empty arrays and reports continuation honestly", async () => {
  const collect = createCollector(config, async () => ({ items: [{ Name: "Spooler" }], has_more: true }));
  const page = await collect("services", { target: "lab-web", offset: 2, limit: 1 }, signal());
  assert.equal(page.next_offset, 3);
  assert.equal(page.pagination_limited, false);
  assert.equal(page.count, 1);
  assert.deepEqual(page.items, [{ Name: "Spooler" }]);
  const empty = await createCollector(config, async () => ({ items: [], has_more: false }))("events", { target: "lab-web" }, signal());
  assert.equal(empty.next_offset, null);
  assert.deepEqual(empty.items, []);
  const capped = await collect("services", { target: "lab-web", offset: 5000, limit: 1 }, signal());
  assert.equal(capped.has_more, true);
  assert.equal(capped.pagination_limited, true);
  assert.equal(capped.next_offset, null);
});

test("failures, oversized pages, invalid event filters and pre-cancellation do not look successful", async () => {
  const collect = createCollector(config, async () => { throw new Error("Permission denied"); });
  await assert.rejects(collect("services", { target: "lab-web" }, signal()), /Permission denied/);
  await assert.rejects(collect("events", { target: "lab-web", log_name: "Security" }, signal()));
  await assert.rejects(collect("events", { target: "lab-web", hours: 169 }, signal()));
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(collect("services", { target: "lab-web" }, controller.signal));
  const large = createCollector(config, async () => ({ items: [{}, {}], has_more: false }));
  await assert.rejects(large("services", { target: "lab-web", limit: 1 }, signal()), /page size/);
});

test("concurrency is bounded and later calls wait for a released slot", async () => {
  const completions: Array<(page: Page) => void> = [];
  const collect = createCollector(config, () => new Promise(resolve => completions.push(resolve)));
  const first = collect("services", { target: "lab-web" }, signal());
  const second = collect("disks", { target: "lab-web" }, signal());
  const third = collect("system", { target: "lab-web" }, signal());
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(completions.length, 2);
  completions[0]!({ items: [], has_more: false });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(completions.length, 3);
  completions[1]!({ items: [], has_more: false });
  completions[2]!({ items: [], has_more: false });
  await Promise.all([first, second, third]);
});

test("cancellation after a queued call acquires a slot does not leak capacity", async () => {
  const completions: Array<(page: Page) => void> = [];
  const collect = createCollector(config, () => new Promise(resolve => completions.push(resolve)));
  const first = collect("services", { target: "lab-web" }, signal());
  const second = collect("disks", { target: "lab-web" }, signal());
  const controller = new AbortController();
  const cancelled = collect("system", { target: "lab-web" }, controller.signal);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(completions.length, 2);

  completions[0]!({ items: [], has_more: false });
  queueMicrotask(() => controller.abort());
  await first;
  await assert.rejects(cancelled, /abort/i);
  completions[1]!({ items: [], has_more: false });
  await second;

  const fourth = collect("system", { target: "lab-web" }, signal());
  const fifth = collect("services", { target: "lab-web" }, signal());
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(completions.length, 4);
  completions[2]!({ items: [], has_more: false });
  completions[3]!({ items: [], has_more: false });
  await Promise.all([fourth, fifth]);
});
