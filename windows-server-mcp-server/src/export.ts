import { randomUUID } from "node:crypto";
import { createCollector, eventQuerySchema, operations, type Executor, type Operation, type Result } from "./collector.js";
import type { Config } from "./config.js";

type Collection = {
  target: string;
  operation: Operation;
  log_name: "System" | "Application" | null;
  hours: number | null;
  started_at: string;
  finished_at: string;
  status: "complete" | "truncated" | "error";
  error: string | null;
  next_offset: number | null;
  pages: Omit<Result, "items">[];
  items: Result["items"];
  count: number;
};

export async function exportInventory(config: Config, hours = 24, executor?: Executor) {
  eventQuerySchema.shape.hours.parse(hours);
  const startedAt = new Date().toISOString();
  const collect = createCollector(config, executor);
  const signal = new AbortController().signal;
  const targets = await Promise.all(config.targets.map(async target => {
    const collections: Collection[] = [];
    for (const operation of operations) {
      const logs = operation === "events" ? ["System", "Application"] as const : [null];
      for (const logName of logs) {
        const collection: Collection = {
          target: target.id, operation, log_name: logName, hours: logName ? hours : null,
          started_at: new Date().toISOString(), finished_at: "", status: "complete",
          error: null, next_offset: 0, pages: [], items: [], count: 0,
        };
        const records = new Set<number>();
        try {
          while (collection.next_offset !== null) {
            const result = await collect(operation, {
              target: target.id, limit: 200, offset: collection.next_offset,
              log_name: logName ?? "System", hours,
            }, signal);
            const { items, ...metadata } = result;
            collection.pages.push(metadata);
            for (const item of items) {
              if (operation === "events" && typeof item.RecordId === "number") {
                if (records.has(item.RecordId)) continue;
                records.add(item.RecordId);
              }
              collection.items.push(item);
            }
            collection.next_offset = result.next_offset;
            if (result.pagination_limited) collection.status = "truncated";
          }
        } catch (error: unknown) {
          collection.status = "error";
          collection.error = error instanceof Error ? error.message : "Inventory collection failed.";
        }
        collection.count = collection.items.length;
        collection.finished_at = new Date().toISOString();
        collections.push(collection);
      }
    }
    return collections;
  }));
  const collections = targets.flat();
  return {
    schema_version: 1,
    run_id: randomUUID(),
    started_at: startedAt,
    finished_at: new Date().toISOString(),
    complete: collections.every(collection => collection.status === "complete"),
    scope: { targets: config.targets, operations, event_logs: ["System", "Application"], event_hours: hours },
    limitations: [
      "Live pages are not an atomic snapshot; rows may shift between requests.",
      "Each event page uses a rolling lookback, not a fixed time window. Complete means pagination finished, not a guaranteed gap-free snapshot.",
      "Events are deduplicated by RecordId within each target/log.",
      "Only the collector's exposed fields are included; secrets, event messages and the Security log are excluded.",
    ],
    collections,
  };
}
