import { open } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { parseArgs } from "node:util";
import { loadConfig } from "./config.js";
import { eventQuerySchema } from "./collector.js";
import { exportInventory } from "./export.js";

async function main() {
  const { values } = parseArgs({
    options: { config: { type: "string" }, output: { type: "string" }, hours: { type: "string" } },
    allowPositionals: false,
  });
  if (!values.config || !isAbsolute(values.config) || !values.output || !isAbsolute(values.output)) {
    throw new Error("Usage: npm run export -- --config <absolute-targets-path> --output <absolute-new-json-path> [--hours 24]");
  }
  const hours = eventQuerySchema.shape.hours.parse(values.hours === undefined ? 24 : Number(values.hours));
  const config = await loadConfig(values.config);
  const output = await open(values.output, "wx");
  try {
    const report = await exportInventory(config, hours);
    await output.writeFile(JSON.stringify(report, null, 2), "utf8");
    for (const collection of report.collections) {
      console.error(JSON.stringify({
        target: collection.target, operation: collection.operation, log_name: collection.log_name,
        status: collection.status, count: collection.count, error: collection.error, warnings: collection.warnings,
      }));
    }
    console.error(`Inventory saved to ${values.output}`);
    if (!report.complete) process.exitCode = 2;
  } finally {
    await output.close();
  }
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : "Inventory export failed.");
  process.exitCode = 1;
});
