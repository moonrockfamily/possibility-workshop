import { isAbsolute } from "node:path";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { loadConfig } from "./config.js";
import { createServer } from "./server.js";

async function main() {
  const [, , flag, path, ...extra] = process.argv;
  if (flag !== "--config" || !path || !isAbsolute(path) || extra.length) {
    throw new Error("Usage: node dist/src/index.js --config <absolute-path-to-targets.json>");
  }
  const config = await loadConfig(path);
  await serveStdio(() => createServer(config));
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : "Server startup failed.");
  process.exitCode = 1;
});
