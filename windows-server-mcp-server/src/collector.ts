import { spawn } from "node:child_process";
import { win32 } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod/v4";
import type { Config } from "./config.js";

export const operations = [
  "system", "services", "scheduled_tasks", "iis_sites", "iis_app_pools",
  "processes", "disks", "network_adapters", "tcp_connections", "events",
  "iis_workers", "iis_applications", "installed_software", "runtimes",
  "windows_updates", "update_history", "restart_pending", "service_details",
  "service_dependencies", "task_actions", "process_details", "listener_ownership",
  "memory_health", "windows_features", "security_posture", "iis_security", "iis_certificates",
] as const;
export type Operation = typeof operations[number];
export const querySchema = z.strictObject({
  target: z.string().regex(/^[a-z][a-z0-9-]{0,62}$/).describe("Configured target ID from windows_list_targets; never a hostname"),
  offset: z.number().int().min(0).max(5000).default(0).describe("Number of rows to skip; live data may change between pages"),
  limit: z.number().int().min(1).max(200).default(50).describe("Maximum rows returned"),
});
export const eventQuerySchema = querySchema.extend({
  log_name: z.enum(["System", "Application"]).default("System"),
  hours: z.number().int().min(1).max(168).default(24).describe("Lookback window; newest events first; messages are intentionally excluded"),
});
export type Query = z.infer<typeof eventQuerySchema>;
const rowSchema = z.record(z.string(), z.union([z.string(), z.number().finite(), z.boolean(), z.null()]));
export const pageSchema = z.strictObject({
  items: z.array(rowSchema),
  has_more: z.boolean(),
});
export const resultSchema = pageSchema.extend({
  target: z.string(),
  operation: z.enum(operations),
  collected_at: z.iso.datetime(),
  count: z.number().int().nonnegative(),
  offset: z.number().int().nonnegative(),
  limit: z.number().int().positive(),
  pagination_limited: z.boolean(),
  next_offset: z.number().int().nonnegative().nullable(),
});
export type Page = z.infer<typeof pageSchema>;
export type Result = z.infer<typeof resultSchema>;
export type Request = {
  computerName: string;
  operation: Operation;
  offset: number;
  limit: number;
  logName: "System" | "Application";
  hours: number;
};
export type Executor = (request: Request, signal: AbortSignal) => Promise<Page>;

// Relative to dist/src; run the compiled server so the script location is fixed.
const script = fileURLToPath(new URL("../../powershell/Collect-Inventory.ps1", import.meta.url));

const collectionErrorMessages: Record<string, string> = {
  ACCESS_DENIED: "The current Windows identity may lack permission to open the WinRM session or query this inventory. Ask an administrator to verify narrowly scoped access.",
  IIS_MANAGEMENT_MODULE_MISSING: "The WebAdministration PowerShell module is not available on the target. Ask an administrator to verify the IIS management scripting tools and module path; this does not establish whether IIS is installed.",
  IIS_MODULE_IMPORT_FAILED: "The WebAdministration module was found but could not be imported on the target. Check the target's PowerShell logs and module installation.",
  IIS_WORKER_PROVIDER_MISSING: "The IIS worker WMI namespace or class is unavailable on the target. Verify the IIS management provider and its permissions; this does not establish whether IIS or workers are present.",
  INVALID_REQUEST: "The PowerShell collector rejected the inventory request. Check the target configuration and query parameters.",
  LOCAL_SETUP_FAILED: "The management host could not prepare the PowerShell remoting session. Check its PowerShell and WinRM configuration.",
  REMOTE_COLLECTION_FAILED: "The remote query failed without a recognized safe category. Check the target's Windows and PowerShell logs.",
  REMOTING_FAILED: "The remote session or command failed. Check Kerberos, DNS, WinRM connectivity and permissions, and Windows logs.",
};

export function executePowerShell(request: Request, signal: AbortSignal, scriptPath = script): Promise<Page> {
  if (process.platform !== "win32") {
    return Promise.reject(new Error("Collection requires a Windows management host with Windows PowerShell 5.1 and Kerberos access."));
  }
  const systemRoot = process.env.SystemRoot;
  if (!systemRoot) return Promise.reject(new Error("SystemRoot is missing; Windows PowerShell cannot be located."));
  const executable = win32.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  return new Promise((resolve, reject) => {
    const child = spawn(executable, ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", scriptPath], {
      shell: false,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
    });
    const chunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let bytes = 0;
    let stderrBytes = 0;
    let failure: Error | undefined;
    const stop = (error: Error) => {
      failure ??= error;
      child.kill();
    };
    const abort = () => stop(new Error("Collection cancelled."));
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
    const timer = setTimeout(() => stop(new Error("Collection timed out after 45 seconds. Check WinRM reachability and target load.")), 45_000);
    child.stdout.on("data", (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > 1_048_576) stop(new Error("Collection exceeded the 1 MiB output limit. Request a smaller page."));
      else chunks.push(chunk);
    });
    child.stderr.on("data", (chunk: Buffer) => {
      const remaining = 4096 - stderrBytes;
      if (remaining > 0) stderrChunks.push(chunk.subarray(0, remaining));
      stderrBytes += chunk.length;
    });
    child.stdin.on("error", () => stop(new Error("Could not send the collection request to PowerShell.")));
    child.on("error", () => {
      failure ??= new Error("Could not launch Windows PowerShell. Verify the Windows management host installation.");
    });
    child.on("close", code => {
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
      if (failure) return reject(failure);
      if (code !== 0) {
        const stderr = Buffer.concat(stderrChunks).toString("utf8");
        const diagnosticCode = /^\s*INVENTORY_ERROR=([A-Z_]+)\s*$/m.exec(stderr)?.[1];
        const detail = diagnosticCode ? collectionErrorMessages[diagnosticCode] : undefined;
        const code = detail ? diagnosticCode : "REMOTE_COLLECTION_FAILED";
        return reject(new Error(`Remote collection failed [${code}]. ${detail ?? collectionErrorMessages.REMOTE_COLLECTION_FAILED}`));
      }
      const parsed = pageSchema.safeParse(parseJson(Buffer.concat(chunks).toString("utf8")));
      if (!parsed.success) return reject(new Error("PowerShell returned an invalid inventory response."));
      if (parsed.data.items.length > request.limit) return reject(new Error("PowerShell exceeded the requested page size."));
      resolve(parsed.data);
    });
    child.stdin.end(JSON.stringify(request));
  });
}

function parseJson(text: string): unknown {
  try { return JSON.parse(text.replace(/^\uFEFF/, "")); }
  catch { return undefined; }
}

export function createCollector(config: Config, executor: Executor = executePowerShell) {
  let active = 0;
  const waiters: Array<{
    resolve: () => void;
    reject: (error: Error) => void;
    signal: AbortSignal;
    abort: () => void;
  }> = [];

  const drainWaiters = () => {
    while (active < 2 && waiters.length > 0) {
      const waiter = waiters.shift()!;
      waiter.signal.removeEventListener("abort", waiter.abort);
      if (waiter.signal.aborted) {
        waiter.reject(new Error("Collection cancelled."));
      } else {
        active++;
        waiter.resolve();
      }
    }
  };

  const acquireSlot = (signal: AbortSignal): Promise<void> => {
    signal.throwIfAborted();
    if (active < 2) {
      active++;
      return Promise.resolve();
    }
    return new Promise((resolve, reject) => {
      const waiter = {
        resolve: () => resolve(),
        reject,
        signal,
        abort: () => {
          const index = waiters.indexOf(waiter);
          if (index >= 0) waiters.splice(index, 1);
          reject(new Error("Collection cancelled."));
        },
      };
      waiters.push(waiter);
      signal.addEventListener("abort", waiter.abort, { once: true });
      if (signal.aborted) {
        waiter.abort();
        return;
      }
    });
  };

  const releaseSlot = () => {
    active--;
    drainWaiters();
  };

  return async (operation: Operation, input: unknown, signal: AbortSignal): Promise<Result> => {
    const query = eventQuerySchema.parse(input);
    const target = config.targets.find(entry => entry.id === query.target);
    if (!target) throw new Error("Target is not allowlisted. Use windows_list_targets to choose a configured target.");
    await acquireSlot(signal);
    const start = Date.now();
    let outcome = "error";
    try {
      signal.throwIfAborted();
      const page = pageSchema.parse(await executor({
        computerName: target.computerName, operation, offset: query.offset,
        limit: query.limit, logName: query.log_name, hours: query.hours,
      }, signal));
      if (page.items.length > query.limit) throw new Error("Collector exceeded the requested page size.");
      const next = query.offset + query.limit;
      const result = resultSchema.parse({
        ...page, target: target.id, operation, collected_at: new Date().toISOString(),
        count: page.items.length, offset: query.offset, limit: query.limit,
        pagination_limited: page.has_more && next > 5000,
        next_offset: page.has_more && next <= 5000 ? next : null,
      });
      outcome = "success";
      return result;
    } finally {
      releaseSlot();
      console.error(JSON.stringify({ event: "collection", target: target.id, operation, outcome, duration_ms: Date.now() - start }));
    }
  };
}
