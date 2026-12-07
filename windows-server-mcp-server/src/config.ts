import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import { z } from "zod/v4";

const fqdn = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
export const configSchema = z.strictObject({
  targets: z.array(z.strictObject({
    id: z.string().regex(/^[a-z][a-z0-9-]{0,62}$/),
    computerName: z.string().regex(fqdn).refine(value => isIP(value) === 0, "Use a DNS FQDN, not an IP address"),
  })).min(1).max(100).superRefine((targets, context) => {
    if (new Set(targets.map(target => target.id)).size !== targets.length) {
      context.addIssue({ code: "custom", message: "Target IDs must be unique" });
    }
  }),
});
export type Config = z.infer<typeof configSchema>;

export async function loadConfig(path: string): Promise<Config> {
  return configSchema.parse(JSON.parse(await readFile(path, "utf8")));
}
