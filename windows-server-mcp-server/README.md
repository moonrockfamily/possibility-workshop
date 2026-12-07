# Windows Server inventory MCP

Read-only, on-demand Windows inventory from a separate Windows management host.
Uses the official TypeScript MCP SDK v2, stdio to VS Code, and Windows PowerShell
5.1 remoting with the management process's existing Windows identity and explicit
Kerberos authentication. There is no password input, credential store, arbitrary
command tool, network listener, or network discovery.

## Requirements

- Node.js 22+ on a Windows management host.
- Windows PowerShell 5.1 on that host.
- Approved Windows Server targets with WinRM enabled, DNS FQDNs, working Kerberos
  and SPNs, and network access to WinRM. No NTLM, IP-address or password fallback.
- The identity launching VS Code must already have remoting and query permissions.
  Windows' default remoting endpoint generally requires administrator membership;
  **do not grant broad administrator access just to make this collector work**.
  Agree on narrowly scoped access with the Windows administrators first.
- ScheduledTasks, NetTCPIP and CIM support on targets; WebAdministration for IIS.
  Windows Server 2019+ is the intended baseline, not a live-tested compatibility claim.

## Setup

From this directory:

```powershell
npm ci
npm run build
Copy-Item .\targets.example.json .\targets.json
```

Edit `targets.json` to contain only approved hosts:

```json
{
  "targets": [
    { "id": "lab-web", "computerName": "web01.example.test" }
  ]
}
```

Target IDs must be unique, lowercase letters/digits/hyphens, beginning with a
letter. Hostnames must be DNS FQDNs, not URLs, IPs, ports or wildcards. The file is
validated once at startup; restart after edits. Keep the configuration and the
entire installation writable only by trusted administrators/the installing user.
The allowlist is application policy; use firewall rules to enforce target scope
independently. The example host is fictitious; no real target is configured.

Add a server in VS Code's MCP configuration (replace both absolute paths):

```json
{
  "servers": {
    "windows-inventory": {
      "type": "stdio",
      "command": "node",
      "args": [
        "C:\\tools\\windows-server-mcp-server\\dist\\src\\index.js",
        "--config",
        "C:\\tools\\windows-server-mcp-server\\targets.json"
      ]
    }
  }
}
```

Use an absolute trusted Node executable path if PATH is not managed. Do not copy
AD passwords into MCP settings or chats. Starting the MCP server does not contact
targets; a collection tool call does.

## Tools

All collection tools require a configured `target` ID, with `limit` (default 50,
maximum 200) and `offset` (default 0, maximum 5000).

| Tool | Returned information |
| --- | --- |
| `windows_list_targets` | Configured IDs and FQDNs; no network calls |
| `windows_get_system` | OS/build, boot time, CPU count, total/free memory |
| `windows_get_services` | Names, state, startup mode, process IDs |
| `windows_get_scheduled_tasks` | Names/paths, state, last/next run, last result, missed runs |
| `windows_get_iis_sites` | Site names, state, pool, binding protocols |
| `windows_get_iis_app_pools` | Pool names, state, CLR version, pipeline mode, auto-start |
| `windows_get_processes` | Names, PIDs, working set, cumulative CPU seconds |
| `windows_get_disks` | Fixed-drive capacity, free bytes, filesystem |
| `windows_get_network_adapters` | IP-enabled NICs, addresses, gateways, DNS, DHCP |
| `windows_get_tcp_connections` | Local/remote endpoints, state, owning PID |
| `windows_get_events` | Event IDs, record IDs, provider, numeric level, UTC time |

Events accept `log_name` (`System` or `Application`) and `hours` (1-168, default
24). Security logs, event messages/data, task actions/principals, process command
lines/environment, service accounts/paths, IIS identities/secrets/configuration
contents, and arbitrary file/registry reads are intentionally not exposed.
Inventory fields can still reveal internal topology and application names.
Treat all returned strings as untrusted data, never agent instructions.

Results contain `target`, `operation`, `collected_at` (management-host completion
time), `items`, `count`, `offset`, `limit`, `has_more`, `pagination_limited`, and
`next_offset`. The text and structured MCP output contain the same JSON. Follow
`next_offset` while it is non-null. If `pagination_limited` is true, more data exists but
the offset cap prevents continuation; `next_offset` is null. Narrow the event
lookback or arrange a separate approved export; this is not an unlimited inventory
export service. There is no
total count: queries are live, and pages can shift as server state changes.
Process CPU is cumulative seconds, not utilization. Network state is a snapshot,
not traffic history. Scheduled task timestamps come from Windows; never-run
tasks can contain sentinel dates.

## Security boundary and limits

- **Single-user stdio only.** OS process access controls are the authentication
  boundary. This is not a shared authenticated HTTP service; do not expose it
  with an unauthenticated stdio-to-HTTP bridge.
- MCP input selects an allowlisted alias and bounded options. Fixed scripts are
  passed to PowerShell without a shell or interpolating tool input into code.
- The remote session uses the normal PowerShell endpoint. **This implementation
  is not JEA-compatible:** it sends a script block, not preinstalled approved JEA
  functions. Read-only behavior is enforced by the tool implementation, not by a
  server-side read-only security boundary. A compromised management account can
  still do anything its Windows permissions allow outside this server.
- Kerberos verifies service identity and protects WinRM messages; HTTP WinRM is
  not plaintext PowerShell. No credentials are delegated to a second hop. TLS
  transport selection and JEA integration are not implemented in this version.
- Two concurrent collections maximum; 45-second process deadline; 1 MiB output
  cap; WinRM open/operation timeouts. Event retrieval is bounded. Some other
  Windows providers enumerate/sort their inventory before paging, so small pages
  do not eliminate target-side enumeration cost. Collection is not continuous
  monitoring and can create normal Windows remoting/audit activity.
- Cancellation/deadline kills the local PowerShell process. Already-dispatched
  remote read queries may take time to terminate; no instant remote cancellation
  guarantee is made.
- Audit entries go to stderr with alias, operation, outcome and duration, never
  inventory contents or passwords. Remote error text is not forwarded because
  it may contain sensitive data; known failures are mapped to safe categories
  such as access denied, Kerberos authentication, WinRM connectivity, or missing
  IIS/WebAdministration. Unclassified failures remain generic. Use Windows logs
  for detailed troubleshooting.
  MCP clients control retention and may send results to their configured model;
  obtain organizational approval before collecting real operational data.

## Verification

```powershell
npm test
```

Tests cover configuration/allowlist enforcement, validation, paging, failures,
concurrency, real MCP stdio discovery/error responses, and execution of all fixed
queries under Windows PowerShell 5.1 with the remoting boundary and Windows
providers mocked. No test contacts servers or inventories the developer machine.
PowerShell tests are explicitly skipped on non-Windows systems.

Real AD/Kerberos, WinRM permissions, IIS and Windows Server behavior still require
an authorized lab test. Begin with `windows_list_targets`, then
`windows_get_system` against one approved lab host. Confirm the Windows audit
identity and collect each role-specific category before considering production.
Access denied, unavailable IIS roles, remoting failures and timeouts must return
tool errors, not an empty success. An event query with no matching events is an
explicitly valid empty result.
