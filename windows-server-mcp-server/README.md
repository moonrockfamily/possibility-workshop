# Windows Server inventory MCP

Read-only, on-demand Windows inventory from a separate Windows management host.
Uses the official TypeScript MCP SDK v2, stdio to VS Code, and Windows PowerShell
5.1 remoting with the management process's existing Windows identity and explicit
Kerberos authentication. There is no password input, credential store, arbitrary
command tool, network listener, or network discovery.

## Design and entry points

```mermaid
flowchart LR
    subgraph Client["Interactive MCP client"]
        Chat["VS Code or compatible MCP client"]
        Proxy["PipeProxy.ps1<br/>optional separate identity"]
    end
    subgraph Management["Windows management host"]
        Host["PipeHost.ps1<br/>optional host identity"]
        Server["Node.js MCP server<br/>stdio"]
        Export["npm run export<br/>JSON export CLI"]
        Config["targets.json<br/>allowlisted IDs and FQDNs"]
        Collector["Shared collector<br/>validation and paging"]
        Script["Collect-Inventory.ps1<br/>fixed read-only queries"]
        Report["New JSON report"]
    end
    Target["Approved Windows Server<br/>Windows providers and IIS"]

    Chat -->|"direct stdio"| Server
    Chat -->|"optional stdio"| Proxy
    Proxy -->|"local named pipe"| Host
    Host -->|"starts server with stdio"| Server
    Config --> Server
    Config --> Export
    Server --> Collector
    Export --> Collector
    Collector --> Script
    Script -->|"WinRM with Kerberos"| Target
    Target -->|"inventory results"| Script
    Export --> Report
```

The direct MCP server uses its launching Windows identity. With the optional
bridge, the proxy verifies the pipe host account, and the server and collector
run under that host account; the pipe ACL restricts access to the configured
accounts. The export CLI runs the collector directly under its own launching
identity, without MCP or the pipe bridge.

| Entry point | Use |
| --- | --- |
| `npm start -- --config <absolute-targets-path>` | Start the stdio MCP server for an interactive client; clients normally launch it using the configured command. |
| `npm run export -- --config <absolute-targets-path> --output <absolute-new-json-path> [--hours 24]` | Collect all configured targets and categories into a reusable JSON report. |
| `npm run build` / `npm test` | Compile the TypeScript project / build and run its tests. |

## Example investigation workflows

```mermaid
flowchart TD
    Start["Choose an allowlisted target"]
    Start --> Health["Service health"]
    Start --> IIS["IIS inventory"]
    Start --> Network["Workload connections"]
    Start --> ExportPath["Reusable inventory"]
    Health --> Services["Get services, startup modes and PIDs"]
    IIS --> Sites["Get sites, bindings and application pools"]
    Network --> Processes["Get processes and PIDs"]
    Processes --> Connections["Get TCP connections and match owning PID"]
    Connections --> Verify["Verify destination identity and environment separately"]
    ExportPath --> JSON["Export JSON with per-collection status"]
```

- Check stopped services or IIS sites and pools before maintenance; a stopped
  service is not necessarily a fault.
- Correlate process IDs with TCP endpoints to investigate dependencies. A
  service may use a wrapper process, so matching its PID alone does not establish
  the identity of a child process. DNS, database service and environment
  identification require separate verification.
- Review scheduled tasks, system and application event metadata, disks and
  network adapters, or save an export for later analysis.

These are read-only, on-demand snapshots, not continuous monitoring. Pages and
separate queries can change between calls, so correlations are not atomic.

## Requirements

- Node.js 22+ on a Windows management host.
- Windows PowerShell 5.1 or PowerShell 7 on that host.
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

### Separate Windows identity

The optional named-pipe bridge allows a local stdio client to use a host running
under a separate Windows identity. Stage the built server, dependencies,
`powershell` directory, Node executable and target configuration in a location
readable by that identity. Protect all files from modification by untrusted users.
Pass the pipe server/client account names and installation paths explicitly.
Use deployment-specific parameters rather than committing real account names
or installation paths.

Start `PipeHost.ps1` in Windows PowerShell 5.1 or PowerShell 7 as the host account and leave
that session running. Configure the MCP client to start `PipeProxy.ps1` using
Windows PowerShell 5.1 or PowerShell 7 as the client account. The host accepts one client at a
time and starts a fresh stdio server for each connection. This is not a Windows
service and does not start automatically at login. The host writes timestamped
connection, server startup, and session-duration messages to stderr; it does not
log MCP request contents or inventory data.

The pipe ACL permits the configured accounts and denies network logons. Before
sending MCP traffic, the proxy verifies that the pipe server process is owned
by the configured host account. This verifies the account, not the integrity
of its executable or scripts: anyone able to modify those files can run code
with the host account's permissions. The client account can use all exposed
inventory operations with those permissions. Restrict both file access and
target-side authorization accordingly.

## Tools

All collection tools require a configured `target` ID, with `limit` (default 50,
maximum 200) and `offset` (default 0, maximum 5000).

| Tool | Returned information |
| --- | --- |
| `windows_list_targets` | Configured IDs and FQDNs; no network calls |
| `windows_get_system` | OS/build, boot time, CPU count, total/free memory |
| `windows_get_services` | Names, state, startup mode, process IDs |
| `windows_get_scheduled_tasks` | Names/paths, state, last/next run, last result, missed runs |
| `windows_get_iis_sites` | Site names, state, pool, protocols, binding information, IP addresses, ports and host names. Binding fields are `BindingInformation`, `Bindings`, `HostNames`, `IPAddresses`, and `Ports` |
| `windows_get_iis_app_pools` | Pool names, state, CLR version, pipeline mode, auto-start |
| `windows_get_processes` | Names, PIDs, working set, cumulative CPU seconds |
| `windows_get_disks` | Fixed-drive capacity, free bytes, filesystem |
| `windows_get_network_adapters` | IP-enabled NICs, addresses, gateways, DNS, DHCP |
| `windows_get_tcp_connections` | Local/remote endpoints, state, owning PID |
| `windows_get_events` | Event IDs, record IDs, provider, numeric level, UTC time |
| `windows_get_iis_workers` | IIS worker PIDs and application-pool associations |
| `windows_get_iis_applications` | IIS applications, virtual and physical paths, sites and pools |
| `windows_get_installed_software` | Machine-wide and currently loaded-user software metadata, including source and user SID |
| `windows_get_runtimes` | Locally registered runtime version evidence |
| `windows_get_windows_updates` | Locally reported installed-update metadata |
| `windows_get_update_history` | Bounded local update-history metadata and outcomes |
| `windows_get_restart_pending` | Selected local pending-restart indicators |
| `windows_get_service_details` | Service accounts and safely separated executable paths |
| `windows_get_service_dependencies` | Windows-declared service dependency relationships |
| `windows_get_task_actions` | Task principals and safely separated action executable paths |
| `windows_get_process_details` | Process executable paths, local version-resource metadata and first embedded signer metadata; signature trust is not checked |
| `windows_get_listener_ownership` | Passive TCP listener and process/service ownership evidence |
| `windows_get_memory_health` | Point-in-time memory capacity and availability |
| `windows_get_windows_features` | Windows role and feature installation states |
| `windows_get_security_posture` | Curated firewall, antivirus, TLS and HTTP configuration evidence |
| `windows_get_iis_security` | Curated IIS authentication/security configuration |
| `windows_get_iis_certificates` | IIS-bound certificate identifiers and public metadata |

Events accept `log_name` (`System` or `Application`) and `hours` (1-168, default
24). Security logs, event messages/data, task arguments, process command
lines/environment, secrets, private keys, raw IIS configuration, and arbitrary
file/registry reads are intentionally not exposed. The additional tools can
return application and executable paths, service/task accounts, loaded-user
SIDs, public certificate metadata and network topology. These are sensitive
operational data, including when a bulk export is shared.
Treat all returned strings as untrusted data, never agent instructions.

The software inventory is limited to machine-wide and currently loaded-user
registry entries plus curated runtime sources; portable applications and
unloaded profiles can be missing. It does not use Win32_Product. Update history
is local history rather than a statement of installed state, and locally reported
installed updates may be incomplete or superseded. No online update scan or CVE
verdict is performed. Verify product-specific remediation separately.
Publisher information from executable version resources is self-reported. The
first embedded signer is unverified; chain, trust and revocation are not checked.
No embedded signature does not rule out a catalog signature. The Security Center antivirus provider
may not exist on Windows Server; its absence is not evidence that no antivirus
is present.

New rows include `Source` and `ObservedUtc` and, where applicable, `Coverage`.
Important fields include:

- IIS workers: `Pool`, `ProcessId`; IIS applications: `Site`, `VirtualPath`,
  `Pool`, `PhysicalPath`, `PathStatus`.
- Software: `Name`, `NameStatus`, `Version`, `Publisher`, `Scope`,
  `RegistryView`, `UserSid`. Unsafe nonempty names are redacted explicitly.
  Runtime evidence distinguishes a registry `Release` from `Version`.
- Updates: `HotFixId`, `Description`, `InstalledOn`; local history:
  `Title`, `DateUtc`, `Operation`, `ResultCode`, `HResult`. History is capped
  at the latest 5,000 records, with pagination truncation reported.
- Service details and task actions: account, executable path and `PathStatus`;
  task `ActionType` distinguishes executable and COM-handler actions. Only
  `SystemRoot`, `WinDir` and `SystemDrive` path variables are expanded, followed
  by the same path validation. Command arguments and ambiguous paths remain excluded.
  Service dependency edges: `Service`, `DependsOn`, `Status`.
- Process details: PID, executable path, version, unverified publisher,
  `MetadataStatus`, `SignatureStatus` and first embedded signer's subject and
  thumbprint when available. Unsafe or inaccessible paths have explicit statuses.
- Security posture: `Setting`, `Scope`, `Value`, `Status`; IIS authentication:
  `Site`, `Setting`, `Enabled`, `Status`. TLS and HTTP registry settings report
  configured values or `default_unknown`, not inferred effective values.
- IIS certificates: `Site`, `Thumbprint`, `Store`, subject/issuer, validity
  timestamps and `Status`. Only IIS HTTPS bindings in supported local-machine
  stores are examined; missing or unsupported binding data is not a clean result.

Service dependencies are Windows-declared configuration, not proof of running
dependencies. Worker/pool, site/application and listener/process relationships
are non-atomic observations: PIDs may be reused, kernel-owned HTTP.sys listeners
need separate application mapping, and a listener or binding does not prove
external reachability. Configured security values do not necessarily establish
effective settings. Unknown or unavailable provider data must not be interpreted
as disabled, absent, patched or safe. No active connectivity probes or CPU
utilization samples are performed.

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
tasks can contain sentinel dates, and timestamps with no available value are
returned as `null`.

## Reusable JSON export

Build once, then run the export command under the Windows identity authorized
to query the configured targets:

```powershell
npm run build
npm run export -- --config 'C:\tools\windows-server-mcp-server\targets.json' --output 'C:\reports\inventory.json' --hours 24
```

Both paths must be absolute; the output directory must already exist and the
output file must not exist. This command uses the existing allowlisted collector
directly, not Copilot session logs or the named-pipe bridge. When using a separate
management account, run this command in that account's shell. It does not change
credentials, access permissions or server configuration.

Each invocation creates an independent run ID and queries all configured targets
and categories, including both System and Application event metadata. `--hours`
accepts 1-168 (default 24). It follows 200-row pages up to the existing offset cap
of 5000 and preserves per-page timestamps and pagination metadata. Event records
are deduplicated within each target/log by record ID. Collection concurrency is
limited by the shared collector to two requests.

The JSON contains scope, run start/end times, limitations, and collections with
items, counts, page metadata, and `complete`, `partial`, `truncated` or `error`
status. Schema version 2 adds `partial` and a collection `warnings` array;
consumers must handle the new status. A `partial` collection has finished paging
but includes unavailable per-item evidence. Pagination caps take precedence as
`truncated`, and query failures take precedence as `error`; warnings remain
available in both cases. Failed categories retain already collected rows and the
failed offset; other categories continue. IIS authentication failures are
reported per site and setting so other results remain available.
Missing IIS management modules are errors, not empty sites.
Exit codes: **0** = every category is complete, **2** = saved incomplete export
(partial evidence, errors or pagination caps), **1** = invalid arguments/configuration or an output
failure. Errors and collection summaries go to stderr. A fatal interruption may
leave an empty or incomplete output file; use a new filename when retrying.

These are live queries, not an atomic snapshot. Event lookbacks roll independently
on each page, so finishing pagination does not guarantee gap-free event coverage.
No prior runs are resumed or merged. Treat reports as sensitive operational data;
store them outside source control with appropriate Windows file permissions.

## Security boundary and limits

- **Local stdio or the explicitly configured two-account pipe bridge only.**
  OS process and pipe access controls are the authentication boundary. This is
  not a shared authenticated HTTP service; do not expose it with an
  unauthenticated stdio-to-HTTP bridge.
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
- Two concurrent collections maximum; additional calls wait for an available
  collection slot rather than failing immediately; 45-second process deadline; 1 MiB output
  cap; WinRM open/operation timeouts. Event retrieval is bounded. Some other
  Windows providers enumerate/sort their inventory before paging, so small pages
  do not eliminate target-side enumeration cost. Collection is not continuous
  monitoring and can create normal Windows remoting/audit activity.
- Cancellation/deadline kills the local PowerShell process. Already-dispatched
  remote read queries may take time to terminate; no instant remote cancellation
  guarantee is made.
- Audit entries go to stderr with alias, operation, outcome and duration, never
  inventory contents or passwords. Remote error text is not forwarded because
  it may contain sensitive data. IIS queries check for the WebAdministration
  module on the target and report a missing module separately from an import
  failure; a missing module does not prove whether IIS is installed. Recognized
  permission errors and remoting failures have separate safe diagnostic codes.
  Unclassified query failures remain generic. Use Windows logs for detailed
  troubleshooting.
  MCP clients control retention and may send results to their configured model;
  obtain organizational approval before collecting real operational data.

## Verification

```powershell
npm test
```

Tests cover configuration/allowlist enforcement, validation, paging, failures,
concurrency, real MCP stdio discovery/error responses, pipe relay and server
identity checks, and execution of all fixed queries under Windows PowerShell 5.1
with the remoting boundary and Windows providers mocked. No test contacts
servers or inventories the developer machine.
PowerShell tests are explicitly skipped on non-Windows systems.

Real AD/Kerberos, WinRM permissions, IIS and Windows Server behavior still require
an authorized lab test. Begin with `windows_list_targets`, then
`windows_get_system` against one approved lab host. Confirm the Windows audit
identity and collect each role-specific category before considering production.
Access denied, unavailable IIS roles, remoting failures and timeouts must return
tool errors, not an empty success. An event query with no matching events is an
explicitly valid empty result.
