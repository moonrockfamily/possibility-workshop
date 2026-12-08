$ErrorActionPreference = 'Stop'

# Replace the remoting boundary; no test contacts any target or queries this machine.
function Invoke-Command {
    param($ComputerName, $Authentication, $SessionOption, $ScriptBlock, $ArgumentList, $ErrorAction)
    if ($ComputerName -ne 'web01.example.test' -or $Authentication -ne 'Kerberos') {
        throw 'Unexpected remoting destination or authentication.'
    }
    if ($env:INVENTORY_TEST_FAILURE -eq 'remote') { throw 'Synthetic remote access failure' }
    & $ScriptBlock @ArgumentList
}
function Get-CimInstance {
    param($ClassName, $Filter)
    switch ($ClassName) {
        'Win32_OperatingSystem' {
            [pscustomobject]@{ Caption='Test OS'; Version='10.0'; BuildNumber='1'; LastBootUpTime=[datetime]'2026-01-01Z'; FreePhysicalMemory=1024 }
        }
        'Win32_ComputerSystem' {
            [pscustomobject]@{ Name='WEB01'; NumberOfLogicalProcessors=4; TotalPhysicalMemory=8589934592 }
        }
        'Win32_Service' {
            foreach ($id in 1..3) {
                [pscustomobject]@{ Name="svc$id"; DisplayName="Service $id"; State='Running'; StartMode='Auto'; ProcessId=$id; PathName='SENSITIVE_SENTINEL'; StartName='SENSITIVE_SENTINEL' }
            }
        }
        'Win32_LogicalDisk' {
            [pscustomobject]@{ DeviceID='C:'; FileSystem='NTFS'; Size=1000; FreeSpace=250 }
        }
        'Win32_NetworkAdapterConfiguration' {
            [pscustomobject]@{ Index=1; Description='Test NIC'; DHCPEnabled=$false; IPAddress=@('192.0.2.1'); DefaultIPGateway=@('192.0.2.254'); DNSServerSearchOrder=@('192.0.2.53') }
        }
        default { throw 'Unexpected CIM query' }
    }
}
function Get-Process {
    [pscustomobject]@{ Name='worker'; Id=1; WorkingSet64=4096; CPU=12.5; CommandLine='SENSITIVE_SENTINEL' }
}
function Get-ScheduledTask {
    [pscustomobject]@{ TaskName='Nightly'; TaskPath='\Ops\'; State='Ready'; Actions='SENSITIVE_SENTINEL'; Principal='SENSITIVE_SENTINEL' }
}
function Get-ScheduledTaskInfo {
    param([Parameter(ValueFromPipeline=$true)]$InputObject)
    process {
        $lastRunTime = [datetime]'2026-01-01Z'
        $nextRunTime = [datetime]'2026-01-02Z'
        if ($env:INVENTORY_TEST_FAILURE -eq 'null-last-run') { $lastRunTime = $null }
        if ($env:INVENTORY_TEST_FAILURE -eq 'null-next-run') { $nextRunTime = $null }
        [pscustomobject]@{ LastRunTime=$lastRunTime; NextRunTime=$nextRunTime; LastTaskResult=0; NumberOfMissedRuns=0 }
    }
}
function Get-Module {
    param($Name, [switch]$ListAvailable, $ErrorAction)
    if ($Name -ne 'WebAdministration' -or -not $ListAvailable) { throw 'Unexpected module lookup' }
    if ($env:INVENTORY_TEST_FAILURE -eq 'missing-iis-module') { return }
    [pscustomobject]@{ Name = 'WebAdministration' }
}
function Import-Module {
    param($Name, $ErrorAction)
    if ($Name -ne 'WebAdministration') { throw 'Unexpected module' }
    if ($env:INVENTORY_TEST_FAILURE -eq 'iis-import') { throw 'SENSITIVE_SENTINEL: import failed' }
    if ($env:INVENTORY_TEST_FAILURE -eq 'iis-access') { throw [System.UnauthorizedAccessException]::new('SENSITIVE_SENTINEL') }
}
function Get-Website {
    [pscustomobject]@{
        Name='Main'; Id=1; State='Started'; ApplicationPool='MainPool'
        Bindings=@{Collection=@(@{Protocol='https'; BindingInformation='*:443:main.example.test'})}
        PhysicalPath='SENSITIVE_SENTINEL'
    }
}
function Get-ChildItem {
    param($Path)
    if ($Path -ne 'IIS:\AppPools') { throw 'Unexpected provider path' }
    if ($env:INVENTORY_TEST_FAILURE -eq 'iis-query') { throw 'SENSITIVE_SENTINEL: query failed' }
    [pscustomobject]@{ Name='MainPool'; State='Started'; ManagedRuntimeVersion='v4.0'; ManagedPipelineMode='Integrated'; AutoStart=$true; ProcessModel='SENSITIVE_SENTINEL' }
}
function Get-NetTCPConnection {
    [pscustomobject]@{ LocalAddress='192.0.2.1'; LocalPort=443; RemoteAddress='192.0.2.2'; RemotePort=54321; State='Established'; OwningProcess=1 }
}
function Get-WinEvent {
    param($FilterHashtable, $MaxEvents, $ErrorAction)
    if ($env:INVENTORY_TEST_FAILURE -eq 'empty-events') {
        $exception = New-Object System.Exception('No matching events')
        $record = New-Object System.Management.Automation.ErrorRecord($exception, 'NoMatchingEventsFound', 'ObjectNotFound', $null)
        throw $record
    }
    if ($env:INVENTORY_TEST_FAILURE -eq 'events') { throw [System.UnauthorizedAccessException]::new('SENSITIVE_SENTINEL') }
    foreach ($id in 3..1 | Select-Object -First $MaxEvents) {
        [pscustomobject]@{ RecordId=$id; Id=100; ProviderName='TestProvider'; Level=2; TimeCreated=[datetime]'2026-01-01Z'; Message='SENSITIVE_SENTINEL'; Properties='SENSITIVE_SENTINEL' }
    }
}
. (Join-Path $PSScriptRoot '..\powershell\Collect-Inventory.ps1')
if ($LASTEXITCODE) { exit $LASTEXITCODE }
