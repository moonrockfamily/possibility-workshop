$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

try {
    $request = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $operations = @('system', 'services', 'scheduled_tasks', 'iis_sites', 'iis_app_pools',
        'processes', 'disks', 'network_adapters', 'tcp_connections', 'events')
    if ($request.operation -cnotin $operations -or
        $request.computerName -notmatch '^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$' -or
        $request.offset -isnot [int] -or $request.offset -lt 0 -or $request.offset -gt 5000 -or
        $request.limit -isnot [int] -or $request.limit -lt 1 -or $request.limit -gt 200 -or
        $request.hours -isnot [int] -or $request.hours -lt 1 -or $request.hours -gt 168 -or
        $request.logName -cnotin @('System', 'Application')) {
        throw 'Invalid inventory request.'
    }

    $query = {
        param($Operation, $Offset, $Limit, $LogName, $Hours)
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
        $VerbosePreference = 'SilentlyContinue'
        $InformationPreference = 'SilentlyContinue'
        function Get-Rows {
            switch -CaseSensitive ($Operation) {
                'system' {
                    $os = Get-CimInstance Win32_OperatingSystem
                    $computer = Get-CimInstance Win32_ComputerSystem
                    [pscustomobject]@{
                        Name = $computer.Name
                        OS = $os.Caption
                        Version = $os.Version
                        Build = $os.BuildNumber
                        LastBootUtc = $os.LastBootUpTime.ToUniversalTime().ToString('o')
                        LogicalProcessors = $computer.NumberOfLogicalProcessors
                        TotalMemoryBytes = $computer.TotalPhysicalMemory
                        FreeMemoryBytes = [long]$os.FreePhysicalMemory * 1024
                    }
                }
                'services' {
                    Get-CimInstance Win32_Service | Sort-Object Name |
                        Select-Object Name, DisplayName, State, StartMode, ProcessId
                }
                'scheduled_tasks' {
                    Get-ScheduledTask | Sort-Object TaskPath, TaskName | ForEach-Object {
                        $info = $_ | Get-ScheduledTaskInfo
                        [pscustomobject]@{
                            Name = $_.TaskName
                            Path = $_.TaskPath
                            State = [string]$_.State
                            LastRunUtc = $info.LastRunTime.ToUniversalTime().ToString('o')
                            NextRunUtc = $info.NextRunTime.ToUniversalTime().ToString('o')
                            LastResult = $info.LastTaskResult
                            MissedRuns = $info.NumberOfMissedRuns
                        }
                    }
                }
                'iis_sites' {
                    Import-Module WebAdministration -ErrorAction Stop
                    Get-Website | Sort-Object Name | ForEach-Object {
                        [pscustomobject]@{
                            Name = $_.Name
                            Id = [long]$_.Id
                            State = [string]$_.State
                            ApplicationPool = [string]$_.ApplicationPool
                            Protocols = ($_.Bindings.Collection.Protocol | Sort-Object -Unique) -join ','
                        }
                    }
                }
                'iis_app_pools' {
                    Import-Module WebAdministration -ErrorAction Stop
                    Get-ChildItem IIS:\AppPools | Sort-Object Name | ForEach-Object {
                        [pscustomobject]@{
                            Name = $_.Name
                            State = [string]$_.State
                            RuntimeVersion = [string]$_.ManagedRuntimeVersion
                            PipelineMode = [string]$_.ManagedPipelineMode
                            AutoStart = [bool]$_.AutoStart
                        }
                    }
                }
                'processes' {
                    Get-Process | Sort-Object Id |
                        Select-Object Name, Id, WorkingSet64, @{n='CpuSeconds'; e={$_.CPU}}
                }
                'disks' {
                    Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Sort-Object DeviceID |
                        Select-Object DeviceID, FileSystem, Size, FreeSpace
                }
                'network_adapters' {
                    Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' |
                        Sort-Object Index | Select-Object Index, Description, DHCPEnabled,
                            @{n='Addresses'; e={$_.IPAddress -join ','}},
                            @{n='Gateways'; e={$_.DefaultIPGateway -join ','}},
                            @{n='DnsServers'; e={$_.DNSServerSearchOrder -join ','}}
                }
                'tcp_connections' {
                    Get-NetTCPConnection | Sort-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess |
                        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort,
                            @{n='State'; e={[string]$_.State}}, OwningProcess
                }
                'events' {
                    try {
                        Get-WinEvent -FilterHashtable @{
                            LogName = $LogName
                            StartTime = (Get-Date).AddHours(-$Hours)
                        } -MaxEvents ($Offset + $Limit + 1) -ErrorAction Stop |
                            Select-Object RecordId, Id, ProviderName, Level,
                                @{n='TimeCreatedUtc'; e={$_.TimeCreated.ToUniversalTime().ToString('o')}}
                    } catch {
                        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
                    }
                }
                default { throw 'Unsupported operation.' }
            }
        }
        # Consume the pipeline to completion so upstream access/query errors cannot look like success.
        $rows = New-Object System.Collections.Generic.List[object]
        $index = 0
        Get-Rows | ForEach-Object {
            if ($index -ge $Offset -and $rows.Count -le $Limit) {
                $rows.Add($_)
            }
            $index++
        }
        [pscustomobject]@{
            items = @($rows | Select-Object -First $Limit)
            has_more = $rows.Count -gt $Limit
        } | ConvertTo-Json -Depth 5 -Compress
    }
    $options = New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 20000 -CancelTimeout 5000
    $json = Invoke-Command -ComputerName $request.computerName -Authentication Kerberos `
        -SessionOption $options -ScriptBlock $query `
        -ArgumentList $request.operation, $request.offset, $request.limit, $request.logName, $request.hours `
        -ErrorAction Stop
    [Console]::Out.WriteLine([string]$json)
} catch {
    $details = "$($_.FullyQualifiedErrorId) $($_.Exception.Message) $($_.Exception.InnerException.Message)"
    $code = 'REMOTE_COLLECTION_FAILED'
    if ($details -match '(?i)access is denied|access denied|unauthorized|permission denied|not authorized') {
        $code = 'ACCESS_DENIED'
    } elseif ($request.operation -in @('iis_sites', 'iis_app_pools') -and
        $details -match '(?i)WebAdministration|IIS:\\|IIS role|Import-Module') {
        $code = 'IIS_ROLE_UNAVAILABLE'
    } elseif ($details -match '(?i)Kerberos|SPN|principal name|authentication failed|SSPI') {
        $code = 'KERBEROS_AUTHENTICATION_FAILED'
    } elseif ($details -match '(?i)WinRM|WSMan|network path|cannot connect|connection.*failed|firewall') {
        $code = 'WINRM_UNREACHABLE'
    } elseif ($details -match '(?i)Invalid inventory request') {
        $code = 'INVALID_REQUEST'
    }
    [Console]::Error.WriteLine("INVENTORY_ERROR=$code")
    exit 1
}
