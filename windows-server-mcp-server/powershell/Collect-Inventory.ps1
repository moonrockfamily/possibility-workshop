$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$stage = 'validation'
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
        function Get-FailureCode($ErrorRecord, $Default) {
            if ($ErrorRecord.CategoryInfo.Category -in @('PermissionDenied', 'SecurityError') -or
                $ErrorRecord.Exception -is [System.UnauthorizedAccessException]) {
                return 'ACCESS_DENIED'
            }
            return $Default
        }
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
                        $lastRunUtc = $null
                        if ($null -ne $info.LastRunTime) {
                            $lastRunUtc = $info.LastRunTime.ToUniversalTime().ToString('o')
                        }
                        $nextRunUtc = $null
                        if ($null -ne $info.NextRunTime) {
                            $nextRunUtc = $info.NextRunTime.ToUniversalTime().ToString('o')
                        }
                        [pscustomobject]@{
                            Name = $_.TaskName
                            Path = $_.TaskPath
                            State = [string]$_.State
                            LastRunUtc = $lastRunUtc
                            NextRunUtc = $nextRunUtc
                            LastResult = $info.LastTaskResult
                            MissedRuns = $info.NumberOfMissedRuns
                        }
                    }
                }
                'iis_sites' {
                    Get-Website | Sort-Object Name | ForEach-Object {
                        $bindingDetails = New-Object System.Collections.Generic.List[string]
                        $hostNames = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
                        $ipAddresses = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
                        $ports = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
                        foreach ($binding in @($_.Bindings.Collection)) {
                            $protocol = [string]$binding.Protocol
                            $bindingInformation = [string]$binding.BindingInformation
                            $hostName = $null
                            $ipAddress = $null
                            $port = $null
                            if ($binding.PSObject.Properties.Name -contains 'Host') { $hostName = [string]$binding.Host }
                            if ($binding.PSObject.Properties.Name -contains 'IPAddress') { $ipAddress = [string]$binding.IPAddress }
                            if ($binding.PSObject.Properties.Name -contains 'Port') { $port = [string]$binding.Port }
                            if (-not $hostName -or -not $ipAddress -or -not $port) {
                                if ($bindingInformation -match '^\[(?<address>[^\]]+)\]:(?<port>\d+):(?<host>.*)$') {
                                    if (-not $ipAddress) { $ipAddress = '[' + $Matches.address + ']' }
                                    if (-not $port) { $port = $Matches.port }
                                    if (-not $hostName) { $hostName = $Matches.host }
                                } elseif ($bindingInformation -match '^([^:]*):(\d+):(.*)$') {
                                    if (-not $ipAddress) { $ipAddress = $Matches[1] }
                                    if (-not $port) { $port = $Matches[2] }
                                    if (-not $hostName) { $hostName = $Matches[3] }
                                }
                            }
                            if (-not $ipAddress) { $ipAddress = '*' }
                            if (-not $port) { $port = '' }
                            if (-not $hostName) { $hostName = '' }
                            $bindingDetails.Add("$protocol|$ipAddress|$port|$hostName")
                            if ($hostName) { [void]$hostNames.Add($hostName) }
                            [void]$ipAddresses.Add($ipAddress)
                            if ($port) { [void]$ports.Add($port) }
                        }
                        [pscustomobject]@{
                            Name = $_.Name
                            Id = [long]$_.Id
                            State = [string]$_.State
                            ApplicationPool = [string]$_.ApplicationPool
                            Protocols = ($_.Bindings.Collection.Protocol | Sort-Object -Unique) -join ','
                            BindingInformation = @($_.Bindings.Collection.BindingInformation) -join ';'
                            Bindings = @($bindingDetails) -join ';'
                            HostNames = @($hostNames) -join ','
                            IPAddresses = @($ipAddresses) -join ','
                            Ports = @($ports | Sort-Object {[int]$_}) -join ','
                        }
                    }
                }
                'iis_app_pools' {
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
        try {
            if ($Operation -in @('iis_sites', 'iis_app_pools')) {
                if (-not (Get-Module -ListAvailable -Name WebAdministration -ErrorAction Stop)) {
                    [pscustomobject]@{ error_code = 'IIS_MANAGEMENT_MODULE_MISSING' } | ConvertTo-Json -Compress
                    return
                }
                try {
                    Import-Module WebAdministration -ErrorAction Stop
                } catch {
                    [pscustomobject]@{ error_code = (Get-FailureCode $_ 'IIS_MODULE_IMPORT_FAILED') } | ConvertTo-Json -Compress
                    return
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
        } catch {
            [pscustomobject]@{ error_code = (Get-FailureCode $_ 'REMOTE_COLLECTION_FAILED') } | ConvertTo-Json -Compress
        }
    }
    $stage = 'setup'
    $options = New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 20000 -CancelTimeout 5000
    $stage = 'remoting'
    $json = Invoke-Command -ComputerName $request.computerName -Authentication Kerberos `
        -SessionOption $options -ScriptBlock $query `
        -ArgumentList $request.operation, $request.offset, $request.limit, $request.logName, $request.hours `
        -ErrorAction Stop
    if ([string]$json -cmatch '^\s*\{"error_code":"(IIS_MANAGEMENT_MODULE_MISSING|IIS_MODULE_IMPORT_FAILED|ACCESS_DENIED|REMOTE_COLLECTION_FAILED)"\}\s*$') {
        [Console]::Error.WriteLine("INVENTORY_ERROR=$($Matches[1])")
        exit 1
    }
    [Console]::Out.WriteLine([string]$json)
} catch {
    $code = switch ($stage) {
        'validation' { 'INVALID_REQUEST' }
        'setup' { 'LOCAL_SETUP_FAILED' }
        default { 'REMOTING_FAILED' }
    }
    if ($stage -eq 'remoting' -and ($_.CategoryInfo.Category -in @('PermissionDenied', 'SecurityError') -or
        $_.Exception -is [System.UnauthorizedAccessException])) {
        $code = 'ACCESS_DENIED'
    }
    [Console]::Error.WriteLine("INVENTORY_ERROR=$code")
    exit 1
}
