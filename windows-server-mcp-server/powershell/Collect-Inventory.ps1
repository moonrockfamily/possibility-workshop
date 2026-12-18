$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$stage = 'validation'
try {
    $request = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $operations = @('system', 'services', 'scheduled_tasks', 'iis_sites', 'iis_app_pools',
        'processes', 'disks', 'network_adapters', 'tcp_connections', 'events',
        'iis_workers', 'iis_applications', 'installed_software', 'runtimes', 'windows_updates',
        'update_history', 'restart_pending', 'service_details', 'service_dependencies',
        'task_actions', 'process_details', 'listener_ownership', 'memory_health',
        'windows_features', 'security_posture', 'iis_security', 'iis_certificates')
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
                $ErrorRecord.Exception -is [System.UnauthorizedAccessException] -or
                ($ErrorRecord.Exception -is [Microsoft.Management.Infrastructure.CimException] -and
                    [string]$ErrorRecord.Exception.NativeErrorCode -eq 'AccessDenied')) {
                return 'ACCESS_DENIED'
            }
            if ($Operation -eq 'iis_workers' -and
                $ErrorRecord.Exception -is [Microsoft.Management.Infrastructure.CimException] -and
                [string]$ErrorRecord.Exception.NativeErrorCode -in @('InvalidNamespace', 'InvalidClass')) {
                return 'IIS_WORKER_PROVIDER_MISSING'
            }
            return $Default
        }
        function Safe-Text($Value) {
            if ($null -eq $Value) { return $null }
            $s = [string]$Value
            if ($s.Length -eq 0 -or $s.Length -gt 256 -or $s -match '[\x00-\x1f"''=;<>|]' -or
                $s -match '(?i)(password|passwd|secret|token|apikey|api.key|credential|authorization)\s*[:=]' -or
                $s -match '(?i)(^|\s)(--?[a-z][\w-]*[=:]|\S+\.exe\s)') { return $null }
            return $s
        }
        function Safe-Path($Value, [bool]$Executable, [bool]$Command) {
            if ($null -eq $Value) { return $null }
            $s = [string]$Value
            if ($s -match '^(?<quote>"?)(?<variable>%SystemRoot%|%WinDir%|%SystemDrive%)(?<rest>\\.*)$') {
                $root = if ($Matches.variable -ieq '%SystemDrive%') { $env:SystemDrive } else { $env:SystemRoot }
                if (-not $root) { return $null }
                $s = $Matches.quote + $root.TrimEnd('\') + $Matches.rest
            }
            if ($Command) {
                if ($s -match '^"([^"]+\.exe)"(?:\s+.*)?$') { $s = $Matches[1] }
                elseif ($s -match '^([A-Za-z]:\\[^\s"]+\.exe)(?:\s+.*)?$') { $s = $Matches[1] }
                else { return $null }
            }
            elseif ($Executable -and $s -match '^"([^"]+\.exe)"$') { $s = $Matches[1] }
            if ($s.Length -gt 260 -or $s -notmatch '^[A-Za-z]:\\[A-Za-z0-9 _.\-\\()]+$' -or
                $s -match '\\\.\.?\\|\\\.\.?$') { return $null }
            if ($Executable -and $s -notmatch '(?i)\.exe$') { return $null }
            return $s
        }
        function Safe-DistinguishedName($Value) {
            $s = [string]$Value
            if ($s.Length -eq 0 -or $s.Length -gt 256 -or $s -notmatch '^(?i:(?:CN|OU|O|L|S|ST|C))=[A-Za-z0-9 ._\-]+(?:,\s*(?i:(?:CN|OU|O|L|S|ST|C))=[A-Za-z0-9 ._\-]+)*$' -or
                $s -match '(?i)password|passwd|secret|token|apikey|credential') { return $null }
            return $s
        }
        function Path-Reason($Value, $Path) {
            if ($Path) { return 'available' }
            if (-not $Value) { return 'not_provided' }
            return 'unsafe_or_ambiguous'
        }
        function Registry-Value($Path, $Name) {
            if (-not (Test-Path -LiteralPath $Path -ErrorAction Stop)) { return $null }
            $item = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
            if ($item.PSObject.Properties.Name -contains $Name) { return $item.$Name }
            return $null
        }
        function Reference-Name($Reference) {
            if ($null -eq $Reference) { return $null }
            if ($Reference.PSObject.Properties.Name -contains 'Name') { return (Safe-Text $Reference.Name) }
            $text = [string]$Reference
            if ($text -match '(?i)\bName\s*=\s*"([^"]+)"') { return (Safe-Text $Matches[1]) }
            return $null
        }
        function Get-EmbeddedSigner($Path) {
            $result = @{ SignatureStatus='signature_unavailable'; SignerSubject=$null; SignerThumbprint=$null }
            $reader = $null
            try {
                $stream = New-Object -TypeName System.IO.FileStream -ArgumentList @($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $reader = [System.IO.BinaryReader]::new($stream)
                if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5a4d) { return $result }
                $stream.Position = 60
                $pe = [long]$reader.ReadUInt32()
                if ($pe -gt 1048576 -or $pe + 24 -gt $stream.Length) { return $result }
                $stream.Position = $pe
                if ($reader.ReadUInt32() -ne 0x4550) { return $result }
                $stream.Position = $pe + 20
                $optionalSize = $reader.ReadUInt16()
                $optional = $pe + 24
                if ($optional + $optionalSize -gt $stream.Length) { return $result }
                $stream.Position = $optional
                $magic = $reader.ReadUInt16()
                if ($magic -eq 0x10b) { $countOffset = 92; $directoryOffset = 128 }
                elseif ($magic -eq 0x20b) { $countOffset = 108; $directoryOffset = 144 }
                else { return $result }
                if ($optionalSize -lt ($countOffset + 4)) { return $result }
                $stream.Position = $optional + $countOffset
                if ($reader.ReadUInt32() -lt 5) { $result.SignatureStatus = 'no_embedded_signature'; return $result }
                if ($optionalSize -lt ($directoryOffset + 8)) { return $result }
                $stream.Position = $optional + $directoryOffset
                $offset = [long]$reader.ReadUInt32()
                $size = [long]$reader.ReadUInt32()
                if ($offset -eq 0 -and $size -eq 0) { $result.SignatureStatus = 'no_embedded_signature'; return $result }
                if ($offset -lt ($optional + $optionalSize) -or $size -lt 8 -or $size -gt 4194304 -or $offset + $size -gt $stream.Length) { return $result }
                $end = $offset + $size
                while ($offset + 8 -le $end) {
                    $stream.Position = $offset
                    $length = [long]$reader.ReadUInt32()
                    $revision = $reader.ReadUInt16()
                    $type = $reader.ReadUInt16()
                    if ($length -lt 8 -or $offset + $length -gt $end) { return $result }
                    if ($type -eq 2 -and $revision -eq 0x200) {
                        $encoded = $reader.ReadBytes([int]($length - 8))
                        if ($encoded.Length -ne ($length - 8)) { return $result }
                        Add-Type -AssemblyName System.Security -ErrorAction Stop
                        $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new()
                        $cms.Decode($encoded)
                        if ($cms.SignerInfos.Count -eq 0) { $result.SignatureStatus = 'no_embedded_signer'; return $result }
                        $cert = $cms.SignerInfos[0].Certificate
                        if ($null -eq $cert) { $result.SignatureStatus = 'embedded_signer_certificate_unavailable'; return $result }
                        $result.SignatureStatus = 'embedded_signer_unverified'
                        $result.SignerSubject = Safe-DistinguishedName $cert.Subject
                        if ($cert.Thumbprint -match '^[A-Fa-f0-9]{40,64}$') { $result.SignerThumbprint = $cert.Thumbprint }
                        return $result
                    }
                    $offset += [long]([Math]::Ceiling($length / 8.0) * 8)
                }
                $result.SignatureStatus = 'unsupported_embedded_signature'
            } catch {
                $result.SignatureStatus = 'signature_unavailable'
            } finally {
                if ($reader) { $reader.Dispose() } elseif ($stream) { $stream.Dispose() }
            }
            return $result
        }
        function Get-LocalFileMetadata($Path) {
            $result = @{ Version=$null; Publisher=$null; MetadataStatus='unavailable'; SignatureStatus='not_checked'; SignerSubject=$null; SignerThumbprint=$null }
            if (-not $Path) { $result.MetadataStatus = 'path_unavailable'; return $result }
            try {
                $disk = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='" + $Path.Substring(0, 2) + "'")
                if (-not $disk -or [int]$disk.DriveType -ne 3) { $result.MetadataStatus = 'non_fixed_drive'; return $result }
                $current = $Path.Substring(0, 3)
                $components = @($Path.Substring(3) -split '\\')
                $root = Get-Item -LiteralPath $current -Force -ErrorAction Stop
                if (($root.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { $result.MetadataStatus = 'reparse_point'; return $result }
                foreach ($component in $components) {
                    if (-not $component) { $result.MetadataStatus = 'unsafe_path'; return $result }
                    $current = $current.TrimEnd('\') + '\' + $component
                    $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
                    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { $result.MetadataStatus = 'reparse_point'; return $result }
                }
                if ($item.PSIsContainer) { $result.MetadataStatus = 'not_a_file'; return $result }
                $result.Version = Safe-Text $item.VersionInfo.FileVersion
                $result.Publisher = Safe-Text $item.VersionInfo.CompanyName
                $result.MetadataStatus = if ($result.Version -or $result.Publisher) { 'local_version_resource_unverified' } else { 'version_resource_unavailable' }
                $signer = Get-EmbeddedSigner $Path
                $result.SignatureStatus = $signer.SignatureStatus
                $result.SignerSubject = $signer.SignerSubject
                $result.SignerThumbprint = $signer.SignerThumbprint
            } catch {
                $result.MetadataStatus = if ((Get-FailureCode $_ 'UNAVAILABLE') -eq 'ACCESS_DENIED') { 'access_denied' } else { 'unavailable' }
            }
            return $result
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
                'iis_workers' {
                    Get-CimInstance -Namespace 'root\WebAdministration' -ClassName WorkerProcess |
                        Sort-Object AppPoolName, ProcessId | ForEach-Object {
                            [pscustomobject]@{ Pool = (Safe-Text $_.AppPoolName); ProcessId = [int]$_.ProcessId; Source = 'IIS WorkerProcess'; Coverage = 'active_workers_only' }
                        }
                }
                'iis_applications' {
                    foreach ($site in @(Get-Website | Sort-Object Name)) {
                        foreach ($app in @(Get-WebApplication -Site $site.Name | Sort-Object Path)) {
                            $path = Safe-Path $app.PhysicalPath $false $false
                            [pscustomobject]@{ Site = (Safe-Text $site.Name); VirtualPath = (Safe-Text $app.Path); Pool = (Safe-Text $app.ApplicationPool); PhysicalPath = $path; PathStatus = (Path-Reason $app.PhysicalPath $path); Source = 'IIS application configuration'; Coverage = 'configured_not_active' }
                            foreach ($vdir in @(Get-WebVirtualDirectory -Site $site.Name -Application $app.Path | Sort-Object Path)) {
                                $path = Safe-Path $vdir.PhysicalPath $false $false
                                [pscustomobject]@{ Site=(Safe-Text $site.Name); VirtualPath=(Safe-Text ($app.Path.TrimEnd('/') + $vdir.Path)); Pool=(Safe-Text $app.ApplicationPool); PhysicalPath=$path; PathStatus=(Path-Reason $vdir.PhysicalPath $path); Source='IIS virtual directory configuration'; Coverage='configured_not_active' }
                            }
                        }
                        $path = Safe-Path $site.PhysicalPath $false $false
                        [pscustomobject]@{ Site = (Safe-Text $site.Name); VirtualPath = '/'; Pool = (Safe-Text $site.ApplicationPool); PhysicalPath = $path; PathStatus = (Path-Reason $site.PhysicalPath $path); Source = 'IIS site root configuration'; Coverage = 'configured_not_active' }
                        foreach ($vdir in @(Get-WebVirtualDirectory -Site $site.Name -Application '/' | Sort-Object Path)) {
                            $path = Safe-Path $vdir.PhysicalPath $false $false
                            [pscustomobject]@{ Site=(Safe-Text $site.Name); VirtualPath=(Safe-Text $vdir.Path); Pool=(Safe-Text $site.ApplicationPool); PhysicalPath=$path; PathStatus=(Path-Reason $vdir.PhysicalPath $path); Source='IIS virtual directory configuration'; Coverage='configured_not_active' }
                        }
                    }
                }
                'installed_software' {
                    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Unsupported registry view.' }
                    $roots = @(@{ Path='Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Scope='machine'; View=$(if ([Environment]::Is64BitOperatingSystem) {'64'} else {'32'}) })
                    if ([Environment]::Is64BitOperatingSystem) {
                        $roots += @{ Path='Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Scope='machine'; View='32' }
                    }
                    foreach ($user in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop | Sort-Object PSChildName)) {
                        if ($user.PSChildName -match '^S-1-(\d+-){1,14}\d+$') {
                            $roots += @{ Path=("Registry::HKEY_USERS\" + $user.PSChildName + "\Software\Microsoft\Windows\CurrentVersion\Uninstall"); Scope='loaded_user'; View='user'; Sid=$user.PSChildName }
                            $roots += @{ Path=("Registry::HKEY_USERS\" + $user.PSChildName + "\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"); Scope='loaded_user'; View='user32'; Sid=$user.PSChildName }
                        }
                    }
                    foreach ($root in $roots) {
                        if (-not (Test-Path -LiteralPath $root.Path -ErrorAction Stop)) { continue }
                        foreach ($key in @(Get-ChildItem -LiteralPath $root.Path -ErrorAction Stop | Sort-Object PSChildName)) {
                            $entry = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
                            $name = Safe-Text $entry.DisplayName
                            if (-not $name -and [string]::IsNullOrWhiteSpace([string]$entry.DisplayName)) { continue }
                            [pscustomobject]@{ Name=$name; NameStatus=$(if ($name) {'available'} else {'redacted_unsafe_name'}); Version=$(if ($name) {Safe-Text $entry.DisplayVersion} else {$null}); Publisher=$(if ($name) {Safe-Text $entry.Publisher} else {$null}); Scope=$root.Scope; RegistryView=$root.View; UserSid=$root.Sid; Source='uninstall registry'; Coverage='registered_entries_loaded_users_only' }
                        }
                    }
                }
                'runtimes' {
                    $sources = @(
                        @{Path='Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'; Name='.NET Framework v4'; Value='Release'},
                        @{Path='Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5'; Name='.NET Framework v3.5'; Value='Version'},
                        @{Path='Registry::HKEY_LOCAL_MACHINE\SOFTWARE\dotnet\Setup\InstalledVersions\x64\sharedhost'; Name='.NET shared host x64'; Value='Version'},
                        @{Path='Registry::HKEY_LOCAL_MACHINE\SOFTWARE\dotnet\Setup\InstalledVersions\x86\sharedhost'; Name='.NET shared host x86'; Value='Version'}
                    )
                    foreach ($source in $sources) {
                        $value = Registry-Value $source.Path $source.Value
                        [pscustomobject]@{ Name=$source.Name; Version=$(if ($source.Value -eq 'Version') {Safe-Text $value} else {$null}); Release=$(if ($source.Value -eq 'Release') {Safe-Text $value} else {$null}); ValueKind=$source.Value; Status=$(if ($null -eq $value) {'not_observed'} else {'configured'}); Source='registry'; Coverage='curated_not_complete' }
                    }
                }
                'windows_updates' {
                    Get-CimInstance Win32_QuickFixEngineering | Sort-Object HotFixID | ForEach-Object {
                        [pscustomobject]@{ HotFixId=(Safe-Text $_.HotFixID); Description=(Safe-Text $_.Description); InstalledOn=(Safe-Text $_.InstalledOn); Source='Win32_QuickFixEngineering'; Coverage='partial_installed_evidence_not_supersedence' }
                    }
                }
                'update_history' {
                    $session = New-Object -ComObject Microsoft.Update.Session
                    $searcher = $session.CreateUpdateSearcher()
                    $count = [int]$searcher.GetTotalHistoryCount()
                    $take = [Math]::Min(($Limit + 1), [Math]::Max(0, ([Math]::Min($count, 5000) - $Offset)))
                    $script:InventoryHistoryTruncated = $count -gt 5000
                    if ($take -gt 0) {
                        foreach ($entry in @($searcher.QueryHistory($Offset, $take))) {
                            [pscustomobject]@{ Title=(Safe-Text $entry.Title); DateUtc=$entry.Date.ToUniversalTime().ToString('o'); Operation=[int]$entry.Operation; ResultCode=[int]$entry.ResultCode; HResult=[int]$entry.HResult; Source='local WUA history'; Coverage='latest_5000_history_not_installed_state' }
                        }
                    }
                }
                'restart_pending' {
                    foreach ($signal in @(
                        @{Name='CBS'; Path='Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'; Value=$null},
                        @{Name='WindowsUpdate'; Path='Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'; Value=$null},
                        @{Name='PendingFileRenameOperations'; Path='Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager'; Value='PendingFileRenameOperations'}
                    )) {
                        $present = if ($signal.Value) { $null -ne (Registry-Value $signal.Path $signal.Value) } else { Test-Path -LiteralPath $signal.Path -ErrorAction Stop }
                        [pscustomobject]@{ Signal=$signal.Name; Present=[bool]$present; Source='registry'; Coverage='indicators_not_exhaustive' }
                    }
                }
                'service_details' {
                    Get-CimInstance Win32_Service | Sort-Object Name | ForEach-Object {
                        $path = Safe-Path $_.PathName $true $true
                        [pscustomobject]@{ Name=(Safe-Text $_.Name); State=(Safe-Text $_.State); StartMode=(Safe-Text $_.StartMode); ProcessId=[int]$_.ProcessId; Account=(Safe-Text $_.StartName); ExecutablePath=$path; PathStatus=(Path-Reason $_.PathName $path); Source='Win32_Service' }
                    }
                }
                'service_dependencies' {
                    Get-CimInstance Win32_DependentService | Sort-Object Antecedent, Dependent | ForEach-Object {
                        $required = Reference-Name $_.Antecedent
                        $service = Reference-Name $_.Dependent
                        [pscustomobject]@{ Service=$service; DependsOn=$required; Status=$(if ($service -and $required) {'observed'} else {'reference_unavailable'}); Source='Win32_DependentService'; Coverage='declared_dependencies' }
                    }
                }
                'task_actions' {
                    Get-ScheduledTask | Sort-Object TaskPath, TaskName | ForEach-Object {
                        $task = $_
                        foreach ($action in @($task.Actions)) {
                            $actionType = if ($null -eq $action) { 'not_provided' }
                                elseif ($action.CimClass.CimClassName -eq 'MSFT_TaskComHandlerAction') { 'com_handler' }
                                elseif ($action.PSObject.Properties.Name -contains 'Execute') { 'exec' }
                                else { 'unsupported' }
                            $path = Safe-Path $action.Execute $true $false
                            $pathStatus = if ($actionType -eq 'com_handler') { 'not_applicable' }
                                elseif ($actionType -eq 'unsupported') { 'unsupported_action' }
                                else { Path-Reason $action.Execute $path }
                            [pscustomobject]@{ Name=(Safe-Text $task.TaskName); TaskPath=(Safe-Text $task.TaskPath); Account=(Safe-Text $task.Principal.UserId); ActionType=$actionType; ExecutablePath=$path; PathStatus=$pathStatus; Source='ScheduledTasks'; Coverage='actions_without_arguments' }
                        }
                    }
                }
                'process_details' {
                    $position = 0
                    $metadataCache = @{}
                    Get-CimInstance Win32_Process | Sort-Object ProcessId | ForEach-Object {
                        $path = Safe-Path $_.ExecutablePath $true $false
                        $metadata = @{ Publisher=$null; Version=$null; MetadataStatus='not_requested'; SignatureStatus='not_checked'; SignerSubject=$null; SignerThumbprint=$null }
                        if ($position -ge $Offset -and $position -lt ($Offset + $Limit)) {
                            if (-not $path) { $metadata = Get-LocalFileMetadata $null }
                            else {
                                if (-not $metadataCache.ContainsKey($path)) { $metadataCache[$path] = Get-LocalFileMetadata $path }
                                $metadata = $metadataCache[$path]
                            }
                        }
                        $position++
                        [pscustomobject]@{ Name=(Safe-Text $_.Name); ProcessId=[int]$_.ProcessId; ExecutablePath=$path; PathStatus=(Path-Reason $_.ExecutablePath $path); Publisher=$metadata.Publisher; Version=$metadata.Version; MetadataStatus=$metadata.MetadataStatus; SignatureStatus=$metadata.SignatureStatus; SignerSubject=$metadata.SignerSubject; SignerThumbprint=$metadata.SignerThumbprint; Source='Win32_Process and local file metadata'; Coverage='version_publisher_and_first_embedded_signer_unverified_no_trust_or_revocation_reparse_paths_omitted' }
                    }
                }
                'listener_ownership' {
                    $processes = @{}; $services = @{}
                    foreach ($p in @(Get-CimInstance Win32_Process)) { $processes[[int]$p.ProcessId] = Safe-Text $p.Name }
                    foreach ($s in @(Get-CimInstance Win32_Service | Sort-Object Name)) {
                        $pidValue = [int]$s.ProcessId
                        if ($pidValue -gt 0) {
                            if (-not $services.ContainsKey($pidValue)) { $services[$pidValue] = New-Object System.Collections.Generic.List[string] }
                            $n = Safe-Text $s.Name
                            if ($n) { $services[$pidValue].Add($n) }
                        }
                    }
                    Get-NetTCPConnection -State Listen | Sort-Object LocalAddress, LocalPort, OwningProcess | ForEach-Object {
                        $id = [int]$_.OwningProcess
                        $listener = $_
                        $owners = @($null)
                        if ($services.ContainsKey($id)) { $owners = @($services[$id]) }
                        foreach ($owner in $owners) {
                            [pscustomobject]@{ LocalAddress=(Safe-Text $listener.LocalAddress); LocalPort=[int]$listener.LocalPort; ProcessId=$id; ProcessName=$processes[$id]; Service=$owner; Source='TCP listener and CIM snapshot'; Coverage='non_atomic_pid_may_be_reused_http_sys_may_own_listener_not_external_reachability' }
                        }
                    }
                }
                'memory_health' {
                    $os = Get-CimInstance Win32_OperatingSystem
                    [pscustomobject]@{ TotalBytes=$(if ($null -eq $os.TotalVisibleMemorySize) {$null} else {[long]$os.TotalVisibleMemorySize * 1024}); AvailableBytes=$(if ($null -eq $os.FreePhysicalMemory) {$null} else {[long]$os.FreePhysicalMemory * 1024}); Source='Win32_OperatingSystem'; Coverage='snapshot_not_health_verdict' }
                }
                'windows_features' {
                    Get-WindowsFeature | Sort-Object Name | ForEach-Object {
                        [pscustomobject]@{ Name=(Safe-Text $_.Name); InstallState=(Safe-Text $_.InstallState); Source='ServerManager'; Coverage='server_roles_and_features' }
                    }
                }
                'security_posture' {
                    foreach ($profile in @(Get-NetFirewallProfile | Sort-Object Name)) {
                        $enabled = Safe-Text $profile.Enabled
                        [pscustomobject]@{ Setting='firewall_profile'; Scope=(Safe-Text $profile.Name); Value=$enabled; Status=$(if ($null -eq $enabled) {'unknown'} else {'configured'}); Source='NetSecurity'; Coverage='profile_not_external_exposure' }
                    }
                    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
                        $defender = Get-MpComputerStatus -ErrorAction Stop
                        foreach ($property in @('AMServiceEnabled','AntivirusEnabled','RealTimeProtectionEnabled')) {
                            $value = $defender.$property
                            $value = Safe-Text $value
                            [pscustomobject]@{ Setting=$property; Scope='Defender'; Value=$value; Status=$(if ($null -eq $value) {'unknown'} else {'observed'}); Source='Defender'; Coverage='provider_status_not_security_verdict' }
                        }
                    } else {
                        [pscustomobject]@{ Setting='antivirus'; Scope='Defender'; Value=$null; Status='provider_unavailable'; Source='Defender'; Coverage='other_antivirus_not_enumerated' }
                    }
                    try {
                        $products = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)
                        if ($products.Count -eq 0) {
                            [pscustomobject]@{ Setting='antivirus_product'; Scope=$null; Value=$null; Status='no_products_reported'; Source='SecurityCenter2'; Coverage='provider_inventory_not_health_verdict_server_provider_may_be_unavailable' }
                        }
                        foreach ($product in $products) {
                            [pscustomobject]@{ Setting='antivirus_product'; Scope=(Safe-Text $product.displayName); Value=(Safe-Text $product.productState); Status='observed'; Source='SecurityCenter2'; Coverage='raw_product_state_not_health_verdict_server_provider_may_be_unavailable' }
                        }
                    } catch {
                        [pscustomobject]@{ Setting='antivirus_product'; Scope=$null; Value=$null; Status=$(if ((Get-FailureCode $_ 'UNAVAILABLE') -eq 'ACCESS_DENIED') {'access_denied'} else {'provider_unavailable_or_error'}); Source='SecurityCenter2'; Coverage='server_provider_may_be_unavailable' }
                    }
                    foreach ($protocol in @('TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3')) {
                        foreach ($role in @('Client','Server')) {
                            foreach ($setting in @('Enabled','DisabledByDefault')) {
                                $path = "Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$protocol\$role"
                                $value = Registry-Value $path $setting
                                $status = if ($null -eq $value) {'default_unknown'} elseif ($value -is [int] -or $value -is [long]) {'configured'} else {'invalid_type'}
                                $value = if ($value -is [int] -or $value -is [long]) { [string]$value } else { $null }
                                [pscustomobject]@{ Setting=$setting; Scope="$protocol $role"; Value=$value; Status=$status; Source='SCHANNEL registry'; Coverage='configuration_not_effective_state' }
                            }
                        }
                    }
                    foreach ($setting in @('EnableHttp2Tls','EnableHttp2Cleartext','DisableServerHeader')) {
                        $value = Registry-Value 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' $setting
                        $status = if ($null -eq $value) {'default_unknown'} elseif ($value -is [int] -or $value -is [long]) {'configured'} else {'invalid_type'}
                        $value = if ($value -is [int] -or $value -is [long]) { [string]$value } else { $null }
                        [pscustomobject]@{ Setting=$setting; Scope='HTTP.sys'; Value=$value; Status=$status; Source='HTTP.sys registry'; Coverage='configuration_not_effective_state' }
                    }
                }
                'iis_security' {
                    foreach ($site in @(Get-Website | Sort-Object Name)) {
                        foreach ($auth in @('anonymousAuthentication','basicAuthentication','windowsAuthentication','digestAuthentication')) {
                            try {
                                $value = Get-WebConfigurationProperty -PSPath 'IIS:\' -Location $site.Name -Filter "system.webServer/security/authentication/$auth" -Name enabled -ErrorAction Stop
                                [pscustomobject]@{ Site=(Safe-Text $site.Name); Setting=$auth; Enabled=$(if ($value.Value -is [bool]) {$value.Value} else {$null}); Status=$(if ($value.Value -is [bool]) {'effective_at_site'} else {'unknown'}); Source='IIS configuration'; Coverage='site_scope_not_application_override' }
                            } catch {
                                [pscustomobject]@{ Site=(Safe-Text $site.Name); Setting=$auth; Enabled=$null; Status=$(if ((Get-FailureCode $_ 'UNAVAILABLE') -eq 'ACCESS_DENIED') {'access_denied'} else {'unavailable'}); Source='IIS configuration'; Coverage='site_scope_not_application_override' }
                            }
                        }
                    }
                }
                'iis_certificates' {
                    foreach ($site in @(Get-Website | Sort-Object Name)) {
                        foreach ($binding in @($site.Bindings.Collection)) {
                            if ($binding.Protocol -ne 'https') { continue }
                            $hash = if ($binding.CertificateHash -is [byte[]]) { ([BitConverter]::ToString($binding.CertificateHash) -replace '-', '') } else { [string]$binding.CertificateHash }
                            $store = [string]$binding.CertificateStoreName
                            $cert = $null; $status = 'binding_without_certificate'
                            if ($hash -match '^[A-Fa-f0-9]{40,64}$' -and $store -in @('My','WebHosting')) {
                                $certPath = "Cert:\LocalMachine\$store\$hash"
                                if (Test-Path -LiteralPath $certPath -ErrorAction Stop) { $cert = Get-Item -LiteralPath $certPath -ErrorAction Stop; $status = 'available' }
                                else { $status = 'certificate_not_found' }
                            } elseif ($hash) { $status = 'unsupported_binding' }
                            [pscustomobject]@{ Site=(Safe-Text $site.Name); Thumbprint=$(if ($hash -match '^[A-Fa-f0-9]{40,64}$') {$hash} else {$null}); Store=$(if ($store -in @('My','WebHosting')) {$store} else {$null}); Subject=$(if ($cert) {Safe-DistinguishedName $cert.Subject} else {$null}); Issuer=$(if ($cert) {Safe-DistinguishedName $cert.Issuer} else {$null}); NotBeforeUtc=$(if ($cert) {$cert.NotBefore.ToUniversalTime().ToString('o')} else {$null}); NotAfterUtc=$(if ($cert) {$cert.NotAfter.ToUniversalTime().ToString('o')} else {$null}); Status=$status; Source='IIS binding and local certificate store'; Coverage='public_metadata_not_reachability_or_trust' }
                        }
                    }
                }
                default { throw 'Unsupported operation.' }
            }
        }
        try {
            if ($Operation -in @('iis_sites', 'iis_app_pools', 'iis_applications', 'iis_security', 'iis_certificates')) {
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
            $index = if ($Operation -eq 'update_history') { $Offset } else { 0 }
            $script:InventoryHistoryTruncated = $false
            Get-Rows | ForEach-Object {
                if ($Operation -notin @('system', 'services', 'scheduled_tasks', 'iis_sites', 'iis_app_pools', 'processes', 'disks', 'network_adapters', 'tcp_connections', 'events')) {
                    $_ | Add-Member -NotePropertyName ObservedUtc -NotePropertyValue ([datetime]::UtcNow.ToString('o'))
                }
                if ($index -ge $Offset -and $rows.Count -le $Limit) {
                    $rows.Add($_)
                }
                $index++
            }
            [pscustomobject]@{
                items = @($rows | Select-Object -First $Limit)
                has_more = ($rows.Count -gt $Limit -or ($Operation -eq 'update_history' -and $script:InventoryHistoryTruncated -and ($Offset + $rows.Count) -ge 5000))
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
    if ([string]$json -cmatch '^\s*\{"error_code":"(IIS_MANAGEMENT_MODULE_MISSING|IIS_MODULE_IMPORT_FAILED|IIS_WORKER_PROVIDER_MISSING|ACCESS_DENIED|REMOTE_COLLECTION_FAILED)"\}\s*$') {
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
