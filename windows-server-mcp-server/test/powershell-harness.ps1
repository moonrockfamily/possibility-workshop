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
    param($ClassName, $Filter, $Namespace, $ErrorAction)
    if ($env:INVENTORY_TEST_FAILURE -eq 'provider') { throw 'SENSITIVE_SENTINEL: provider failed' }
    if ($ClassName -eq 'WorkerProcess' -and $env:INVENTORY_TEST_FAILURE -in @('worker-missing', 'worker-denied')) {
        $exception = [Microsoft.Management.Infrastructure.CimException]::new('SENSITIVE_SENTINEL')
        $native = if ($env:INVENTORY_TEST_FAILURE -eq 'worker-missing') { 'InvalidClass' } else { 'AccessDenied' }
        $property = [Microsoft.Management.Infrastructure.CimException].GetProperty('NativeErrorCode')
        $property.GetSetMethod($true).Invoke($exception, @([Microsoft.Management.Infrastructure.NativeErrorCode]::$native))
        throw $exception
    }
    switch ($ClassName) {
        'Win32_OperatingSystem' {
            [pscustomobject]@{ Caption='Test OS'; Version='10.0'; BuildNumber='1'; LastBootUpTime=[datetime]'2026-01-01Z'; FreePhysicalMemory=1024; TotalVisibleMemorySize=2048 }
        }
        'Win32_ComputerSystem' {
            [pscustomobject]@{ Name='WEB01'; NumberOfLogicalProcessors=4; TotalPhysicalMemory=8589934592 }
        }
        'Win32_Service' {
            foreach ($id in 1..3) {
                $path = if ($id -eq 1) { '"C:\Program Files\service.exe" --password=SENSITIVE_SENTINEL' } else { 'C:\Program Files\unsafe.exe --token=SENSITIVE_SENTINEL' }
                [pscustomobject]@{ Name="svc$id"; DisplayName="Service $id"; State='Running'; StartMode='Auto'; ProcessId=$id; PathName=$path; StartName='DOMAIN\service' }
            }
        }
        'Win32_Process' {
            [pscustomobject]@{ Name='worker.exe'; ProcessId=1; ExecutablePath='C:\Apps\worker.exe'; CommandLine='SENSITIVE_SENTINEL' }
        }
        'Win32_DependentService' {
            [pscustomobject]@{ Antecedent=[pscustomobject]@{Name='svc1'}; Dependent='Win32_Service (Name = "svc2")' }
        }
        'Win32_QuickFixEngineering' {
            [pscustomobject]@{ HotFixID='KB123'; Description='Security Update'; InstalledOn='2026-01-01' }
        }
        'WorkerProcess' {
            if ($Namespace -ne 'root\WebAdministration') { throw 'Unexpected namespace' }
            [pscustomobject]@{ AppPoolName='MainPool'; ProcessId=1 }
        }
        'Win32_LogicalDisk' {
            [pscustomobject]@{ DeviceID='C:'; DriveType=3; FileSystem='NTFS'; Size=1000; FreeSpace=250 }
        }
        'AntiVirusProduct' {
            if ($Namespace -ne 'root\SecurityCenter2') { throw 'Unexpected namespace' }
            if ($env:INVENTORY_TEST_FAILURE -eq 'av-access') { throw [System.UnauthorizedAccessException]::new('SENSITIVE_SENTINEL') }
            if ($env:INVENTORY_TEST_FAILURE -eq 'av-missing') { throw 'SENSITIVE_SENTINEL provider unavailable' }
            if ($env:INVENTORY_TEST_FAILURE -eq 'av-empty') { return }
            [pscustomobject]@{ displayName='Example AV'; productState=397312; pathToSignedProductExe='SENSITIVE_SENTINEL' }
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
    if ($env:INVENTORY_TEST_FAILURE -eq 'action-types') {
        [pscustomobject]@{ TaskName='Typed'; TaskPath='\Ops\'; Actions=@(
            [pscustomobject]@{ Execute='%SystemRoot%\System32\job.exe'; Arguments='--password=SENSITIVE_SENTINEL' },
            [pscustomobject]@{ Execute='"%SystemRoot%\System32\job.exe"'; Arguments='SENSITIVE_SENTINEL' },
            [pscustomobject]@{ Execute='%SECRET_VARIABLE%\job.exe'; Arguments='SENSITIVE_SENTINEL' },
            [pscustomobject]@{ CimClass=[pscustomobject]@{ CimClassName='MSFT_TaskComHandlerAction' }; ClassId='SENSITIVE_SENTINEL' },
            [pscustomobject]@{ CimClass=[pscustomobject]@{ CimClassName='UnknownAction' } }
        ); Principal=@{ UserId='DOMAIN\job' } }
        return
    }
    [pscustomobject]@{ TaskName='Nightly'; TaskPath='\Ops\'; State='Ready'; Actions=@(
        [pscustomobject]@{ Execute='C:\Apps\job.exe'; Arguments='--password=SENSITIVE_SENTINEL' },
        [pscustomobject]@{ Execute='C:\Apps\job.exe --password=SENSITIVE_SENTINEL'; Arguments='SENSITIVE_SENTINEL' }
    ); Principal=@{ UserId='DOMAIN\job'; Password='SENSITIVE_SENTINEL' } }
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
    $binding = @{Protocol='https'; BindingInformation='*:443:main.example.test'}
    if ($env:INVENTORY_TEST_FAILURE -eq 'certificate') {
        $binding.CertificateHash = '0123456789ABCDEF0123456789ABCDEF01234567'
        $binding.CertificateStoreName = 'My'
    }
    [pscustomobject]@{
        Name='Main'; Id=1; State='Started'; ApplicationPool='MainPool'
        Bindings=@{Collection=@($binding)}
        PhysicalPath=$(if ($env:INVENTORY_TEST_FAILURE -eq 'iis-variable-path') { '%SystemDrive%\Sites\Main' } else { 'C:\Sites\Main' })
    }
    if ($env:INVENTORY_TEST_FAILURE -eq 'iis-security-partial') {
        [pscustomobject]@{ Name='Unavailable'; Id=2; State='Started'; ApplicationPool='MainPool'; Bindings=@{Collection=@()}; PhysicalPath='C:\Sites\Other' }
    }
}
function Get-ChildItem {
    param($Path, $LiteralPath, $ErrorAction)
    if ($LiteralPath -eq 'Registry::HKEY_USERS') {
        [pscustomobject]@{ PSChildName='S-1-5-21-1-2-3-1001' }
        [pscustomobject]@{ PSChildName='S-1-5-21-1-2-3-1001_Classes' }
        return
    }
    if ($LiteralPath -like '*CurrentVersion\Uninstall') {
        [pscustomobject]@{ PSChildName='Test'; PSPath="$LiteralPath\Test" }
        if ($env:INVENTORY_TEST_FAILURE -eq 'partial') { [pscustomobject]@{ PSChildName='zFail'; PSPath="$LiteralPath\zFail" } }
        if ($env:INVENTORY_TEST_FAILURE -eq 'software-redacted') { [pscustomobject]@{ PSChildName='zRedacted'; PSPath="$LiteralPath\zRedacted" } }
        return
    }
    if ($Path -ne 'IIS:\AppPools') { throw 'Unexpected provider path' }
    if ($env:INVENTORY_TEST_FAILURE -eq 'iis-query') { throw 'SENSITIVE_SENTINEL: query failed' }
    [pscustomobject]@{ Name='MainPool'; State='Started'; ManagedRuntimeVersion='v4.0'; ManagedPipelineMode='Integrated'; AutoStart=$true; ProcessModel='SENSITIVE_SENTINEL' }
}
function Get-NetTCPConnection {
    param($State)
    [pscustomobject]@{ LocalAddress='192.0.2.1'; LocalPort=443; RemoteAddress='192.0.2.2'; RemotePort=54321; State='Established'; OwningProcess=1 }
    if ($State -eq 'Listen' -and $env:INVENTORY_TEST_FAILURE -eq 'unowned-listener') {
        [pscustomobject]@{ LocalAddress='192.0.2.1'; LocalPort=8080; State='Listen'; OwningProcess=999 }
    }
}
function Test-Path {
    param($LiteralPath, $ErrorAction)
    if ($env:INVENTORY_TEST_FAILURE -eq 'certificate' -and $LiteralPath -like 'Cert:*') { return $true }
    if ($env:INVENTORY_TEST_FAILURE -eq 'http-malformed' -and $LiteralPath -like '*Services\HTTP\Parameters') { return $true }
    if ($LiteralPath -like '*CurrentVersion\Uninstall' -or $LiteralPath -like '*NDP\v4\Full' -or $LiteralPath -like '*NDP\v3.5') { return $true }
    return $false
}
function Get-ItemProperty {
    param($LiteralPath, $ErrorAction)
    if ($env:INVENTORY_TEST_FAILURE -eq 'registry-access') { throw [System.UnauthorizedAccessException]::new('SENSITIVE_SENTINEL') }
    if ($LiteralPath -like '*\zFail') { throw 'SENSITIVE_SENTINEL partial provider failure' }
    if ($LiteralPath -like '*\zRedacted') { return [pscustomobject]@{ DisplayName='--password=SENSITIVE_SENTINEL'; DisplayVersion='SENSITIVE_SENTINEL'; Publisher='SENSITIVE_SENTINEL' } }
    if ($LiteralPath -like '*Services\HTTP\Parameters') { return [pscustomobject]@{ EnableHttp2Tls='password=SENSITIVE_SENTINEL' } }
    if ($LiteralPath -like '*\Test') { return [pscustomobject]@{ DisplayName='Test Product'; DisplayVersion='1.0'; Publisher='Vendor'; UninstallString='SENSITIVE_SENTINEL' } }
    if ($LiteralPath -like '*NDP\v4\Full') { return [pscustomobject]@{ Release=528040 } }
    if ($LiteralPath -like '*NDP\v3.5') { return [pscustomobject]@{ Version='3.5.30729' } }
    throw 'Unexpected registry access'
}
function Get-Item {
    param($LiteralPath, $ErrorAction, [switch]$Force)
    if ($LiteralPath -like 'Cert:\LocalMachine\My\*') {
        return [pscustomobject]@{ Subject='CN=main.example.test'; Issuer='CN=Test CA'; NotBefore=[datetime]'2026-01-01Z'; NotAfter=[datetime]'2027-01-01Z'; PrivateKey='SENSITIVE_SENTINEL' }
    }
    if ($LiteralPath -like 'C:\*') {
        $attributes = if ($env:INVENTORY_TEST_FAILURE -eq 'reparse' -and $LiteralPath -eq 'C:\Apps') { [System.IO.FileAttributes]::ReparsePoint } else { [System.IO.FileAttributes]::Normal }
        return [pscustomobject]@{ Attributes=$attributes; PSIsContainer=($LiteralPath -notlike '*.exe'); VersionInfo=[pscustomobject]@{ FileVersion='1.2.3'; CompanyName='Example Publisher'; OriginalFilename='SENSITIVE_SENTINEL' } }
    }
    throw 'Unexpected item access'
}
function Get-WebApplication {
    param($Site)
    [pscustomobject]@{ Path='/app'; ApplicationPool='MainPool'; PhysicalPath='C:\Sites\App'; Password='SENSITIVE_SENTINEL' }
}
function Get-WebVirtualDirectory {
    param($Site, $Application)
    [pscustomobject]@{ Path='/files'; PhysicalPath='C:\Sites\Files' }
}
function Get-WebConfigurationProperty {
    param($PSPath, $Location, $Filter, $Name, $ErrorAction)
    if ($env:INVENTORY_TEST_FAILURE -eq 'iis-security-partial' -and $Location -eq 'Unavailable') { throw 'SENSITIVE_SENTINEL: query failed' }
    [pscustomobject]@{ Value=$true }
}
function Get-WindowsFeature {
    [pscustomobject]@{ Name='Web-Server'; InstallState='Installed' }
}
function Get-NetFirewallProfile {
    [pscustomobject]@{ Name='Domain'; Enabled=$true }
}
function Get-Command {
    param($Name, $ErrorAction)
    if ($Name -eq 'Get-MpComputerStatus') { return $null }
    throw 'Unexpected command lookup'
}
function New-SyntheticPe {
    $stream = [System.IO.MemoryStream]::new()
    $stream.SetLength(512)
    $writer = [System.IO.BinaryWriter]::new($stream)
    $writer.Write([uint16]0x5a4d)
    $stream.Position = 60; $writer.Write([uint32]128)
    $stream.Position = 128; $writer.Write([uint32]0x4550)
    $pe32 = $env:INVENTORY_TEST_FAILURE -eq 'signed-pe32'
    $stream.Position = 148; $writer.Write([uint16]$(if ($pe32) {224} else {240}))
    $stream.Position = 152; $writer.Write([uint16]$(if ($pe32) {0x10b} else {0x20b}))
    $stream.Position = if ($pe32) {244} else {260}; $writer.Write([uint32]16)
    if ($env:INVENTORY_TEST_FAILURE -in @('signed','signed-pe32')) {
        Add-Type -AssemblyName System.Security
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        try {
            $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=Synthetic Signer', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $cert = $request.CreateSelfSigned([datetimeoffset]::UtcNow.AddDays(-1), [datetimeoffset]::UtcNow.AddDays(1))
            $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new(
                [System.Security.Cryptography.Pkcs.ContentInfo]::new([byte[]](1,2,3)))
            $signer = [System.Security.Cryptography.Pkcs.CmsSigner]::new($cert)
            $signer.IncludeOption = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
            $cms.ComputeSignature($signer, $true)
            $encoded = $cms.Encode()
            $stream.Position = if ($pe32) {280} else {296}; $writer.Write([uint32]512); $writer.Write([uint32]($encoded.Length + 8))
            $stream.Position = 512; $writer.Write([uint32]($encoded.Length + 8)); $writer.Write([uint16]0x200); $writer.Write([uint16]2); $writer.Write($encoded)
        } finally { if ($cert) { $cert.Dispose() }; $rsa.Dispose() }
    }
    if ($env:INVENTORY_TEST_FAILURE -eq 'signature-malformed') {
        $stream.Position = 296; $writer.Write([uint32]512); $writer.Write([uint32]9999)
    }
    $stream.Position = 0
    return ,$stream
}
function New-Object {
    param($TypeName, $ComObject, $ArgumentList)
    if ($TypeName -eq 'System.IO.FileStream') {
        if ($env:INVENTORY_TEST_FAILURE -eq 'signature-error') { throw 'SENSITIVE_SENTINEL signature failure' }
        if ($env:INVENTORY_TEST_FAILURE -eq 'reparse') { throw 'SENSITIVE_SENTINEL must not open reparse target' }
        return New-SyntheticPe
    }
    if ($ComObject -eq 'Microsoft.Update.Session') {
        $entry = [pscustomobject]@{ Title='Security Update KB123'; Date=[datetime]'2026-01-01Z'; Operation=1; ResultCode=2; HResult=0 }
        $searcher = [pscustomobject]@{}
        $searcher | Add-Member ScriptMethod GetTotalHistoryCount { if ($env:INVENTORY_TEST_FAILURE -eq 'history-truncated') { 5001 } else { 1 } }
        $searcher | Add-Member ScriptMethod QueryHistory ({ param($start,$count) foreach ($i in 1..$count) { $entry } }.GetNewClosure())
        $session = [pscustomobject]@{}
        $session | Add-Member ScriptMethod CreateUpdateSearcher ({ $searcher }.GetNewClosure())
        return $session
    }
    if ($ArgumentList) { Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName -ArgumentList $ArgumentList }
    else { Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName }
}
function Get-WinEvent {
    param($FilterHashtable, $MaxEvents, $ErrorAction)
    if ($env:INVENTORY_TEST_FAILURE -eq 'empty-events') {
        $exception = Microsoft.PowerShell.Utility\New-Object System.Exception('No matching events')
        $record = Microsoft.PowerShell.Utility\New-Object System.Management.Automation.ErrorRecord($exception, 'NoMatchingEventsFound', 'ObjectNotFound', $null)
        throw $record
    }
    if ($env:INVENTORY_TEST_FAILURE -eq 'events') { throw [System.UnauthorizedAccessException]::new('SENSITIVE_SENTINEL') }
    foreach ($id in 3..1 | Select-Object -First $MaxEvents) {
        [pscustomobject]@{ RecordId=$id; Id=100; ProviderName='TestProvider'; Level=2; TimeCreated=[datetime]'2026-01-01Z'; Message='SENSITIVE_SENTINEL'; Properties='SENSITIVE_SENTINEL' }
    }
}
. (Join-Path $PSScriptRoot '..\powershell\Collect-Inventory.ps1')
if ($LASTEXITCODE) { exit $LASTEXITCODE }
