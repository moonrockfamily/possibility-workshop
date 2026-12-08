param(
    [string]$PipeName = 'windows-inventory',
    [Parameter(Mandatory = $true)][string]$ServerAccount,
    [Parameter(Mandatory = $true)][string]$ClientAccount,
    [Parameter(Mandatory = $true)][string]$NodePath,
    [Parameter(Mandatory = $true)][string]$ServerPath,
    [Parameter(Mandatory = $true)][string]$ConfigPath,
    [int]$MaxConnections = 0
)

$ErrorActionPreference = 'Stop'
if ($MaxConnections -lt 0) { throw 'MaxConnections must not be negative.' }
Add-Type -Path (Join-Path $PSScriptRoot 'PipeRelay.cs')
Add-Type @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class InventoryNamedPipe {
    [StructLayout(LayoutKind.Sequential)]
    public struct SECURITY_ATTRIBUTES {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern SafePipeHandle CreateNamedPipeW(
        string lpName,
        uint dwOpenMode,
        uint dwPipeMode,
        uint nMaxInstances,
        uint nOutBufferSize,
        uint nInBufferSize,
        uint nDefaultTimeOut,
        ref SECURITY_ATTRIBUTES lpSecurityAttributes);
}
'@
if ([Security.Principal.WindowsIdentity]::GetCurrent().Name -ine $ServerAccount) {
    throw "Run the pipe host as $ServerAccount."
}
foreach ($path in @($NodePath, $ServerPath, $ConfigPath)) {
    if (-not [IO.Path]::IsPathRooted($path) -or $path.Contains('"') -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Invalid or missing host file: $path"
    }
}

$serverSid = (New-Object Security.Principal.NTAccount($ServerAccount)).Translate([Security.Principal.SecurityIdentifier])
$clientSid = (New-Object Security.Principal.NTAccount($ClientAccount)).Translate([Security.Principal.SecurityIdentifier])
$networkSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-2')
$security = New-Object IO.Pipes.PipeSecurity
$security.SetAccessRuleProtection($true, $false)
$security.AddAccessRule((New-Object IO.Pipes.PipeAccessRule($networkSid, [IO.Pipes.PipeAccessRights]::FullControl, [Security.AccessControl.AccessControlType]::Deny)))
$security.AddAccessRule((New-Object IO.Pipes.PipeAccessRule($serverSid, [IO.Pipes.PipeAccessRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow)))
$clientRights = [IO.Pipes.PipeAccessRights]::ReadWrite -bor [IO.Pipes.PipeAccessRights]::Synchronize
$security.AddAccessRule((New-Object IO.Pipes.PipeAccessRule($clientSid, $clientRights, [Security.AccessControl.AccessControlType]::Allow)))

function Write-HostStatus($Message) {
    [Console]::Error.WriteLine("[$([DateTime]::Now.ToString('yyyy-MM-dd HH:mm:ss'))] PipeHost | $Message")
}

$connections = 0
Write-HostStatus 'Ready to help: inventory bridge is starting.'
while ($MaxConnections -eq 0 -or $connections -lt $MaxConnections) {
    $descriptor = $security.GetSecurityDescriptorBinaryForm()
    $descriptorHandle = [Runtime.InteropServices.GCHandle]::Alloc($descriptor, [Runtime.InteropServices.GCHandleType]::Pinned)
    try {
        $attributes = [InventoryNamedPipe+SECURITY_ATTRIBUTES]::new()
        $attributes.nLength = [Runtime.InteropServices.Marshal]::SizeOf($attributes)
        $attributes.lpSecurityDescriptor = $descriptorHandle.AddrOfPinnedObject()
        $attributes.bInheritHandle = $false
        $pipeHandle = [InventoryNamedPipe]::CreateNamedPipeW(
            "\\.\pipe\$PipeName",
            0x40080003,
            0,
            1,
            0,
            0,
            0,
            [ref]$attributes)
        if ($pipeHandle.IsInvalid) {
            throw (New-Object ComponentModel.Win32Exception([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
        }
        $pipe = [IO.Pipes.NamedPipeServerStream]::new(
            [IO.Pipes.PipeDirection]::InOut, $true, $false, $pipeHandle)
    } finally {
        $descriptorHandle.Free()
    }
    $process = $null
    $sessionTimer = $null
    try {
        Write-HostStatus "Waiting for a local MCP client on $PipeName."
        $pipe.WaitForConnection()
        $connections++
        $sessionTimer = [Diagnostics.Stopwatch]::StartNew()
        Write-HostStatus "Client connected (session $connections). Starting the inventory server."
        $info = New-Object Diagnostics.ProcessStartInfo
        $info.FileName = $NodePath
        $info.Arguments = "`"$ServerPath`" --config `"$ConfigPath`""
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $process = [Diagnostics.Process]::Start($info)
        if ($null -eq $process) { throw 'Could not start the MCP server.' }
        Write-HostStatus "Inventory server is running (PID $($process.Id))."
        $toServer = [InventoryPipeRelay]::CopyAsync($pipe, $process.StandardInput.BaseStream)
        $toClient = [InventoryPipeRelay]::CopyAsync($process.StandardOutput.BaseStream, $pipe)
        $completed = [Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($toServer, $toClient))
        if ($completed -eq 0) { [void]$toServer.GetAwaiter().GetResult() }
        else { [void]$toClient.GetAwaiter().GetResult() }
    } finally {
        $pipe.Dispose()
        if ($null -ne $process) {
            $process.StandardInput.Close()
            if (-not $process.WaitForExit(3000)) { Stop-Process -Id $process.Id -ErrorAction Stop }
            $process.Dispose()
        }
        if ($null -ne $sessionTimer) {
            $sessionTimer.Stop()
            Write-HostStatus "Session $connections ended after $($sessionTimer.Elapsed.ToString('hh\:mm\:ss'))."
        }
    }
}
Write-HostStatus "All done: served $connections session(s)."
