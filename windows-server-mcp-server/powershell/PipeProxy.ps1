param(
    [string]$PipeName = 'windows-inventory',
    [Parameter(Mandatory = $true)][string]$ServerAccount
)

$ErrorActionPreference = 'Stop'
Add-Type -Path (Join-Path $PSScriptRoot 'PipeRelay.cs')
Add-Type @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class InventoryPipeIdentity {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
}
'@

$rights = [IO.Pipes.PipeAccessRights]::ReadWrite -bor [IO.Pipes.PipeAccessRights]::Synchronize
$pipe = [IO.Pipes.NamedPipeClientStream]::new(
    '.', $PipeName, $rights, [IO.Pipes.PipeOptions]::Asynchronous,
    [Security.Principal.TokenImpersonationLevel]::Identification, [IO.HandleInheritability]::None)
try {
    $pipe.Connect(5000)
    [uint32]$serverPid = 0
    if (-not [InventoryPipeIdentity]::GetNamedPipeServerProcessId($pipe.SafePipeHandle, [ref]$serverPid)) {
        throw (New-Object ComponentModel.Win32Exception([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
    }
    $server = Get-CimInstance Win32_Process -Filter "ProcessId = $serverPid"
    if ($null -eq $server) { throw 'The pipe server process is no longer available.' }
    $owner = Invoke-CimMethod -InputObject $server -MethodName GetOwner
    if ($owner.ReturnValue -ne 0 -or "$($owner.Domain)\$($owner.User)" -ine $ServerAccount) {
        throw 'The pipe server identity does not match the configured account.'
    }
    $toServer = [InventoryPipeRelay]::CopyAsync([Console]::OpenStandardInput(), $pipe)
    $toClient = [InventoryPipeRelay]::CopyAsync($pipe, [Console]::OpenStandardOutput())
    $completed = [Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($toServer, $toClient))
    if ($completed -eq 0) { [void]$toServer.GetAwaiter().GetResult() }
    else { [void]$toClient.GetAwaiter().GetResult() }
} finally {
    $pipe.Dispose()
}
