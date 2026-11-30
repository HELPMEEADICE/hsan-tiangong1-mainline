$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
$null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
$null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringAccessPointConfiguration,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
$null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
$asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 }
$asActionTask = $asTask | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' }
$asResultTask = ($asTask | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' }).MakeGenericMethod([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
function Wait-Action($op) {
    $task = $asActionTask.Invoke($null, @($op))
    if (!$task.Wait(10000)) { throw 'Hotspot configuration timed out' }
}
function Wait-Status($op) {
    $task = $asResultTask.Invoke($null, @($op))
    if (!$task.Wait(13000)) { throw 'Hotspot state transition timed out' }
    $task.Result.Status
}
$ip = Get-NetIPAddress -IPAddress ([Console]::ReadLine()) -AddressFamily IPv4
$adapter = Get-NetAdapter -InterfaceIndex $ip.InterfaceIndex
$profile = [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles() | Where-Object {
    $_.NetworkAdapter -and $_.NetworkAdapter.NetworkAdapterId -eq [guid]$adapter.InterfaceGuid
} | Select-Object -First 1
if (!$profile) { throw 'Lab Ethernet connection profile missing' }
$manager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
if ($manager.TetheringOperationalState -ne 'Off') { throw 'Hotspot is already active' }
$original = $manager.GetCurrentAccessPointConfiguration()
$cfg = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringAccessPointConfiguration]::new()
$cfg.Ssid = [Console]::ReadLine()
$cfg.Passphrase = [Console]::ReadLine()
$cfg.Band = 'TwoPointFourGigahertz'
try {
    Wait-Action ($manager.ConfigureAccessPointAsync($cfg))
    $status = Wait-Status ($manager.StartTetheringAsync())
    if ($status -ne 'Success') { throw "Hotspot startup: $status" }
    [Console]::WriteLine('Started')
    [Console]::Out.Flush()
    $null = [Console]::ReadLine()
} finally {
    try {
        if ($manager.TetheringOperationalState -ne 'Off') {
            $status = Wait-Status ($manager.StopTetheringAsync())
            if ($status -ne 'Success') { throw "Hotspot shutdown: $status" }
        }
    } finally {
        Wait-Action ($manager.ConfigureAccessPointAsync($original))
    }
}
