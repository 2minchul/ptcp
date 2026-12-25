# Run the ptcp connect in the background from boot, with no window.
# Run as administrator after "ptcp init". Remove with -Uninstall.
param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$home_ = Join-Path $env:USERPROFILE '.ptcp'
$exe = Join-Path $home_ 'ptcp.exe'
$log = Join-Path $home_ 'connect.log'

if (Get-ScheduledTask -TaskName ptcp-connect -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName ptcp-connect
    Unregister-ScheduledTask -TaskName ptcp-connect -Confirm:$false
    Get-Process ptcp -ErrorAction SilentlyContinue | Where-Object Path -eq $exe | Stop-Process -Force
    Start-Sleep 1
}
if ($Uninstall) { Write-Output 'removed'; return }

if (-not (Test-Path (Join-Path $home_ 'config.json'))) { throw 'run "ptcp init" first' }
Copy-Item (Join-Path $PSScriptRoot '..\dist\ptcp.exe') $exe -Force
$action = New-ScheduledTaskAction -Execute cmd.exe -Argument "/c `"`"$exe`" connect 2>> `"$log`"`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$who = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType S4U
$set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName ptcp-connect -Action $action -Trigger $trigger -Principal $who -Settings $set | Out-Null
Start-ScheduledTask -TaskName ptcp-connect
Start-Sleep 3
Get-Content $log -Tail 5
