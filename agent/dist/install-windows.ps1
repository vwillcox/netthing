# Installs netthing as a Windows scheduled task that starts at boot (as SYSTEM).
# Run from an elevated PowerShell in the folder containing netthing.exe:
#   powershell -ExecutionPolicy Bypass -File install-windows.ps1
$ErrorActionPreference = 'Stop'

$dir = Join-Path $env:ProgramFiles 'netthing'
$data = Join-Path $env:ProgramData 'netthing'
New-Item -ItemType Directory -Force -Path $dir, $data | Out-Null
Copy-Item -Force (Join-Path $PSScriptRoot 'netthing.exe') $dir
$exe = Join-Path $dir 'netthing.exe'

# The data folder holds the API token, and ProgramData is readable by every local user. Limit it to
# SYSTEM and Administrators, given as SIDs because the names differ between Windows languages.
# Ownership and reset come first, so nothing set on an existing folder survives.
$system = '*S-1-5-18'
$admins = '*S-1-5-32-544'
foreach ($acl in @(
        @('/setowner', $admins, '/T', '/Q'),
        @('/reset', '/T', '/Q'),
        @('/inheritance:r', '/grant:r', "${system}:(OI)(CI)F", "${admins}:(OI)(CI)F", '/Q'))) {
    & icacls.exe $data @acl | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to $data (icacls exit code $LASTEXITCODE)" }
}

# Allow the web UI / mobile app to reach the agent on private networks only.
if (-not (Get-NetFirewallRule -DisplayName 'netthing agent' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName 'netthing agent' -Direction Inbound -Program $exe `
        -Action Allow -Profile Private | Out-Null
}

$action = New-ScheduledTaskAction -Execute $exe -Argument "--data-dir `"$data`" serve"
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName 'netthing' -Action $action -Trigger $trigger -Settings $settings `
    -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName 'netthing'
Start-Sleep -Seconds 3  # let the agent create its config/token first

Write-Host "netthing installed and started. Pair the mobile app with:"
& $exe --data-dir $data pair
