<#
.SYNOPSIS
  Emergency: lifts all bans of LogBouncer, also when its service is broken. Run it in an elevated PowerShell.
.DESCRIPTION
  Stops the service and removes its firewall rules. At its next start the service lifts all bans in its database and stays
  paused, so a lockout can't come back by itself. "logbouncer resume" turns bans on again.
.PARAMETER Prefix
  For tests only.
.PARAMETER DataFolder
  For tests only.
#>
#Requires -RunAsAdministrator
param(
    [string]$Prefix = 'LogBouncer ban',
    [string]$DataFolder = (Join-Path $env:ProgramData 'LogBouncer')
)
$ErrorActionPreference = 'Stop'
$name = 'LogBouncer'

# The marker comes first: a service that can't be stopped sees it and lifts the bans itself.
if (Test-Path $DataFolder) {
    try { [IO.File]::WriteAllText((Join-Path $DataFolder 'remove-all-bans'), '') }
    catch { Write-Warning "The service can't be told to forget its bans: $($_.Exception.Message)" }
}

if (Get-Service $name -ErrorAction SilentlyContinue) {
    try {
        & sc.exe stop $name | Out-Null # doesn't wait, unlike Stop-Service
        (Get-Service $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        Write-Host 'The service was stopped.'
    }
    catch { Write-Warning "The service could not be stopped: $($_.Exception.Message)" }
}

$rules = (New-Object -ComObject HNetCfg.FwPolicy2).Rules
$names = @($rules | Where-Object { $_.Name -like "$Prefix *" } | ForEach-Object { $_.Name })
foreach ($rule in $names) { $rules.Remove($rule) }
$left = @($rules | Where-Object { $_.Name -like "$Prefix *" }).Count
Write-Host "Firewall rules removed: $($names.Count)"
if ($left -gt 0) { throw "$left rules are still there. Remove them in Windows Defender Firewall with Advanced Security, Inbound Rules." }

Write-Host 'All bans are lifted. Next steps:'
Write-Host "  1. Put your address in ""neverBan"" in $(Join-Path $DataFolder 'settings.json')"
Write-Host "  2. Start-Service $name (it starts paused)"
Write-Host '  3. logbouncer resume'
