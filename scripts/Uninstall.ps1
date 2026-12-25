<#
.SYNOPSIS
  Removes LogBouncer and its firewall rules. Run it in an elevated PowerShell.
.PARAMETER RemoveData
  Also deletes settings, bans, history and logs in C:\ProgramData\LogBouncer.
#>
#Requires -RunAsAdministrator
param([switch]$RemoveData)
$ErrorActionPreference = 'Stop'
$name = 'LogBouncer'
$program = Join-Path $env:ProgramFiles 'LogBouncer'
$data = Join-Path $env:ProgramData 'LogBouncer'

if (Get-Process 'LogBouncer.App' -ErrorAction SilentlyContinue) { throw 'The app LogBouncer is open. Close it, then run this again.' }

$service = Get-Service $name -ErrorAction SilentlyContinue
if ($service) {
    if ($service.Status -ne 'Stopped') {
        Stop-Service $name
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
    }
    & sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'The service could not be removed.' }
}

$rules = (New-Object -ComObject HNetCfg.FwPolicy2).Rules
$names = @($rules | Where-Object { $_.Name -like 'LogBouncer ban *' } | ForEach-Object { $_.Name })
foreach ($rule in $names) { $rules.Remove($rule) }
Write-Host "Firewall rules removed: $($names.Count)"

if ([Diagnostics.EventLog]::SourceExists($name)) { Remove-EventLog -Source $name }
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'LogBouncer.lnk'
if (Test-Path $shortcut) { Remove-Item $shortcut -Force }
if (Test-Path $program) { Remove-Item $program -Recurse -Force }
if ($RemoveData) { if (Test-Path $data) { Remove-Item $data -Recurse -Force } }
elseif (Test-Path $data) { Write-Host "Settings and history are still in $data" }
Write-Host 'LogBouncer was removed.'
