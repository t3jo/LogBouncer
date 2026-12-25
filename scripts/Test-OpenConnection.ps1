<#
.SYNOPSIS
  Shows whether a new firewall rule also cuts connections that are already open. Run it in an elevated PowerShell on the server.
.DESCRIPTION
  Start a long download from the server on another computer, then run this with that computer's address. The address is
  blocked for 2 minutes and then released. Don't use the address you administer the server from.
#>
#Requires -RunAsAdministrator
param([Parameter(Mandatory)][string]$Address, [int]$Seconds = 120)
$ErrorActionPreference = 'Stop'
$ip = $null
if (-not [Net.IPAddress]::TryParse($Address, [ref]$ip) -or $Address -ne "$ip") { throw "Not a single IP address: $Address" }
if ($Seconds -lt 10 -or $Seconds -gt 600) { throw 'Seconds must be 10 to 600.' }

function Get-Connection {
    @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections() | Where-Object {
        $a = $_.RemoteEndPoint.Address; if ($a.IsIPv4MappedToIPv6) { $a = $a.MapToIPv4() }
        $a.Equals($ip) -and $_.State -eq 'Established' })
}

$rdp = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
$open = Get-Connection
if ($open | Where-Object { $_.LocalEndPoint.Port -eq $rdp }) { throw 'That address has a Remote Desktop connection to this server. Use another computer.' }
if ($open.Count -eq 0) { throw "There is no open connection from $Address. Start the download first." }

$name = 'LogBouncer connection test'
$policy = New-Object -ComObject HNetCfg.FwPolicy2
$rule = New-Object -ComObject HNetCfg.FWRule
$rule.Name = $name
$rule.Direction = 1; $rule.Action = 0; $rule.Protocol = 256; $rule.Profiles = 0x7FFFFFFF
$rule.RemoteAddresses = "$ip"
$rule.Enabled = $true
Write-Host "Open connections from ${Address}: $($open.Count). Blocking it for $Seconds seconds. Watch the download."
$end = (Get-Date).AddSeconds($Seconds)
try {
    $policy.Rules.Add($rule)
    while ((Get-Date) -lt $end) {
        Start-Sleep -Seconds 5
        Write-Host "$(Get-Date -Format HH:mm:ss)  open connections: $((Get-Connection).Count)"
    }
}
finally {
    $policy.Rules.Remove($name)
    Write-Host 'The address is released.'
}
Write-Host 'Did the download stop right after the block, or go on? A stalled connection can stay "open" here for a while.'
