<#
.SYNOPSIS
  Installs or updates LogBouncer. Run it in an elevated PowerShell, from the extracted package.
.DESCRIPTION
  All rules only observe after the installation: nobody is banned until you let rules ban, in the app or in "enforce" in
  C:\ProgramData\LogBouncer\settings.json. An update keeps settings, bans and history.
.PARAMETER NeverBan
  Addresses, CIDR ranges or DNS names that must never be banned, such as your office. Without it you are asked.
#>
#Requires -RunAsAdministrator
param([string[]]$NeverBan)
$ErrorActionPreference = 'Stop'
$name = 'LogBouncer'
$program = Join-Path $env:ProgramFiles 'LogBouncer'
$data = Join-Path $env:ProgramData 'LogBouncer'
$settings = Join-Path $data 'settings.json'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'LogBouncer.lnk'
$files = 'LogBouncer.Service.exe', 'LogBouncer.App.exe', 'logbouncer.exe', 'e_sqlite3.dll', 'LICENSE.txt', 'THIRD-PARTY-NOTICES.txt', 'Uninstall.ps1', 'Remove-AllBans.ps1', 'Test-OpenConnection.ps1', 'README.md'

function Get-AdminAddress {
    # Where a successful Remote Desktop logon came from that is still connected.
    try {
        $port = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
        $connected = @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections() |
            Where-Object { $_.LocalEndPoint.Port -eq $port -and $_.State -eq 'Established' } |
            ForEach-Object { $a = $_.RemoteEndPoint.Address; if ($a.IsIPv4MappedToIPv6) { $a = $a.MapToIPv4() }; "$a" })
        if ($connected.Count -eq 0) { return }
        Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = 21, 25; StartTime = (Get-Date).AddDays(-7) } |
            ForEach-Object { ([xml]$_.ToXml()).Event.UserData.EventXML.Address } | Where-Object { $connected -contains $_ } | Select-Object -Unique
    }
    catch { }
}

function Test-Address([string]$text) {
    # A DNS name. Its last part is never a number, so a mistyped address isn't taken for one.
    if ($text -match '^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+(?=[a-z0-9-]*[a-z-])[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$') { return $true }
    $address = $null
    $parts = $text.Split('/')
    if ($parts.Count -gt 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref]$address)) { return $false }
    if ($address.AddressFamily -eq 'InterNetwork' -and $parts[0].Split('.').Count -ne 4) { return $false }
    $bits = if ($address.AddressFamily -eq 'InterNetwork') { 32 } else { 128 }
    return $parts.Count -eq 1 -or ($parts[1] -match '^\d{1,3}$' -and [int]$parts[1] -le $bits)
}

function Test-CanAnswer {
    # PowerShell ISE passes no keys to a program that it started, so a question there would wait forever. It takes over the
    # output and the errors, and leaves the input looking normal. A script that runs in ISE itself can ask.
    $Host.Name -ne 'ConsoleHost' -or -not ([Console]::IsInputRedirected -or ([Console]::IsOutputRedirected -and [Console]::IsErrorRedirected))
}

function Get-OpenApp { @(Get-Process 'LogBouncer.App' -IncludeUserName -ErrorAction SilentlyContinue) }

# 1. Is the package complete and undamaged?
Write-Host 'Checking the files...'
foreach ($line in Get-Content (Join-Path $PSScriptRoot 'checksums.txt')) {
    $hash, $file = $line -split '  ', 2
    $path = Join-Path $PSScriptRoot $file
    if (-not (Test-Path $path)) { throw "$file is missing. Extract the whole zip." }
    if ((Get-FileHash $path -Algorithm SHA256).Hash -ne $hash) { throw "$file is damaged. Copy the zip again and extract it here." }
}

if (-not (Test-Path $settings)) {
    Write-Host ''
    Write-Host 'Free for personal, non-commercial use, and for organizations on one server. For every further server an organization needs a license.'
    Write-Host "By installing you accept the license: $(Join-Path $PSScriptRoot 'LICENSE.txt')"
    Write-Host ''
}

# 2. Which addresses must never be banned? Asked before anything is changed.
$isNew = -not (Test-Path $settings)
if ($isNew -and $null -eq $NeverBan) {
    if (-not (Test-CanAnswer)) {
        throw 'This window can''t take your answer, as in PowerShell ISE. Nothing was changed. Run Install.ps1 in a normal PowerShell window, or give the addresses that must never be banned: -NeverBan "203.0.113.7,office.example.com"'
    }
    $mine = @(Get-AdminAddress)
    Write-Host 'Addresses that must never be banned, such as your office, payment provider and kiosks.'
    Write-Host 'Private networks, this server itself and connected Remote Desktop administrators are protected anyway.'
    if ($mine.Count -gt 0) { Write-Host "You are connected from: $($mine -join ', ')" -ForegroundColor Yellow }
    $answer = Read-Host "Addresses, ranges or DNS names, separated by commas$(if ($mine.Count -gt 0) { " (Enter for $($mine -join ', '))" })"
    $NeverBan = if ($answer.Trim()) { $answer.Split(',') } else { $mine }
}
# With "powershell -File", a list arrives as one text.
$NeverBan = @($NeverBan | Where-Object { $_ } | ForEach-Object { $_.Split(',') } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($address in $NeverBan) { if (-not (Test-Address $address)) { throw "Not an address, CIDR range or full DNS name: $address" } }

# 3. Program files
# An open app keeps its file locked. Asked before the service stops, and also for the app of another signed-in administrator.
if ($open = Get-OpenApp) {
    Write-Host "The app is open: $(($open | ForEach-Object { $_.UserName } | Select-Object -Unique) -join ', ')" -ForegroundColor Yellow
    Write-Host 'Close it. The installation then goes on by itself.' -ForegroundColor Yellow
    while (Get-OpenApp) { Start-Sleep -Seconds 1 }
}
Write-Host "Copying to $program..."
$service = Get-Service $name -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') {
    Stop-Service $name
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
}
New-Item -ItemType Directory $program -Force | Out-Null
foreach ($file in $files) {
    Copy-Item (Join-Path $PSScriptRoot $file) $program -Force
    Unblock-File (Join-Path $program $file)
}
Copy-Item (Join-Path $PSScriptRoot 'licenses') $program -Recurse -Force
Get-ChildItem (Join-Path $program 'licenses') | Unblock-File
$exe = Join-Path $program 'LogBouncer.Service.exe'

# 4. Data folder, for administrators only
Write-Host "Preparing $data..."
& $exe --prepare
if ($LASTEXITCODE -ne 0) { throw "The folder $data could not be made. See the message above." }
if ($isNew) {
    $list = ($NeverBan | ForEach-Object { "`"$_`"" }) -join ', '
    [IO.File]::WriteAllText($settings, @"
{
  // Never banned: addresses, ranges and DNS names, such as "203.0.113.7", "203.0.113.0/24" or "office.example.com".
  "neverBan": [ $list ],

  // Rules that ban. All others only observe. "logbouncer rules list" shows their names, "logbouncer bans --observed" what they would do.
  "enforce": [ ]
}
"@)
}
elseif ($NeverBan.Count -gt 0) { Write-Warning "$settings exists and was kept. Add your addresses to it yourself." }

# 5. Service
Write-Host 'Starting the service...'
if (-not [Diagnostics.EventLog]::SourceExists($name)) { New-EventLog -LogName Application -Source $name }
if (-not $service) {
    New-Service -Name $name -DisplayName 'LogBouncer' -BinaryPathName "`"$exe`"" -StartupType Automatic `
        -Description 'Reads the IIS logs and bans attackers in Windows Firewall.' | Out-Null
}
# After a crash: again after 5 seconds, 1 minute, and then every 5 minutes.
& sc.exe failure $name reset= 86400 actions= restart/5000/restart/60000/restart/300000 | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning 'The automatic restart after a crash could not be set.' }
Start-Service $name

# 6. The app in the Start menu
$link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
$link.TargetPath = Join-Path $program 'LogBouncer.App.exe'
$link.WorkingDirectory = $program
$link.Description = 'See and manage who is banned'
$link.Save()

Write-Host ''
Write-Host 'Asking the service how it is. The first time it reads all of today''s log, so this can take 2 minutes.'
Start-Sleep -Seconds 5
& (Join-Path $program 'logbouncer.exe') status
Write-Host ''
Write-Host "Installed in $program. Open LogBouncer from the Start menu. Settings: $settings"
Write-Host "Locked out? Run Remove-AllBans.ps1 from $program at the console."
