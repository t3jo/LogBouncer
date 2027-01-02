<#
.SYNOPSIS
  Tests that need administrator rights, on the development PC. Results: TestResults\elevated.txt
.DESCRIPTION
  Uses documentation addresses only, rules named "LogBouncer test ...", and a temporary data folder. The rules, the
  folder and the service process it starts are removed at the end, also after a failure. It doesn't install a service and
  doesn't change IIS. It makes the event log "LogBouncer-Test" for made-up events and removes it, and tries one sign-in on
  this PC with a made-up user name and a wrong password. What other event logs hold is never written down. Build first, without administrator rights:
    dotnet build LogBouncer.slnx; scripts\Build-Package.ps1
  It doesn't start when the code is newer than the package, because it would test an old version.
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot)
$package = Join-Path $root 'publish\package'
$results = Join-Path $root 'TestResults\elevated.txt'
$prefix = 'LogBouncer test'
$work = Join-Path $env:TEMP "logbouncer-elevated-$([Guid]::NewGuid().ToString('N'))"
$data = Join-Path $work 'data'
$logs = Join-Path $work 'logs\W3SVC901'
$env:LOGBOUNCER_PIPE = "logbouncer-elevated-$PID"
$script:service = $null
$script:failed = 0

New-Item -ItemType Directory (Split-Path $results) -Force | Out-Null
[IO.File]::WriteAllText($results, "Elevated tests, $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $([Environment]::OSVersion.VersionString)`r`n")
function Write-Result([string]$text) { Add-Content $results $text -Encoding UTF8; Write-Host $text }
function Assert-That([string]$what, [bool]$ok) { if (-not $ok) { $script:failed++ }; Write-Result "$(if ($ok) { 'ok    ' } else { 'FAILED' }) $what" }
function Get-TestRule { @((New-Object -ComObject HNetCfg.FwPolicy2).Rules | Where-Object { $_.Name -like "$prefix *" }) }
function Remove-TestRule { $rules = (New-Object -ComObject HNetCfg.FwPolicy2).Rules; foreach ($n in @(Get-TestRule | ForEach-Object { $_.Name })) { $rules.Remove($n) } }
function Get-Blocked { (@(Get-TestRule | ForEach-Object { $_.RemoteAddresses }) -join ',') -replace '/255\.255\.255\.255', '' }
function Invoke-Program([string]$program, [object[]]$arguments) {
    # Windows PowerShell turns a program's error output into an exception while this is 'Stop'.
    $ErrorActionPreference = 'Continue'
    $out = & $program @arguments 2>&1 | Out-String
    [pscustomobject]@{ Code = $LASTEXITCODE; Text = $out }
}
function Invoke-Cli { Invoke-Program "$package\logbouncer.exe" $args }
function Invoke-Pipe([hashtable]$request) {
    # What the app sends: a length (4 bytes) and JSON. logbouncer has no command for rule files.
    $source = Get-Content (Join-Path $root 'src\LogBouncer.Core\Control\ControlMessages.cs') -Raw
    $request.version = [int][regex]::Match($source, 'const int Version = (\d+);').Groups[1].Value
    $json = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $request -Compress))
    $pipe = New-Object IO.Pipes.NamedPipeClientStream '.', $env:LOGBOUNCER_PIPE, 'InOut', 'Asynchronous'
    try {
        $pipe.Connect(5000)
        $message = [BitConverter]::GetBytes([int]$json.Length) + $json
        $pipe.Write($message, 0, $message.Length)
        $pipe.Flush()
        $reader = New-Object IO.BinaryReader $pipe
        $length = $reader.ReadInt32()
        ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($reader.ReadBytes($length)))
    }
    finally { $pipe.Dispose() }
}
function Get-RuleFile([string]$name) { @((Invoke-Pipe @{ command = 'GetRules' }).rules.files) | Where-Object { $_.name -eq $name } }
function Find-NewerCode {
    # A file that changed after the package was built, or null. By time and not by commit, so that it also sees what isn't committed.
    $built = (@('LogBouncer.Service.exe', 'logbouncer.exe') | ForEach-Object { (Get-Item (Join-Path $package $_)).LastWriteTimeUtc } | Sort-Object)[0]
    $files = @(Get-ChildItem (Join-Path $root 'src'), (Join-Path $root 'rules') -Recurse -File | Where-Object { $_.FullName -notmatch '\\(bin|obj)\\' })
    $files += Get-Item (Join-Path $root 'Directory.Build.props'), (Join-Path $root 'scripts\Remove-AllBans.ps1')
    $files | Where-Object { $_.LastWriteTimeUtc -gt $built } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
}
function Wait-Until([scriptblock]$condition, [int]$seconds = 40) {
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) { if (& $condition) { return $true }; Start-Sleep -Milliseconds 500 }
    return $false
}
function Start-TestService {
    $script:service = Start-Process "$package\LogBouncer.Service.exe" -PassThru -WindowStyle Hidden `
        -ArgumentList '--console', '--data', "`"$data`"", '--prefix', "`"$prefix`"", '--pipe', $env:LOGBOUNCER_PIPE `
        -RedirectStandardOutput (Join-Path $work "service-$(Get-Random).txt")
    Wait-Until { (Invoke-Cli status).Code -eq 0 }
}
function Stop-TestService { if ($script:service -and -not $script:service.HasExited) { $script:service.Kill(); $script:service.WaitForExit() } }
function Add-Request([string]$ip, [string]$uri) {
    $now = [DateTime]::UtcNow
    $file = Join-Path $logs "u_ex$($now.ToString('yyMMdd')).log"
    if (-not (Test-Path $file)) { [IO.File]::WriteAllText($file, "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken`r`n") }
    [IO.File]::AppendAllText($file, "$($now.ToString('yyyy-MM-dd HH:mm:ss')) 10.0.0.5 GET $uri - 443 - $ip test - 404 0 2 1`r`n")
}

# Written to the results as well, or those of an earlier run could be taken for these.
$reason = if (-not (Test-Path "$package\LogBouncer.Service.exe") -or -not (Test-Path "$package\logbouncer.exe")) { 'there is no package' }
    elseif ($newer = Find-NewerCode) { "the package is older than $($newer.FullName.Substring($root.Length + 1))" }
if ($reason) {
    Write-Result "NOT RUN: $reason. Build first, without administrator rights: dotnet build LogBouncer.slnx; scripts\Build-Package.ps1"
    exit 1
}

try {
    Remove-TestRule
    Write-Result "`r`n== Firewall =="
    $env:LOGBOUNCER_FIREWALL = '1'
    $env:LOGBOUNCER_EVENTLOG = '1'
    $env:LOGBOUNCER_RESULTS = $results
    $tests = Invoke-Program 'dotnet' @('test', (Join-Path $root 'tests\LogBouncer.Windows.Tests'), '--no-build', '--nologo')
    Assert-That 'Windows tests, with firewall changes and an event log of their own' ($tests.Code -eq 0)
    if ($tests.Code -ne 0) { Write-Result $tests.Text }
    Assert-That 'The tests left no rules behind' (@(Get-TestRule).Count -eq 0)
    Assert-That 'The tests left no event log behind' (-not [Diagnostics.EventLog]::Exists('LogBouncer-Test'))

    Write-Result "`r`n== Service on synthetic logs =="
    New-Item -ItemType Directory $logs -Force | Out-Null
    & "$package\LogBouncer.Service.exe" --console --prepare --data $data
    Assert-That 'The data folder was made' ($LASTEXITCODE -eq 0)
    $access = @((Get-Acl $data).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
    Assert-That 'Only administrators and SYSTEM may enter it' (($access -join ' ') -eq 'S-1-5-18 S-1-5-32-544')
    $folder = (Split-Path $logs) -replace '\\', '\\'
    [IO.File]::WriteAllText((Join-Path $data 'settings.json'), "{ ""logFolders"": [ ""$folder"" ], ""enforce"": [ ""nemesiis-strong"" ] }")
    Assert-That 'The service starts and answers logbouncer' (Start-TestService)
    Add-Request '203.0.113.7' '/a/WinSxS'
    Add-Request '203.0.113.8' '/index.html'
    Add-Request '10.1.2.3' '/a/WinSxS'
    Assert-That 'An attacker is blocked in the firewall' (Wait-Until { (Get-Blocked) -eq '203.0.113.7' })
    Assert-That 'logbouncer bans shows it' ((Invoke-Cli bans).Text -match '203\.0\.113\.7.*nemesiis-strong')
    $unban = Invoke-Cli unban 203.0.113.7
    Assert-That 'logbouncer unban removes the firewall rule' ($unban.Code -eq 0 -and @(Get-TestRule).Count -eq 0)
    Start-Sleep -Seconds 12
    Assert-That 'The old request does not ban it again' (@(Get-TestRule).Count -eq 0)
    Assert-That 'A ban by hand is in the firewall' ((Invoke-Cli ban 203.0.113.20 --for 1h --note test).Code -eq 0 -and (Get-Blocked) -eq '203.0.113.20')
    Assert-That 'It can be lifted' ((Invoke-Cli unban 203.0.113.20).Code -eq 0 -and @(Get-TestRule).Count -eq 0)
    $own = Invoke-Cli ban 10.1.2.3
    Assert-That 'A protected address is refused' ($own.Code -eq 1 -and $own.Text -match 'never-ban list' -and @(Get-TestRule).Count -eq 0)
    Assert-That 'logbouncer caller describes one address' ((Invoke-Cli caller (Split-Path $logs) 203.0.113.8).Text -match '/index\.html')
    $rule = '{ "version": 1, "rules": [ { "id": "elevated-trap", "mode": "enforce", /* mine */ "match": { "field": "uri", "equals": "/elevated-trap" }, "trigger": { "count": 1, "window": "5m" } } ] }'
    $saved = Invoke-Pipe @{ command = 'SaveRuleFile'; fileName = 'elevated.json'; fileText = $rule }
    Assert-That 'A rule file can be saved, and its rule only observes' ($saved.message.code -eq 'Done_RuleFileSavedObserving' -and $saved.message.args[1] -eq 'elevated-trap')
    $onDisk = Join-Path $data 'rules\elevated.json'
    Assert-That 'The file says so, and its comment is still there' ((Test-Path $onDisk) -and (Get-Content $onDisk -Raw) -eq $rule.Replace('"enforce"', '"observe"'))
    Add-Request '203.0.113.21' '/elevated-trap'
    Assert-That 'The new rule sees the request' (Wait-Until { (Invoke-Cli bans --observed).Text -match '203\.0\.113\.21.*elevated-trap' })
    Assert-That 'It blocks nobody' (@(Get-TestRule).Count -eq 0)
    $wrong = Invoke-Pipe @{ command = 'SaveRuleFile'; fileName = 'elevated.json'; fileText = '{ oops'; revision = (Get-RuleFile 'elevated.json').revision }
    Assert-That 'A file with an error is refused' ($wrong.error.code -eq 'Error_RuleFileInvalid' -and (Get-Content $onDisk -Raw) -match 'elevated-trap')
    $deleted = Invoke-Pipe @{ command = 'DeleteRuleFile'; fileName = 'elevated.json'; revision = (Get-RuleFile 'elevated.json').revision }
    Assert-That 'The file can be deleted' ($deleted.message.code -eq 'Done_RuleFileDeleted' -and -not (Test-Path $onDisk))
    Assert-That 'The rule that bans still does' ((Invoke-Cli status).Text -match 'nemesiis-strong')
    Add-Request '203.0.113.9' '/a/WinSxS'
    Assert-That 'The next attacker is blocked' (Wait-Until { (Get-Blocked) -eq '203.0.113.9' })
    Stop-TestService
    Assert-That 'Bans stay while the service is off' ((Get-Blocked) -eq '203.0.113.9')
    Assert-That 'It starts again after a crash' (Start-TestService)
    Assert-That 'The ban is still known' ((Invoke-Cli bans).Text -match '203\.0\.113\.9')
    Stop-TestService

    Write-Result "`r`n== Remove-AllBans.ps1 =="
    if (Get-Service LogBouncer -ErrorAction SilentlyContinue) { Write-Result 'skipped: LogBouncer is installed here, and the script would stop it' }
    else {
        & "$package\Remove-AllBans.ps1" -Prefix $prefix -DataFolder $data | Out-Null
        Assert-That 'It removes the rules without the service' (@(Get-TestRule).Count -eq 0)
        Assert-That 'The service starts afterwards' (Start-TestService)
        Assert-That 'It is paused and has no bans' ((Wait-Until { (Invoke-Cli status).Text -match 'Paused since' }) -and (Invoke-Cli bans).Text -match 'Nobody is banned' -and @(Get-TestRule).Count -eq 0)
        Assert-That 'logbouncer resume works' ((Invoke-Cli resume).Code -eq 0)
        Stop-TestService
    }

    Write-Result "`r`n== Local IIS =="
    Remove-Item $data -Recurse -Force
    Assert-That 'The service starts with the real IIS configuration' (Start-TestService)
    Assert-That 'It found a site' (Wait-Until { (Invoke-Cli status).Text -match 'W3SVC\d+' })
    if (Test-Path "$env:windir\System32\inetsrv\loghttp.dll") {
        try { Invoke-WebRequest 'http://localhost/logbouncer-test/WinSxS' -UseBasicParsing -TimeoutSec 20 | Out-Null } catch { Write-Result "       (the probe was answered with: $($_.Exception.Message))" }
        & netsh.exe http flush logbuffer | Out-Null
        # Only whether it is there is written down, not what else the local log holds.
        Assert-That 'The probe is seen, and protected as the server itself' (Wait-Until { (Invoke-Cli status).Text -match "nemesiis-strong\s+the server's own address" } 90)
        # How IIS logs these isn't documented, and a rule only sees what is logged. The addresses don't exist, so they do nothing.
        # Sent as they are: Invoke-WebRequest would tidy up the address first.
        foreach ($probe in @('iis-path-bypass', '/logbouncer-test/(X(A))/x.ashx/..?\..\x'), @('iis2bleed', '/logbouncer-test/WEB~1.CON'),
                @('iis2bleed-files', '/logbouncer-test/WEBCON~1.BAK'), @('nemesiis-probe', '/logbouncer-test/__nm_00000000_00000000.aspz'),
                @('nemesiis-variants', '/logbouncer-test/%E2%80%9Cx%E2%80%A8y'), @('scan-webshells-new', '/logbouncer-test/w00000000.aspx')) {
            $client = New-Object Net.Sockets.TcpClient 'localhost', 80
            try {
                $client.ReceiveTimeout = 20000
                $bytes = [Text.Encoding]::ASCII.GetBytes("GET $($probe[1]) HTTP/1.1`r`nHost: localhost`r`nConnection: close`r`n`r`n")
                $client.GetStream().Write($bytes, 0, $bytes.Length)
                Write-Result "       (the probe for $($probe[0]) was answered with: $((New-Object IO.StreamReader $client.GetStream()).ReadLine()))"
            }
            catch { Write-Result "       (the probe for $($probe[0]) failed: $($_.Exception.Message))" }
            finally { $client.Dispose() }
            & netsh.exe http flush logbuffer | Out-Null
            Assert-That "The rule $($probe[0]) sees its request as IIS logs it" (Wait-Until { (Invoke-Cli status).Text -match "$($probe[0])\s+the server's own address" } 90)
        }
    }
    else {
        Assert-That 'The service warns that IIS writes no logs' (Wait-Until { (Invoke-Cli status).Text -match 'HTTP Logging' })
        Write-Result 'skipped: the probe. "HTTP Logging" of IIS is not installed on this PC'
    }
    Write-Result "`r`n== Windows Event Log =="
    $rule = '{ "version": 1, "rules": [ { "id": "elevated-logon", "source": "windows-logon", "match": { "field": "event", "equals": 4625 }, "trigger": { "count": 1, "window": "5m" } } ] }'
    Assert-That 'A rule for failed logons can be saved' ((Invoke-Pipe @{ command = 'SaveRuleFile'; fileName = 'logon.json'; fileText = $rule }).message.code -eq 'Done_RuleFileSaved')
    $before = (Get-Date).AddSeconds(-1)
    Invoke-Program 'net.exe' @('use', '\\127.0.0.1\IPC$', '/user:logbouncer-nobody', 'logbouncer-wrong') | Out-Null
    # Only how many there are. Windows writes them only when it audits failed logons, and this script doesn't change that.
    $isAudited = Wait-Until { @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $before } -ErrorAction SilentlyContinue).Count -gt 0 } 10
    if ($isAudited) { Assert-That 'A failed logon is seen, and protected because it is local' (Wait-Until { (Invoke-Cli status).Text -match "elevated-logon\s+(never-ban list|the server's own address)" }) }
    else { Write-Result 'skipped: the failed logon. Windows wrote no event 4625, so failed logons are not audited on this PC' }
    $status = (Invoke-Pipe @{ command = 'Status' }).status
    Assert-That 'All event logs can be read' (@($status.eventSources).Count -eq 5 -and @($status.eventSources | Where-Object { $_.error }).Count -eq 0)
    Assert-That 'No user name is shown' ((ConvertTo-Json $status -Depth 6) -notmatch 'logbouncer-nobody' -and (Invoke-Cli bans --observed).Text -notmatch 'logbouncer-nobody')
    $events = Invoke-Cli events --since 1h
    Assert-That 'logbouncer events works, without addresses and names' ($events.Code -eq 0 -and $events.Text -match 'windows-logon' -and $events.Text -match 'Accounts added to Administrators +\d' -and $events.Text -notmatch '\d+\.\d+\.\d+\.\d+|logbouncer-nobody')
    Assert-That 'Nobody was blocked' (@(Get-TestRule).Count -eq 0)
}
catch {
    $script:failed++
    Write-Result "FAILED $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
}
finally {
    Stop-TestService
    Remove-TestRule
    if ([Diagnostics.EventLog]::Exists('LogBouncer-Test')) { [Diagnostics.EventLog]::Delete('LogBouncer-Test') }
    if ($script:failed -gt 0) {
        foreach ($log in Get-ChildItem $work -Filter 'service-*.txt' -ErrorAction SilentlyContinue) { Write-Result "`r`n-- $($log.Name)"; Write-Result (Get-Content $log.FullName -Raw) }
    }
    if (Test-Path $work) { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Result "`r`nRules left: $(@(Get-TestRule).Count). Failures: $script:failed"
}
