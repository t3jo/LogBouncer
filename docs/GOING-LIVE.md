# Going live with LogBouncer

For the administrator of a server. The steps are in the order in which they are done. Each one says what to do, when to go on, and how to go back.

A wrong ban costs more than a late one: an attacker who gets one more day of tries is a nuisance, a payment provider who can't reach the shop is lost money. So nothing bans before you saw whom it would hit.

**Commands** run in PowerShell with "Run as administrator", from the program folder:
```powershell
cd 'C:\Program Files\LogBouncer'
.\logbouncer status
```

| Step | Takes | At the end |
|---|---|---|
| 1. Before the installation | a day | The server is up to date, and you have a way in without the network |
| 2. Install or update | 10 minutes | The service reads the logs, and nothing new bans |
| 3. Safeguards | 1 hour | You were locked out once, on purpose, and got back in |
| 4. Observe | 1 to 2 weeks | You know whom the rules find |
| 5. Let rules ban | about 2 to 3 weeks | Group after group bans |

## 1. Before the installation
**Do**
- Install all Windows updates and restart. LogBouncer reads a log entry after the request ran, so it can't stop an attack that needs one request
- If the server was open to the internet before the December 2026 updates for ASP.NET and IIS, follow Microsoft's guidance for them, new machine keys included. Whoever has the old ones can go on using them on a patched server
- Take over nothing unchecked from a server that may have been broken into
- Find your way in without the network: the hypervisor, the provider's console, or a keyboard. **Try it now.** Remote Desktop and other remote tools don't count: a wrong ban or a mistake in the firewall can cut them off
- Close Remote Desktop, file sharing and SQL Server to the internet, or open them for known addresses only. That helps more than any rule
- Stop other programs that ban, such as the original EvlWatcher. They ban first, so you would never see whether our limits fit. Then look in Windows Defender Firewall, Inbound Rules, for block rules they left behind

**Go on when** the console works and no other program bans.

**From here until the sign-in rules ban (step 5), nothing stops password guessing.** Keep that time short, and use long passwords and account lockout.

## 2. Install or update
### On a new server
**Do**
1. Compare the zip's SHA-256 with the one on the release page: `(Get-FileHash .\LogBouncer-<version>.zip).Hash`. The programs aren't signed yet, so Windows warns about a downloaded file, and this is how you know that it is the original
2. `C:\ProgramData\LogBouncer` must not exist. `Install.ps1` keeps settings that it finds there: it then doesn't ask for the never-ban list, and rules listed in `enforce` ban at once
3. Extract the zip and run `powershell -ExecutionPolicy Bypass -File .\Install.ps1` in a normal PowerShell window. Started from PowerShell ISE it can't ask, and says so
4. Enter the addresses that must never be banned. More can follow in step 3

### Over an older version
**Do**
1. Keep the zip of the version that runs now. It is the way back
2. Run the new `Install.ps1`. Settings, bans and history stay, and rules that ban go on banning
3. If a rule changed, its list "What it found" starts again. The release notes name these rules. See section 6

**Go on when**
- `.\logbouncer status` shows the new version and "All is well.", or only problems that you can explain
- it lists every web site, with a last request from the last minutes
- on the Overview, "Event logs" shows the logs you expect. Type one wrong password over Remote Desktop: "Windows logons" must count it. If not, Windows doesn't record failed sign-ins, and the sign-in rules are blind
- "Rules that ban" lists only what you expect. On a new server: none

**Go back:** `Uninstall.ps1` removes the service and its firewall rules and keeps the settings. After an update: see "Back to an older version" in section 6.

## 3. Safeguards, before any rule bans
### Whom nobody may ban
Protected without an entry: private networks, the server's own addresses, its gateway and DNS servers, and administrators connected by Remote Desktop.

**The last one has gaps, so put your own address on the list as well:**
- It works only after the sign-in. **Wrong passwords before that count,** and enough of them ban you
- It ends with the connection. Signing in at the console with the same account ends it too
- Remote tools other than Remote Desktop are never recognised

**Do**
1. Page "Never-ban list", tab "Busy callers": search the logs of a normal week. "Who is this?" shows what an address does
2. Add offices, payment providers (their callbacks above all), partners, kiosks, monitoring, and everybody who administers the server. Ask payment providers for their list of addresses: they have several, and some are used only when another one fails
3. If an address changes, add a DNS name. Whoever controls the name decides who is never banned
   - **After a move, the old address stays protected and the new one isn't,** for the lifetime (TTL) of the DNS entry plus up to 5 minutes. So give the entry a short one, such as 5 minutes
   - "Look up names again" on the same page doesn't wait: it clears the DNS cache of Windows. If the old address still comes back, your DNS server hasn't heard of the move yet
4. Keep this list with your server documentation, not in a public place

### Does a ban work?
**Do,** with a phone on mobile data (not in your Wi-Fi):
1. Find the phone's public address with a "what is my IP" page
2. Open a page of the server on the phone. Then `.\logbouncer ban <address> --for 10m`
3. Load the page again: it must not answer
4. `.\logbouncer unban <address>`: it must answer again

**If another security product filters** instead of Windows Firewall, first run `.\Test-OpenConnection.ps1 -Address <address>` and try a new connection while the address is blocked. When that works, tick "Another firewall applies the rules of Windows Firewall" on the page Settings. Repeat the test after every larger update of that product.

### Were you locked out once?
**Do this once, before you need it:**
1. At the console: `& 'C:\Program Files\LogBouncer\Remove-AllBans.ps1'`. If Windows refuses to run scripts: `powershell -ExecutionPolicy Bypass -File 'C:\Program Files\LogBouncer\Remove-AllBans.ps1'`
2. It stops the service and lifts all bans
3. `Start-Service LogBouncer`. The service is paused now, so that a lockout can't come back by itself. `.\logbouncer status` says so
4. `.\logbouncer resume`

**Go on when** the phone was banned and released, and you ran `Remove-AllBans.ps1` at the console.

## 4. Observe for 1 to 2 weeks
All rules only observe. The time needs a weekend and at least one rush, such as the start of a sale: floods and many sign-ins from one address look different then.

**Every day, 10 minutes:**
1. **Overview:** is all well? Is the last request of each site from today? "Stopped by a safeguard" shows protected addresses that reached a limit. Is that somebody whose program needs a repair?
2. **Observed,** last 24 hours: do you know anybody?
3. **Rules, "What it found":** the rules of the group that comes next. Look at every address with the note "Shared by many"; they come first

**What does a normal visitor look like?** Copy the address and let the logs tell:
```powershell
.\logbouncer caller C:\inetpub\logs\LogFiles 203.0.113.7 --since 2d
```

| | Visitor, customer, partner | Attacker |
|---|---|---|
| Pages | Your own pages, with images and scripts | Names that no site of yours has: `.env`, `wp-login.php`, `..` |
| Answers | Mostly 200 and 304 | Mostly 404, 403 or 500 |
| Sites | One or two | All of them, with the same list of names |
| Time | Minutes, or all day like a machine | A burst, then never again, or slowly for days |
| What set off the rule | One request among many normal ones | Everything it sends |

For failed sign-ins the web log says nothing. There, one address that fails all day with a few tries an hour is often a program or a phone with an old password. The Tester marks it "Fails all day".

**An address you know is in the list:** first find out why. A program of a partner may need a repair, or a rule fits badly to your sites: then "Customize" it. The never-ban list is for addresses that you trust, not for every false find.

**Go on when** the time is over, nobody you know is in the lists of the next group, and every address that is "Shared by many" was looked at.

## 5. Let rules ban, one group at a time
**For each group**
1. Page Rules, "What it found" beside each rule. "The list is complete since" must be at least as long ago as the table says. If the page says that marks can be missing, because the service started less than a day ago, wait or try the rule in the Tester as well
2. Switch the rule on. The app shows the list once more and asks
3. It bans for new requests only. What it found before bans nobody. From now on its new finds are on the page Bans, not in "What it found"
4. Look at the page Bans after 1 hour, in the evening, and then daily
5. Wait before the next group, or you won't know which one a complaint is about

| | Group | Rules | "What it found" must show | Observed at least | Wait before the next |
|---|---|---|---|---|---|
| 1 | Exploits | `nemesiis-strong`, `nemesiis-weak`, `nemesiis-variants`, `nemesiis-probe`, `iis-path-bypass`, `iis2bleed`, `iis2bleed-read`, `iis2bleed-files`, `toolshell`, `product-exploit`, `session-marker` | Strangers only | 1 week | 2 days |
| 2 | Sign-ins in the Event Log | `logon-guess`, `logon-names`, `rdp-guess`, `smb-guess`, `sql-guess`, `sql-names`, `ssh-guess`, `ssh-names`, and against slow guessing `logon-guess-slow`, `logon-names-slow`, `sql-names-slow`, `ssh-names-slow` | No office, no program with an old password. Your own address is on the never-ban list | 3 days without another program that bans | 3 days, one of them a Monday |
| 3 | Injection | `inject-sql`, `inject-traversal`, `inject-command`, `inject-hidden`, `inject-metadata`, `inject-script` | No search or form of your own sites, no editor who writes HTML | 1 week | 3 days |
| 4 | Scanners | `scan-webshells`, `scan-webshells-new`, `scan-tools`, `scan-tools-new`, `scan-secrets`, `scan-secrets-tools`, `scan-devices`, `scan-api`, `scan-php`, `scan-404`, `scan-404-paths` | No page of yours that asks for missing files, no monitoring | 1 week | 3 days |
| 5 | Sign-ins on web pages | `login-401`, `login-403`, `login-post`, `login-reset` | No office where many people share an address, no app that tries again by itself | 1 week, with a rush | 1 week |
| 6 | Floods | `flood-burst`, `flood-sustained` | No kiosk, partner, or shared address | 2 weeks, with a rush | |

Group 2 comes early, because nothing else bans password guessing. If you keep another program for that until then, move the group back.

**A rule that found nobody** can be switched on, but the empty list proves nothing. Treat it as new for the first two weeks.

**Look at your server, not only at the address,** when one of these finds something, whether it bans or observes:
- **`iis2bleed-read`:** the server may have given away parts of its memory, passwords and keys included. Is the Windows update of December 2026 installed, and was it at that time? If not, change the ASP.NET machine keys and the passwords in `web.config`
- **`scan-webshells-new` or `scan-webshells`:** is there such a file in a folder of your sites? Look on the disk, because some web shells answer 404 and work all the same

**Look twice at these before they ban**

| Rule | Why |
|---|---|
| `session-marker` | It finds something only after the change in section 7. The status 431 can have other causes, such as an application that refuses large cookies, and an old link can hold a marker |
| `iis2bleed-read` | It isn't known whether something harmless can cause the status 998 too. Look at what the address did before: an attack asks for a short name such as `WEB~1.CON` first |
| `scan-php` | Not for sites that use PHP. The Plesk panel on Windows is one: whoever works in it would be banned. Limit the rule to your other sites with `"sites"`, or leave it off. Old links can make normal visitors ask for a few of these pages |
| `login-401` | An ASP.NET Core API can answer 401 when a session is over, and an open page that goes on asking then looks like guessing. Watch it for a week if you have such an API |
| `logon-guess-slow` | A forgotten device or program with an old password can reach 100 failures a day too, if it tries more often than every 15 minutes. An office behind one address adds up all its mistakes |
| `sql-names-slow` | SQL Server doesn't say why a login failed. A program with 20 logins counts too when its database is stopped |
| `inject-metadata`, `scan-tools-new` | Somebody you hired to test your security sets them off. Put that address on the never-ban list for the time of the test |
| `login-post` | IIS doesn't log whether a sign-in worked, so it counts tries. An office behind one address, or an app that tries again by itself, can send many |
| `flood-burst`, `flood-sustained` | Partners, kiosks and monitoring can reach the limits. Put them on the never-ban list first |
| `ssh-guess`, `ssh-names` | Tried on a server without real users of OpenSSH |

They may go on observing for as long as needed.

**The built-in limits are public,** so a patient attacker can stay just below them. "Customize" a rule to set limits that fit your sites.

**Search engines aren't recognised.** Before `scan-php`, `scan-404`, `scan-404-paths` or a flood rule bans, look for a real search engine in "What it found": a banned one can cost a site its place in the results. The name in the request proves nothing; scanners like to call themselves Googlebot.

### Stop at once when
- a customer, partner or colleague can't reach the server
- the payment provider reports failed callbacks, or orders drop without a reason
- the emergency brake is on: more than 50 bans in 10 minutes. **Exploit and injection rules go on up to 500,** so the brake helps late when one of those is wrong. After you looked through the bans, `.\logbouncer resume` releases it

### Go back
**Switching a rule back doesn't lift its bans.** They stay until they are over. So both steps are needed:

1. Page Rules: switch the rule to "Observes"
2. Lift its bans. One address: page Bans, "Lift ban". All bans of one rule:
```powershell
$rule = 'login-post'
(.\logbouncer bans --top 10000 --json | Out-String | ConvertFrom-Json).bans |
    Where-Object { $_.rule -eq $rule } | ForEach-Object { .\logbouncer unban $_.ip }
```

You don't know which rule it was? `.\logbouncer pause` stops new bans of all rules, `.\logbouncer bans` shows who is banned and why, and `.\logbouncer unban --all` lifts everything. Then look for the cause, and `.\logbouncer resume`.

You can't reach the server yourself? Console, `Remove-AllBans.ps1`, as practised.

## 6. Updates later
**Which lists start again:** those of rules that find something else than before, because of other conditions, limits or sites. Their old finds say nothing about whom they ban now. All other lists go on.

- **A built-in rule that changed and bans goes on banning** after the update, with its new conditions. So before an update read which rules changed. Switch those to "Observes" first, update, watch for a week, and switch them on again
- A rule that you customized stays yours. It doesn't get the changes of the built-in one. Compare them after an update
- Saving a changed rule in the app always makes it observe

**Back to an older version**
1. Run `Install.ps1` from the older zip. Settings, bans and history stay
2. It works as long as the database has the same format. All versions so far have format 1. A later format would be named in the release notes; an older version then refuses to start, so make a copy of `C:\ProgramData\LogBouncer` while the service is stopped, before that update

## 7. Optional: let IIS refuse session markers
ASP.NET can carry a session in the address, as in `/(S(...))/page.aspx`. Attacks such as NemesIIS (CVE-2026-142748) use such markers, and IIS usually leaves them out of its log. Request Filtering, a part of IIS, can refuse these requests before ASP.NET runs. The log then says 431, and the rule `session-marker` finds that.

This doesn't replace the Windows and .NET updates. LogBouncer never changes IIS, so you do this by hand, one site at a time.

**Not for sites that need such markers.** Look for `cookieless` in every `web.config` of the site. `UseUri` and `AutoDetect` need them, and so can `UseDeviceProfile`. Old links with a marker stop working as well.

**The limit refuses visitors at once, also while the rule only observes.** Setting it restarts the site's application, and sessions kept in memory are lost, so choose a quiet time.

**Do**
```powershell
$appcmd  = "$env:windir\System32\inetsrv\appcmd.exe"
$site    = 'Default Web Site'      # the name of your site
$section = '-section:system.webServer/security/requestFiltering'

& $appcmd add backup 'before-marker-limit'
& $appcmd set config $site $section "/+requestLimits.headerLimits.[header='AspFilterSessionId',sizeLimit='1']" /commit:apphost
& $appcmd list config $site $section      # must show the limit
```
Then compare two requests. The first must answer as always, the second with 431:
```powershell
curl.exe -s -o NUL -w '%{http_code}' 'https://www.example.com/'
curl.exe -s -o NUL -w '%{http_code}' 'https://www.example.com/(X(1))/'
```

**Go back,** with the same three variables. Expect another restart:
```powershell
& $appcmd set config $site $section "/-requestLimits.headerLimits.[header='AspFilterSessionId']" /commit:apphost
```

**What it leaves open:** markers that IIS doesn't recognise, such as `/(x(1))/` with a small letter, and attacks without a marker. It was measured on Windows Server 2022 only.

## 8. Optional: let other programs react
LogBouncer writes to the Windows Event Log, "Application", source "LogBouncer". This works without internet. The numbers never change their meaning:

| Number | Meaning | Level |
|---|---|---|
| 1000, 1001 | Started, stopped | Information |
| 1002 | The service can't run | Error |
| 2000, 2001 | A problem that has lasted 5 minutes, and its end | Warning, Information |
| 2100 | The emergency brake is on | Error |
| 2101, 2102 | New bans are paused, and on again | Warning, Information |
| 2900 | Too many problems within an hour, the next ones are left out | Warning |

Entries with the number 0 come from Windows' and .NET's own parts, or from older versions. Bans aren't written there.

**A scheduled task** that starts a script of yours when the brake goes on:
```powershell
schtasks /Create /TN 'LogBouncer brake' /TR 'powershell -File C:\Scripts\brake.ps1' /RU SYSTEM /SC ONEVENT /EC Application /MO "*[System[Provider[@Name='LogBouncer'] and EventID=2100]]"
```
Such a script runs with all rights, so only administrators may be able to change it. Windows Event Forwarding and programs that collect event logs can look for the same numbers. **Watch for silence as well:** a service that somebody stopped, or a server that is off, reports nothing.

## Known limits
- A search engine isn't recognised and could be banned like anybody else. Known ones can go on the never-ban list
- **It reacts, it doesn't prevent.** A ban comes 1 to 2 minutes after a web request, and seconds after a failed sign-in
- **IIS doesn't log everything.** With ASP.NET installed, it can leave a session marker such as `/(X(...))/` out of the path in its log. What stands inside is then invisible to every rule, and `iis-path-bypass` and `nemesiis-weak` can miss an attack that uses it. Windows updates protect against these attacks, a log tool can't. Section 7 shows how IIS can refuse most of these markers
- An open IPv6 connection of a banned address can go on until it ends. New ones are blocked
- Bans don't end while the service is stopped
- **Only what IIS logs is seen on the web side.** Products with a web server of their own write no IIS log, such as PRTG and CrushFTP. A ban still protects them, because it covers all ports. Don't open their consoles to the internet
- **Visitors can be banned through a foreign page.** Such a page can make their browsers send your server a request that looks like an attack, and the log can't tell. No case is known. Whoever must never be locked out belongs on the never-ban list
- **Guessing over very many addresses** with a few tries each stays below every limit. Account lockout and long passwords help against it
- **File sharing (SMB):** only a few real failed sign-ins were tried, the other tests use made-up events
- **`rdp-guess` may never find anything.** It needs event 140 of Remote Desktop, which Windows doesn't always write. `logon-guess` finds the same attempts in the Security log
- An event log that is overwritten quickly loses events while the service is stopped. A larger log helps
- Made for Windows Server 2019 to 2025, and tried on 2019, 2022 and 2025. On 2019 and 2025 that was without real visitors and without SQL Server. `logbouncer scan` also runs on Server 2012 R2, but it isn't a supported system
