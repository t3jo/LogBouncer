# Changes

Versions stay beta for now: everything works, but it ran on few servers so far.

## 0.5.4-beta
All new rules only observe. No rule of before finds anything else, so no "What it found" list starts again.

- **Two new rules for NemesIIS:** `nemesiis-variants` finds attacks without the signs of `nemesiis-strong`: a typographic quotation mark and a line separator in the path, however long it is, or the number of the CVE as the browser. `nemesiis-probe` finds the check that some attackers send before
- **Two new rules for IIS2Bleed:** `iis2bleed-read` finds partial answers with the Win32 status 998, the trace of memory being read. `iis2bleed-files` finds requests for backups and pages by their short name
- **New rule `scan-webshells-new`:** names of web shells from the attacks on IIS in December 2026, and requests that send the command `whoami`
- **The Overview shows the names of each web site:** the bindings from IIS, beside its number and log folder. `logbouncer status` leaves them out
- **Fixed:** a pause of the bans that was over within 5 seconds left no entries 2101 and 2102 in the Windows Event Log

## 0.5.3-beta
All new rules only observe. No rule of before finds anything else, so no "What it found" list starts again.

- **Tried on Windows Server 2019 and 2025** as well, on servers without real visitors. Before, only on 2022
- **Six new rules for IIS logs:** `product-exploit` (attacks on ScreenConnect, CentreStack, Triofox and MOVEit), `inject-metadata` (wants the server to fetch the passwords of its cloud), `inject-hidden` (injection that hides its words), `scan-secrets-tools` (keys of AI and cloud tools), `scan-api` (searches for API documents), `scan-tools-new` (more tools, such as ffuf)
- **Three new rules against slow guessing:** `logon-names-slow`, `sql-names-slow` and `ssh-names-slow` find 20 different user names within a day
- **New rule `logon-guess-slow`:** finds 100 failed Windows logons of one address within a day, also when the user name exists
- **Entries with fixed numbers in the Windows Event Log** for problems, the emergency brake, start and stop. Section 8 of [the going-live guide](docs/GOING-LIVE.md) has the list. Log lines with the number 0 are no longer written there
- **`logbouncer events` also counts what happened to the server itself:** installed software, new services and administrators, cleared logs, malware found by Microsoft Defender, forged ViewState. Numbers only
- **Less memory:** the service forgets visitors as soon as no rule needs them any more
- **After a start** or a changed rule, the event logs of the last day are read again, because of the rules for slow guessing. Before, it was one hour
- **"Look up names again" on the page Never-ban list:** for a DNS name that has moved to another address. It clears the DNS cache of Windows, which can keep the old address for as long as the lifetime (TTL) of the DNS entry
- **Fixed:** with "Same as Windows", the app was dark on a new Windows Server 2019, although Windows is light there
- **Fixed:** a sorted table showed an empty square instead of the arrow on Windows 10 and Server 2019
- **Fixed:** the numbers of failed sign-ins read began again at 0 when a rule file was changed

## 0.5.2-beta
- **New rule `session-marker`:** finds requests that IIS refused with 431 because of a session marker in the path. It needs a limit that you set in IIS yourself: section 7 of [the going-live guide](docs/GOING-LIVE.md). Like every new rule it only observes
- **"What it found" says when "Shared by many" can be missing:** for a day after each start of the service, because it counts visitors anew
- **Fixed:** the rule editor could crash and show the same error again and again, when a long text was scrolled down and the list of errors appeared or went away

## 0.5.1-beta
The first public version.

- **Rules for IIS logs:** exploits against IIS, ASP.NET and SharePoint, injection, scanners, password guessing on web pages, floods
- **Rules for the Windows Event Log:** failed sign-ins to Remote Desktop, Windows, file sharing, SQL Server and OpenSSH
- **Service** that follows the logs and bans in Windows Firewall, from 1 hour up to 30 days. After the installation all rules only observe
- **Safeguards:** never-ban list, connected Remote Desktop administrators, emergency brake, and `Remove-AllBans.ps1` for a lockout
- **App** with rule editor and Tester, and `logbouncer.exe` for the command line

**Known limits** are at the end of [the going-live guide](docs/GOING-LIVE.md).
