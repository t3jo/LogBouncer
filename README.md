# LogBouncer

**[logbouncer.com](https://logbouncer.com/)** shows it on one page.

Finds attackers in IIS logs and the Windows Event Log, and bans them in Windows Firewall: like fail2ban, for Windows Server. It stops scanners, exploit probes and brute force against Remote Desktop (RDP), SQL Server, file sharing and OpenSSH. Inspired by [EvlWatcher](https://github.com/devnulli/EvlWatcher); no code is taken from it.

- **`logbouncer.exe`** looks through log files and changes nothing.
- **The app** shows who is banned and why, and manages rules, bans and the never-ban list.
- **The service** follows the live logs: web requests, and failed sign-ins to Remote Desktop, file sharing, SQL Server and OpenSSH. After the installation all rules only observe: it records who would be banned and blocks nobody until you choose rules that ban.

It can't replace patching. A log entry exists only after the request ran, so an attack that needs one request, such as NemesIIS (CVE-2026-142748), is over before any log tool can react.

**It is a beta,** tried on Windows Server 2019, 2022 and 2025. Before rules ban on a server with real visitors, read [Going live](docs/GOING-LIVE.md). What changed: [CHANGELOG.md](CHANGELOG.md). Security problems: [SECURITY.md](SECURITY.md).

## What it looks like
![The Overview page: all is well, how many addresses are banned, and the latest bans with the rule and the request that led to each](docs/images/overview.png)

| Rules: each one bans or only observes | Tester: whom rules would have banned |
|---|---|
| [![The Rules page: a list of rules, each with a switch between "Observes" and "Bans"](docs/images/rules.png)](docs/images/rules.png) | [![The Tester page: the result of all rules over the last 24 hours, with warnings about shared addresses and steady callers](docs/images/tester.png)](docs/images/tester.png) |

All addresses and requests in these pictures are made up.

## Install the service
For Windows Server 2019 to 2025. Get `LogBouncer-<version>.zip` from the project's releases on GitHub, or build it (see below). The programs aren't signed yet: compare the zip's SHA-256 with the one on the release page, `(Get-FileHash .\LogBouncer-<version>.zip).Hash`. Copy it to the server, extract it, and in PowerShell with "Run as administrator":
```
powershell -ExecutionPolicy Bypass -File .\Install.ps1
```
It asks for addresses that must never be banned: your office, payment provider, kiosks, partners. Then open **LogBouncer** from the Start menu. Run a newer version's `Install.ps1` to update; `Uninstall.ps1` removes everything but settings and history.

**In the app:**
- **Overview:** is all well, and what needs attention
- **Bans** and **Observed:** who is banned, and whom rules that only observe would have banned
- **Rules:** let a rule ban, or only observe. Before it bans you see whom it would have hit. In the **Editor** you change a built-in rule ("Customize") or write your own
- **Tester:** try rules on the IIS logs and event logs you already have, also before you save them: one, several or all of them in one run. It shows whom they would have banned, who of them calls or fails all day, and which addresses are probably shared by many visitors
- **Never-ban list:** also finds busy callers, such as kiosks and partners, that belong on it
- **Settings:** emergency brake, evidence, another firewall

The same from the command line:

| In an elevated prompt, from `C:\Program Files\LogBouncer` | |
|---|---|
| `logbouncer status` | Is all well, which rules ban, how many bans |
| `logbouncer bans --observed` | Who would have been banned, and for which request |
| `logbouncer bans` | Who is banned |
| `logbouncer ban <ip> --for 24h` | Ban an address yourself, up to 365 days. Protected addresses are refused |
| `logbouncer unban <ip>` | Lift a ban and reset the IP's counters |
| `logbouncer events` | Failed sign-ins in the event logs and what the rules make of them, and what happened to the server itself: installed software, new services and administrators, malware found by Microsoft Defender. Numbers only, no addresses or names |
| `logbouncer pause`, `logbouncer resume` | Stop and restart new bans |

**Settings** are in `C:\ProgramData\LogBouncer\settings.json`. The app changes them there and keeps your comments. Changes by hand are picked up within 10 seconds:
```json
{
  "neverBan": [ "203.0.113.7", "198.51.100.0/24" ],
  "enforce": [ "nemesiis-strong" ]
}
```
- `neverBan` also takes DNS names, such as `"office.example.com"`, for addresses that change. They are looked up every 5 minutes, and the last known addresses stay protected when that fails. A name that moves is noticed after the lifetime (TTL) of its DNS entry plus up to 5 minutes, or sooner with "Look up names again" in the app. Whoever controls the name decides who is never banned, so use only names you or a trusted partner manage.
- `enforce` lists the rules that ban. Add them one group at a time, after `logbouncer bans --observed` showed nobody you know.
- `"otherFirewall": true` if another security product applies the rules of Windows Firewall. Test it first with `Test-OpenConnection.ps1` and a **new** connection.
- Optional: `logFolders` (instead of the folders in the IIS configuration), `brake` (`bans`, `exploitBans`, `minutes`), `evidenceDays`. Your own rule files go in the `rules` folder beside it; a rule with a built-in id replaces that one.
- A file with errors is refused, the last good one stays active, and `logbouncer status` says so.

**Locked out?** At the server's console, run `Remove-AllBans.ps1` as administrator. It works even when the service is broken.

**Who is never banned:** the never-ban list, private networks, the server's own addresses, its gateway and DNS servers, and administrators connected by Remote Desktop. That protection begins only after the sign-in, so wrong passwords before it count: put your own address in `neverBan` too. Someone who uses another remote tool needs an entry there in any case. If you ever put a proxy, WAF or load balancer in front of IIS, add its address first: IIS then logs it as the client.

**Good to know:**
- A ban starts 1 to 2 minutes after a web request, because IIS writes its log with a delay. Failed sign-ins are seen within seconds.
- If Remote Desktop, file sharing or SQL Server can be reached from the whole internet, closing that helps more than any rule. Another port only keeps simple scanners away.
- A ban stops new connections and closes open ones. Windows can close IPv4 connections only, so an open IPv6 connection can go on until it ends.
- Bans don't end while the service is stopped.
- LogBouncer writes problems, the emergency brake and its own start and stop to the Windows Event Log, with fixed numbers for scheduled tasks and other programs: section 8 of [Going live](docs/GOING-LIVE.md).
- More than 50 new bans in 10 minutes trigger an emergency brake: then only exploit and injection rules ban until `logbouncer resume`.

## Scan your logs
`logbouncer.exe` needs no installation and no .NET. Run it as administrator on the server, because IIS log folders are protected, or on a copy of the logs.
```
logbouncer scan C:\inetpub\logs\LogFiles --since 2026-12-08
logbouncer scan D:\copied-logs --mask --json > report.json
logbouncer shared D:\copied-logs
```
The report lists the rules that matched, the IPs that would have been banned and why, and steady callers such as kiosks and partners.

`logbouncer caller <folder> <ip>` shows what one IP does, to find out who it is before a rule bans it.

`logbouncer shared <folder>` counts addresses that many people seem to share, such as those of mobile providers and offices. It prints only numbers and names of rules: no addresses, browsers, sites or file names. It also shows what was known about an address when it reached its first limit, and which rules stop addresses that go on like normal visitors.

- A match is an attempt, not a break-in. No match isn't proof of safety either: IIS doesn't log POST bodies, nor most headers.
- `--mask` hides IPs and identifying parts of paths. Look through a report before you share it all the same.

## Rules
In the app: **Rules, Editor**. The text is checked while you type, and "Fields and operators" lists what you can use. **A new or changed rule only observes after saving, even with `"mode": "enforce"`.** Try it in the Tester, then switch it on in the list. A change by hand in the `rules` folder doesn't have this protection: a rule that bans goes on banning with its new conditions.

With `logbouncer`, on any PC:
```
logbouncer rules export my-rules
logbouncer rules check my-rules
logbouncer scan C:\inetpub\logs\LogFiles --rules my-rules
```
`my-rules` is a folder here. A single file works too, with its full name: `logbouncer rules check my-rules\my-login.json`.

A rule file has a `version`, always 1, and a list of `rules`, also when there is only one:
```json
{
  "version": 1,
  "rules": [
    {
      "id": "login-post",
      "group": "login",
      "match": { "all": [
        { "field": "method", "equals": "POST" },
        { "field": "uri", "regex": "/login\\.aspx$" }
      ] },
      "trigger": { "count": 100, "window": "10m" },
      "ban": { "startAt": "1h" }
    }
  ]
}
```
- **Source:** `"source"` says which log the rule reads. Without it, IIS. For the Event Log: `rdp`, `windows-logon`, `smb`, `sql`, `ssh`; `rules/60-event-log.json` has examples. The Tester reads the event logs of the server it runs on; with another folder chosen, and in `logbouncer scan`, event rules are left out
- **Fields of event rules:** `event`, and depending on the source `reason`, `logonType`, `process` and `account`. User names (`account`) can be compared and counted, but are never shown or stored
- **Fields of IIS rules:** `uri`, `query`, `url` (percent-decoded; add `.raw` for the logged form), `extension`, `method`, `status`, `substatus`, `win32Status`, `userAgent`, `referer`, `host`, `username`, `port`, `site`, `uri.length`, `url.length`, `bytesSent`, `bytesReceived`, `timeTaken`
- **Operators:** `equals`, `in`, `contains`, `startsWith`, `regex`, `range`; combine with `any` (optionally `atLeast`), `all`, `not`. Case is ignored.
- **Trigger:** `count` within `window`. `distinct` counts different values of a field; `ratio` also needs a share of the IP's requests.
- **Ban:** 1 h, 24 h, 7 d, 30 d. `startAt` skips the first steps.

## License
**Free for personal, non-commercial use, and for organizations on one server,** also commercially. An organization that installs the service on more than one server needs a license for each further one: ask through the project's GitHub page. You may read and change the source, pass it on free of charge, and contribute, but not sell it.

This is not an open-source license, because of these limits. [LICENSE.txt](LICENSE.txt) is what counts. Parts by others: [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

## Build
.NET 10 SDK on Windows. The commands and the rules for changes are in [CONTRIBUTING.md](CONTRIBUTING.md).
