# Security

LogBouncer runs with administrator rights and changes the firewall, so reports are welcome.

## Reporting a problem
**Please don't open a public issue.** Use **Security, Report a vulnerability** on the project's GitHub page. Only the maintainer sees it.

Helpful: the version (`logbouncer status` shows it), what an attacker needs, what happens, and made-up log lines that show it.

**Never send real logs, event log entries or a list of real addresses,** also not in a private report. They hold data about your visitors. Addresses for examples: `203.0.113.0/24`, `198.51.100.0/24`, `2001:db8::/32`.

This is a small project without a guaranteed answer time. Only the newest version gets corrections.

## What counts
- Somebody without administrator rights can control the service, read its data or change its settings
- Text in a log or an event gets somebody else banned, or gets around the never-ban list
- Log text does harm where it is shown: in the app, in a console, in a report
- A log or an event stops the service, or uses up the memory

An attack that no rule finds is normally an ordinary issue. If it isn't publicly known yet, report it privately.

## What LogBouncer can't do
- **It doesn't replace updates.** A log entry exists only after the request ran
- The built-in rules and limits are public, so a patient attacker can stay below them
- Whoever is an administrator on the server controls LogBouncer as well

## Is my download the original?
The programs aren't signed yet, so Windows may warn about them. Compare the zip with the SHA-256 on the release page:
```
(Get-FileHash .\LogBouncer-<version>.zip).Hash
```
`checksums.txt` inside the zip only finds damaged copies: whoever changes the zip can change that file too.
