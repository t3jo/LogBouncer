# Changes

Versions stay beta for now: everything works, but it ran on few servers so far.

## 0.5.1-beta
The first public version.

- **Rules for IIS logs:** exploits against IIS, ASP.NET and SharePoint, injection, scanners, password guessing on web pages, floods
- **Rules for the Windows Event Log:** failed sign-ins to Remote Desktop, Windows, file sharing, SQL Server and OpenSSH
- **Service** that follows the logs and bans in Windows Firewall, from 1 hour up to 30 days. After the installation all rules only observe
- **Safeguards:** never-ban list, connected Remote Desktop administrators, emergency brake, and `Remove-AllBans.ps1` for a lockout
- **App** with rule editor and Tester, and `logbouncer.exe` for the command line

**Known limits** are at the end of [the going-live guide](docs/GOING-LIVE.md).
