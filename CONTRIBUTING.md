# Contributing

Ideas, bug reports and changes are welcome. For something larger, please open an issue first.

**With a change you agree to section 5 of [LICENSE.txt](LICENSE.txt):** you keep your rights in it, and the copyright holder may use it under this license and any other, also in a commercial version. LogBouncer isn't under an open-source license.

## No real data, anywhere
Issues, tests, comments and screenshots hold **made-up log lines only.** Real logs hold addresses and tokens of real people.
- Addresses: `203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24` and `2001:db8::/32`. Names: `example.com` or `*.example`
- `logbouncer scan --mask` hides addresses and parts of paths. Look through the report before you share it all the same

## Build and test
.NET 10 SDK on Windows. No administrator rights needed.
```
dotnet build LogBouncer.slnx        # 0 warnings; warnings are errors
dotnet test LogBouncer.slnx
powershell -File scripts\Build-Package.ps1     # publish\package and the zip
src\LogBouncer.App\bin\Debug\net10.0-windows\LogBouncer.App.exe --demo   # the app with made-up data, without the service
```
`--demo` also takes `stopped`, `busy`, `rights`, `version` or `empty`, and `--dark`, `--light` and `--pseudo`.

`scripts\dev\Test-Elevated.ps1` needs administrator rights and changes the firewall. It uses documentation addresses and rule names of its own, and removes them afterwards. Run it only on a development PC.

After a change of packages, run `dotnet restore` and add the changed `packages.lock.json` files.

## Layout
| | |
|---|---|
| `src/LogBouncer.Core` | Reading logs and events, rules, counting, bans, storage, pipe messages. All decisions are here |
| `src/LogBouncer.Windows` | Firewall, connections, IIS configuration, event logs, pipe, folder permissions. Thin |
| `src/LogBouncer.Service`, `.Cli`, `.App` | The service, `logbouncer.exe`, the WPF app |
| `rules/` | Built-in rules, embedded in Core |

## Rules that every change keeps
Attackers write most of what LogBouncer reads, and a wrong ban locks out customers. So:

**Who is banned**
- **An IIS rule never chooses the address.** It is always `c-ip`. An event rule only names its source, and `EventSources` holds the one place its address comes from. What isn't exactly as expected counts for nobody. Each source has tests with planted addresses
- **Every ban goes through `BanManager`,** so that every safeguard applies. When a safeguard can't be checked, the ban waits
- **Never write a firewall rule without addresses.** To Windows Firewall that means everyone
- **No event counts twice.** It could ban somebody who mistyped. That holds over a restart too
- `SharedAddresses` is the only place that recognises shared addresses, and its mark never changes a ban

**Rules**
- New rules only observe. Each needs a test for what it finds, and one for normal requests that it leaves alone (`DefaultRulesTests`)
- `Rules_for_IIS_keep_their_fingerprint` fails when a rule finds something else than before. Its list "What it found" then starts again for everybody, so say in the pull request why it is worth it
- Regexes run with `NonBacktracking`, without a fallback
- Saving or deleting a rule file never makes a rule ban. Only the switch does

**What is shown and stored**
- User names from events are never shown, logged or stored: people type passwords there
- No query values in reports or logs. Use `Evidence.Describe`, and `Printable.Clean` for all text from a log
- `logbouncer events` and `logbouncer shared` print only numbers and names of rules
- The numbers of LogBouncer's entries in the Windows Event Log never change their meaning (`The_numbers_never_change`)
- The app claims nothing without an answer from the service: no zeros, no empty lists, no "all is well"

**Code**
- `Watcher` owns all state in one loop. Commands go through `AskAsync`
- `settings.json` and rule files are changed only through `SettingsSource`: checked first, and with their comments kept
- The Tester, `logbouncer scan` and the service find the same (`Live_equals_scan`, `The_service_observes_what_a_scan_finds`)
- Texts that people read are in `Texts.resx`
- New pipe messages raise `ControlProtocol.Version` once per release, and are added to `New_answers_survive_the_pipe_format`
- LogBouncer never writes to the IIS configuration
- No code under GPL, AGPL or another license that would bind the whole program. Whatever ships is in `THIRD-PARTY-NOTICES.txt`
