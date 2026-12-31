using System.Globalization;
using System.Reflection;
using LogBouncer.Core.Control;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;

namespace LogBouncer.Cli;

/// <summary>The logbouncer commands. Exit codes: 0 done, 1 failed or problems found, 2 wrong usage.</summary>
internal static partial class CommandLine
{
    public const int Ok = 0, Failed = 1, Usage = 2;

    private const string Help = """
        logbouncer: finds attackers in IIS logs and event logs, and talks to the service that bans them.

        Ask the service (needs "Run as administrator"):
        logbouncer status                  Is all well, which rules ban, how many bans
        logbouncer bans [options]          Who is banned now, and why
              --observed                   Who would have been banned by rules that only observe
              --since <date|time>          All bans that began since then, also those that are over
              --top <n>                    Length of the list (default 100)
              --mask                       Hide IPs and identifying parts of paths, for sharing the list
              --json                       JSON output
        logbouncer ban <ip> [options]      Ban an address yourself. Protected addresses are refused
              --for <time>                 How long: 1h, 24h (default), 7d, up to 365d
              --note <text>                Why, for the list of bans
        logbouncer unban <ip>              Lift a ban and reset the IP's counters
        logbouncer unban --all             Lift all bans
        logbouncer pause                   No new bans. Those that run already stay until they are over
        logbouncer resume                  New bans again; also releases the emergency brake

        Look at log files (changes nothing, needs no service):
        logbouncer scan <folder or file> [options]
            Reads all .log files below the folder (W3C format) and reports attacks,
            the IPs that would have been banned, and steady callers.
              --since <date|time>          Only requests since then (UTC): 2026-12-08, or 7d for the last 7 days
              --rules <path>               Your own rule file or folder instead of the built-in rules
              --never-ban <ip|cidr>        Never report this address as banned. Can be repeated
              --top <n>                    Length of the lists (default 25)
              --mask                       Hide IPs and identifying parts of paths, for sharing the report
              --json                       JSON output

        logbouncer caller <folder or file> <ip> [options]
            Shows what one IP does: sites, pages, answers and times of day. Use it to find out
            who a steady caller is.
              --since <date|time>          Only requests since then (UTC)
              --top <n>                    Length of the lists (default 25)
              --mask                       Hide the IP and identifying parts of paths
              --json                       JSON output

        logbouncer shared <folder or file> [options]
            How many addresses look as if many people share them, such as those of mobile providers.
            Only numbers: no addresses, browsers, sites or file names, so it can be shared.
              --since <date|time>          Only requests since then (UTC)
              --rules <path>               Your own rule file or folder instead of the built-in rules

        logbouncer events [options]        Failed sign-ins, installations and more in the Windows Event Log (needs "Run as administrator")
            What the event rules find. Only numbers: no addresses and no user names, so it can be shared.
              --since <date|time>          Only events since then (UTC). Default: 1d
              --rules <path>               Your own rule file or folder instead of the built-in rules

        logbouncer rules check <path>      Check a rule file or folder
        logbouncer rules list [path]       List the built-in rules, or those of a file or folder
        logbouncer rules export <folder>   Write the built-in rules to a folder, to edit them
        logbouncer version
        """;

    public static int Run(string[] args, TextWriter output, TextWriter error, bool showProgress = false, CancellationToken cancellationToken = default)
    {
        try
        {
            switch (args)
            {
                case ["scan", .. var rest]: return Scan(rest, output, error, showProgress, cancellationToken);
                case ["caller", var path, var ip, .. var rest]: return Caller(path, ip, rest, output, error, showProgress, cancellationToken);
                case ["shared", .. var rest]: return Shared(rest, output, error, showProgress, cancellationToken);
                case ["events", .. var rest]: return Events(rest, output, error, cancellationToken);
                case ["rules", "check", var path]: return CheckRules(path, output, error);
                case ["rules", "list"]: return ListRules(RuleLoader.LoadDefaults(), output, error);
                case ["rules", "list", var path]: return ListRules(LoadRules(path), output, error);
                case ["rules", "export", var folder]: return ExportRules(folder, output, error);
                case ["status"]: return Ask(new ControlRequest { Command = ControlCommand.Status }, output, error, cancellationToken);
                case ["bans", .. var rest]: return Bans(rest, output, error, cancellationToken);
                case ["ban", var ip, .. var rest] when !ip.StartsWith('-'): return Ban(ip, rest, output, error, cancellationToken);
                case ["unban", "--all"]: return Ask(new ControlRequest { Command = ControlCommand.UnbanAll }, output, error, cancellationToken);
                case ["unban", var ip] when !ip.StartsWith('-'): return Ask(new ControlRequest { Command = ControlCommand.Unban, Ip = ip }, output, error, cancellationToken);
                case ["pause"]: return Ask(new ControlRequest { Command = ControlCommand.Pause }, output, error, cancellationToken);
                case ["resume"]: return Ask(new ControlRequest { Command = ControlCommand.Resume }, output, error, cancellationToken);
                case ["version" or "--version"]: output.WriteLine($"logbouncer {Version}"); return Ok;
                case [] or ["help" or "--help" or "-h" or "/?"]: output.WriteLine(Help); return Ok;
                default: return UsageError(error, $"Unknown command: {string.Join(' ', args)}");
            }
        }
        catch (UsageException ex)
        {
            return UsageError(error, ex.Message);
        }
        catch (OperationCanceledException)
        {
            error.WriteLine("Stopped.");
            return Failed;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error.WriteLine(ex.Message);
            return Failed;
        }
    }

    private static string Version =>
        (typeof(CommandLine).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "?").Split('+')[0];

    private static int Scan(string[] args, TextWriter output, TextWriter error, bool showProgress, CancellationToken cancellationToken)
    {
        string? path = null, rulesPath = null;
        DateTime? since = null;
        var neverBan = NeverBanList.Defaults.ToList();
        bool json = false, mask = false;
        var top = 25;
        for (var i = 0; i < args.Length; i++)
        {
            string Value() => i + 1 < args.Length ? args[++i] : throw new UsageException($"{args[i]} needs a value.");
            switch (args[i])
            {
                case "--json": json = true; break;
                case "--mask": mask = true; break;
                case "--rules": rulesPath = Value(); break;
                case "--since": since = ParseSince(Value(), DateTime.UtcNow); break;
                case "--top": top = ParseTop(Value()); break;
                case "--never-ban":
                    var text = Value();
                    neverBan.Add(NeverBanList.TryParse(text, out var network) ? network.Value : throw new UsageException($"Not an address or CIDR range: {text}"));
                    break;
                case var option when option.StartsWith('-'): throw new UsageException($"Unknown option: {option}");
                case var value when path is null: path = value; break;
                default: throw new UsageException($"Unexpected: {args[i]}");
            }
        }
        if (path is null) throw new UsageException("Say which folder or file to scan.");
        if (!Directory.Exists(path) && !File.Exists(path)) throw new UsageException($"Not found: {path}");

        var rules = rulesPath is null ? RuleLoader.LoadDefaults() : LoadRules(rulesPath);
        WriteProblems(rules.Problems, error);
        if (rules.HasErrors)
        {
            error.WriteLine("The rules have errors. Nothing was scanned.");
            return Failed;
        }

        var scanner = new LogScanner(rules.Rules, new ScanOptions { SinceUtc = since, NeverBan = new NeverBanList(neverBan), Mask = mask, Top = top });
        var progress = showProgress ? new ConsoleProgress(error) : null;
        var report = scanner.Scan(path, progress, cancellationToken);
        progress?.Clear();
        if (json) output.WriteLine(report.ToJson());
        else ReportWriter.Write(report, output);
        return Ok;
    }

    private static int Caller(string path, string ip, string[] args, TextWriter output, TextWriter error, bool showProgress, CancellationToken cancellationToken)
    {
        if (!Directory.Exists(path) && !File.Exists(path)) throw new UsageException($"Not found: {path}");
        if (!IpKey.TryParse(ip, out var key)) throw new UsageException($"Not an IP address: {ip}");
        var options = new ScanOptions();
        var json = false;
        for (var i = 0; i < args.Length; i++)
        {
            string Value() => i + 1 < args.Length ? args[++i] : throw new UsageException($"{args[i]} needs a value.");
            switch (args[i])
            {
                case "--json": json = true; break;
                case "--mask": options = options with { Mask = true }; break;
                case "--since": options = options with { SinceUtc = ParseSince(Value(), DateTime.UtcNow) }; break;
                case "--top": options = options with { Top = ParseTop(Value()) }; break;
                default: throw new UsageException($"Unknown option: {args[i]}");
            }
        }
        var progress = showProgress ? new ConsoleProgress(error) : null;
        var report = new CallerScanner(key, options).Scan([path], progress, cancellationToken);
        progress?.Clear();
        if (json) output.WriteLine(report.ToJson());
        else ReportWriter.Write(report, output);
        return Ok;
    }

    internal static DateTime ParseSince(string text, DateTime utcNow)
    {
        if (Durations.TryParse(text, out var age)) return utcNow - age;
        if (DateTime.TryParseExact(text, ["yyyy-MM-dd", "yyyy-MM-ddTHH:mm", "yyyy-MM-dd HH:mm"], CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date)) return date;
        throw new UsageException("--since must be a date such as 2026-12-08, or an age such as 7d or 12h.");
    }

    private static RuleSet LoadRules(string path) =>
        Directory.Exists(path) || File.Exists(path) ? RuleLoader.LoadPath(path) : throw new UsageException($"Not found: {path}");

    private static int CheckRules(string path, TextWriter output, TextWriter error)
    {
        var set = LoadRules(path);
        WriteProblems(set.Problems, error);
        if (set.HasErrors)
        {
            error.WriteLine("The rules have errors and won't be used.");
            return Failed;
        }
        output.WriteLine($"{set.Rules.Count} rules are OK{(set.Problems.Count > 0 ? $", with {set.Problems.Count} warnings" : "")}.");
        return Ok;
    }

    private static int ListRules(RuleSet set, TextWriter output, TextWriter error)
    {
        WriteProblems(set.Problems, error);
        ReportWriter.Table(output, ["Rule", "Group", "Limit", "First ban", "What it finds"],
            set.Rules.Select(r => new[]
            {
                r.Id, r.Group,
                $"{r.Count} in {Durations.Format(r.Window)}{(r.Distinct is { } d ? $", different {d}" : "")}{(r.Ratio is { } share ? $", {share:P0} of requests" : "")}",
                Durations.Format(LogBouncer.Core.Detection.BanLadder.Steps[LogBouncer.Core.Detection.BanLadder.NextStep(-1, r.StartAt)]),
                r.Description,
            }));
        return set.HasErrors ? Failed : Ok;
    }

    private static int ExportRules(string folder, TextWriter output, TextWriter error)
    {
        var files = RuleLoader.DefaultFiles().ToArray();
        if (files.FirstOrDefault(f => File.Exists(Path.Combine(folder, f.Name))) is { Name: { } existing })
        {
            error.WriteLine($"{existing} already exists there. Nothing was written, so your changes are safe. Use an empty folder.");
            return Failed;
        }
        Directory.CreateDirectory(folder);
        foreach (var (name, json) in files) File.WriteAllText(Path.Combine(folder, name), json);
        output.WriteLine($"{files.Length} rule files written to {Path.GetFullPath(folder)}");
        return Ok;
    }

    private static void WriteProblems(IEnumerable<RuleProblem> problems, TextWriter error)
    {
        foreach (var p in problems)
            error.WriteLine($"{(p.Level == ProblemLevel.Error ? "ERROR" : "WARN ")} {p.Describe()}");
    }

    private static int UsageError(TextWriter error, string message)
    {
        error.WriteLine(message);
        error.WriteLine("Run \"logbouncer help\" for the commands.");
        return Usage;
    }

    private sealed class UsageException(string message) : Exception(message);

    private sealed class ConsoleProgress(TextWriter error) : IProgress<ScanProgress>
    {
        private int _width;

        public void Report(ScanProgress p)
        {
            var text = $"{p.Requests:N0} requests, {p.FilesDone} of {p.Files} files";
            error.Write("\r" + text.PadRight(_width));
            _width = text.Length;
        }

        public void Clear() => error.Write("\r" + new string(' ', _width) + "\r");
    }
}
