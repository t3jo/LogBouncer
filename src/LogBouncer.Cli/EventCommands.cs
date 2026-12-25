using LogBouncer.Core.Following;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;
using LogBouncer.Windows;

namespace LogBouncer.Cli;

/// <summary>"logbouncer events": what is in the event logs of this computer, in numbers.</summary>
internal static partial class CommandLine
{
    /// <summary>Tests replace it.</summary>
    internal static IEventLogs EventLogs { get; set; } = new EventLogs();

    private static int Events(string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        string? rulesPath = null;
        var since = DateTime.UtcNow.AddDays(-1);
        for (var i = 0; i < args.Length; i++)
        {
            string Value() => i + 1 < args.Length ? args[++i] : throw new UsageException($"{args[i]} needs a value.");
            switch (args[i])
            {
                case "--since": since = ParseSince(Value(), DateTime.UtcNow); break;
                case "--rules": rulesPath = Value(); break;
                default: throw new UsageException($"Unknown option: {args[i]}");
            }
        }
        var rules = rulesPath is null ? RuleLoader.LoadDefaults() : LoadRules(rulesPath);
        WriteProblems(rules.Problems, error);
        if (rules.HasErrors)
        {
            error.WriteLine("The rules have errors. Nothing was read.");
            return Failed;
        }

        var report = new EventCounter(EventLogs, rules.Rules).Scan(since, cancellationToken);
        output.WriteLine($"Failed sign-ins in the Windows Event Log since {Time(since)} UTC. Numbers only, safe to share.");
        foreach (var source in report)
        {
            output.WriteLine();
            output.WriteLine($"{source.Source.Name}: {source.Source.Log}, event {string.Join(", ", source.Source.EventIds)}");
            WriteSource(source, output);
        }
        return report.Any(s => s.Error is not null) ? Failed : Ok;
    }

    private static void WriteSource(EventSourceReport s, TextWriter o)
    {
        if (s.Error is not null) o.WriteLine($"  Could not be read, or not all of it: {s.Error}");
        if (s.State != EventLogState.Ready)
        {
            o.WriteLine(s.State == EventLogState.Missing ? "  This log doesn't exist here." : "  This log is switched off.");
            return;
        }
        if (s.Error is not null && s.OldestUtc is null) return;
        void Counts(string title, IReadOnlyDictionary<string, long> counts)
        {
            if (counts.Count > 0) o.WriteLine($"  {title,-21}{string.Join(", ", counts.OrderByDescending(c => c.Value).Take(12).Select(c => $"{c.Key}: {N(c.Value)}"))}");
        }
        o.WriteLine($"  {"Log goes back to",-21}{(s.OldestUtc is { } oldest ? Time(oldest) + " UTC" : "nowhere, it is empty")}");
        o.WriteLine($"  {"Failed sign-ins",-21}{N(s.Failures)}");
        if (s.Failures == 0) return;
        Counts("Without an address", s.NoAddress.ToDictionary(c => $"entries with {c.Key} values", c => c.Value));
        Counts("Reasons", s.Reasons);
        Counts("Logon types", s.LogonTypes);
        Counts("Programs", s.Processes);
        o.WriteLine($"  {"Addresses",-21}{N(s.Ips)}, of them private or this computer: {N(s.PrivateIps)}. Most from one address: {N(s.Busiest)}");
        if (s.Rules.Count > 0)
            ReportWriter.Table(o, ["  Rule", "Matches", "Addresses", "Limit reached", "by addresses"], s.Rules.Select(r => new[] { "  " + r.Id, N(r.Hits), N(r.Ips), N(r.Triggers), N(r.TriggerIps) }));
    }
}
