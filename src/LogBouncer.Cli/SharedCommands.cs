using LogBouncer.Core.Detection;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;

namespace LogBouncer.Cli;

/// <summary>"logbouncer shared": by which sign shared addresses could be recognised, in numbers.</summary>
internal static partial class CommandLine
{
    private static int Shared(string[] args, TextWriter output, TextWriter error, bool showProgress, CancellationToken cancellationToken)
    {
        string? path = null, rulesPath = null;
        DateTime? since = null;
        for (var i = 0; i < args.Length; i++)
        {
            string Value() => i + 1 < args.Length ? args[++i] : throw new UsageException($"{args[i]} needs a value.");
            switch (args[i])
            {
                case "--since": since = ParseSince(Value(), DateTime.UtcNow); break;
                case "--rules": rulesPath = Value(); break;
                case var option when option.StartsWith('-'): throw new UsageException($"Unknown option: {option}");
                case var value when path is null: path = value; break;
                default: throw new UsageException($"Unexpected: {args[i]}");
            }
        }
        if (path is null) throw new UsageException("Say which folder or file to read.");
        if (!Directory.Exists(path) && !File.Exists(path)) throw new UsageException($"Not found: {path}");

        var rules = rulesPath is null ? RuleLoader.LoadDefaults() : LoadRules(rulesPath);
        WriteProblems(rules.Problems, error);
        if (rules.HasErrors)
        {
            error.WriteLine("The rules have errors. Nothing was read.");
            return Failed;
        }

        var scanner = new SharedScanner(rules.Rules, since);
        var progress = showProgress ? new ConsoleProgress(error) : null;
        var report = scanner.Scan([path], progress, cancellationToken);
        progress?.Clear();
        if (scanner.Warnings.Count > 0)
        {
            error.WriteLine("Only for you, because these lines can name files and sites:");
            foreach (var warning in scanner.Warnings) error.WriteLine("- " + warning);
            error.WriteLine();
        }
        WriteShared(report, output);
        return report.FailedFiles > 0 ? Failed : Ok;
    }

    private static void WriteShared(SharedReport r, TextWriter o)
    {
        o.WriteLine($"logbouncer {Version}: addresses that many people may share. Only numbers and names of rules, safe to share.");
        o.WriteLine();
        void Line(string title, string text) => o.WriteLine($"{title,-21}{text}");
        if (r.FromUtc is { } from && r.ToUtc is { } to) Line("Period", $"{Time(from)} to {Time(to)} UTC");
        Line("Files", N(r.Files) + (r.FailedFiles > 0 ? $". Not read, or not completely: {N(r.FailedFiles)}. The numbers are incomplete" : ""));
        Line("Requests", N(r.Requests) + (r.UnreadableLines > 0 ? $". Lines that could not be read: {N(r.UnreadableLines)}" : ""));
        if (r.Requests == 0)
        {
            o.WriteLine("No requests found. Check the folder, and that IIS logs in W3C format.");
            return;
        }
        Line("Addresses", $"{N(r.Ips)}, of them IPv6 networks: {N(r.IPv6)}");
        Line("Left out", $"{N(r.NeverBanned)} addresses that are never banned: private ones and the server's own");
        if (r.TooManyIps) o.WriteLine("There were more addresses than can be counted. The rest is missing.");
        if (r.NoUserAgent > 0) o.WriteLine($"The browser isn't logged for {N(r.NoUserAgent)} requests. They are missing in all tables.");
        if (r.NoReferrer > 0) o.WriteLine($"The referrer isn't logged for {N(r.NoReferrer)} requests. They are missing in the visits.");
        if (r.SitesWithoutColumns > 0) o.WriteLine($"Some rules can't find everything, because a column they read isn't logged. Warnings: {N(r.SitesWithoutColumns)}");
        o.WriteLine();
        o.WriteLine("Each address counts with its busiest 24 hours, and only with normal answers to browsers.");

        foreach (var sign in r.Signs)
        {
            var title = Title(sign.Sign);
            o.WriteLine();
            if (!sign.IsLogged) o.WriteLine($"{title}: not logged");
            else ReportWriter.Table(o, [title, "Addresses", "Reached a limit", "Exploit, scanner or injection"],
                sign.Groups.Select((g, i) => new[] { Range(sign.Groups, i), N(g.Ips).PadLeft(9), N(g.Reached).PadLeft(15), N(g.Hostile).PadLeft(29) }));
        }

        if (r.Signs.Any(s => s.IsLogged)) WriteTraffic(r, o);
        if (r.BrowsersAndVisits.Count > 0) WriteBrowsersAndVisits(r, o);
        WriteAtLimit(r, o);
        WriteRules(r, o);
    }

    /// <summary>Which rules stop normal visitors: the ones to look at before they ban.</summary>
    private static void WriteRules(SharedReport r, TextWriter o)
    {
        o.WriteLine();
        o.WriteLine("By rule: the addresses that reached its limit, by how normal the 24 hours after the first time were");
        if (r.Rules.Count == 0)
        {
            o.WriteLine("No address reached the limit of a rule.");
            return;
        }
        o.WriteLine($"An address counts for every rule it reached. The share is shown only from {SharedRuleReport.Enough} requests on.");
        o.WriteLine("Sign-in pages often answer a wrong password with 200, so for those rules normal requests prove little.");
        o.WriteLine();
        ReportWriter.Table(o, ["Rule", "Addresses", "Called shared", "Nothing".PadLeft(11), $"1 to {SharedRuleReport.Enough - 1}".PadLeft(11), .. ShareTitles().Select(t => t.PadLeft(11))],
            r.Rules.Select(x => new[] { x.Rule, N(x.Ips).PadLeft(9), (x.Shared is { } shared ? N(shared) : "not logged").PadLeft(13) }.Concat(Numbers(x.After)).ToArray()));
    }

    private static void WriteBrowsersAndVisits(SharedReport r, TextWriter o)
    {
        var groups = r.Signs[0].Groups;
        string[] ranges = [.. groups.Select((_, i) => Range(groups, i))];
        o.WriteLine();
        o.WriteLine("Addresses by browsers (down) and visits (across), both in 24 hours");
        ReportWriter.Table(o, ["", .. ranges.Select(x => x.PadLeft(10))], r.BrowsersAndVisits.Select((row, i) => new[] { ranges[i] }.Concat(row.Select(n => N(n).PadLeft(10))).ToArray()));
    }

    /// <summary>Only for addresses that could be shared: the others would fill the tables and say nothing.</summary>
    private const int FewestOfSign = 5;

    private static void WriteTraffic(SharedReport r, TextWriter o)
    {
        o.WriteLine();
        o.WriteLine($"How much of their traffic is normal: addresses with {FewestOfSign} or more of a sign, by the share of requests");
        o.WriteLine("with a normal answer (2xx, 3xx) that match no exploit, scanner or injection rule. Over the whole period.");
        foreach (var limit in Enum.GetValues<SharedLimit>())
        {
            o.WriteLine();
            o.WriteLine(Title(limit));
            WriteShares(o, r, r.Signs.Where(s => s.IsLogged).Select(s => (s.Sign, s.Traffic[(int)limit])));
        }
    }

    private static void WriteShares(TextWriter o, SharedReport r, IEnumerable<(SharedSign Sign, IReadOnlyList<IReadOnlyList<int>> Traffic)> signs) =>
        ReportWriter.Table(o, ["Normal requests", .. ShareTitles().Select(t => t.PadLeft(11))], signs.SelectMany(s =>
        {
            var groups = r.Signs.Single(x => x.Sign == s.Sign).Groups;
            return groups.Select((g, i) => (g.From, Cells: new[] { $"{Title(s.Sign)}: {Range(groups, i)}" }.Concat(Numbers(s.Traffic[i])).ToArray())).Where(x => x.From >= FewestOfSign).Select(x => x.Cells);
        }));

    /// <summary>What the service would know when it bans, and what the address did next.</summary>
    private static void WriteAtLimit(SharedReport r, TextWriter o)
    {
        o.WriteLine();
        if (r.AtLimit.Count == 0)
        {
            o.WriteLine("At the first limit: not logged");
            return;
        }
        o.WriteLine("At the first limit: what the service would know at that moment, from the 24 hours before it.");
        o.WriteLine($"\"Called shared\" means at least {SharedAddressSign.NormalShare}% normal requests, {SharedAddressSign.ActiveHours} active hours, and {SharedAddressSign.Browsers} browsers or {SharedAddressSign.Visits} visits.");
        if (r.Signs.Any(s => s is { Sign: SharedSign.Visits, IsLogged: false })) o.WriteLine("The visits aren't logged, so only the browsers count for it.");

        string[] after = ["Nothing".PadLeft(11), .. ShareTitles().Select(t => t.PadLeft(11))];
        foreach (var at in r.AtLimit)
        {
            o.WriteLine();
            o.WriteLine($"{Title(at.Limit)}: {N(at.Ips)}");
            if (at.Ips == 0) continue;
            if (at.DayIncomplete > 0) o.WriteLine($"Within 24 hours of the first request that was read, so requests before may be missing: {N(at.DayIncomplete)}");
            o.WriteLine();
            WriteShares(o, r, at.Signs.Select(s => (s.Sign, s.Traffic)));
            o.WriteLine();
            o.WriteLine("Whom it called shared, by how normal the 24 hours after the limit were");
            ReportWriter.Table(o, ["Called shared", "Addresses", .. after], at.Calls.Select((row, i) => new[] { Title((SharedCall)i), N(row.Sum()).PadLeft(9) }.Concat(Numbers(row)).ToArray()));
            if (at.Calls[(int)SharedCall.AtLimit].Sum() == 0) continue;
            var hours = r.Signs.Single(s => s.Sign == SharedSign.ActiveHours).Groups;
            o.WriteLine();
            o.WriteLine("Those called shared at the limit, by their active hours before it");
            ReportWriter.Table(o, ["Active hours of 24", "Addresses", .. after], at.ActiveHours.Select((row, i) => new[] { Range(hours, i), N(row.Sum()).PadLeft(9) }.Concat(Numbers(row)).ToArray()));
        }

        o.WriteLine();
        o.WriteLine("Called shared at any time");
        ReportWriter.Table(o, ["", "Addresses", "Called shared"], r.Ever.Select(e => new[] { Title(e.Limit), N(e.Ips).PadLeft(9), N(e.Shared).PadLeft(13) }));
    }

    private static string[] ShareTitles()
    {
        var shares = SharedSignReport.NormalShares;
        return [.. shares.Select((from, i) => i == 0 ? $"under {shares[1]}%" : i == shares.Count - 1 ? $"{from}% or more" : $"{from} to {shares[i + 1] - 1}%")];
    }

    private static IEnumerable<string> Numbers(IReadOnlyList<int> row) => row.Select(n => N(n).PadLeft(11));

    private static string Title(SharedLimit limit) => limit switch
    {
        SharedLimit.None => "Reached no limit",
        SharedLimit.Other => "Reached only a limit for sign-ins, floods or another group",
        _ => "Reached the limit of an exploit, scanner or injection rule",
    };

    private static string Title(SharedCall call) => call switch
    {
        SharedCall.AtLimit => "At the limit",
        SharedCall.DayBefore => "A day or more before",
        SharedCall.Both => "Both of these",
        _ => "Neither",
    };

    private static string Title(SharedSign sign) => sign switch
    {
        SharedSign.Browsers => "Browsers in 24 hours",
        SharedSign.BrowsersInOneHour => "Browsers in one hour",
        SharedSign.Visits => "Visits in 24 hours",
        _ => "Active hours of 24",
    };

    private static string Range(IReadOnlyList<SharedGroup> groups, int i) =>
        i == groups.Count - 1 ? $"{groups[i].From} or more" : groups[i + 1].From == groups[i].From + 1 ? $"{groups[i].From}" : $"{groups[i].From} to {groups[i + 1].From - 1}";
}
