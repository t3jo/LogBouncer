using System.Globalization;
using LogBouncer.Core.Scanning;

namespace LogBouncer.Cli;

/// <summary>A scan report as plain text.</summary>
internal static class ReportWriter
{
    public static void Write(ScanReport r, TextWriter o)
    {
        o.WriteLine($"{Count(r.Requests, "request")} from {Count(r.UniqueIps, "IP")} in {Count(r.Files, "file")}");
        if (r.FromUtc is { } from && r.ToUtc is { } to) o.WriteLine($"{Time(from)} to {Time(to)} UTC");
        if (r.Requests == 0) o.WriteLine("No requests found. Check the folder, and that IIS logs in W3C format.");

        if (r.Warnings.Count > 0)
        {
            Title(o, "Warnings");
            foreach (var warning in r.Warnings) o.WriteLine("- " + warning);
        }
        if (r.Requests == 0) return;

        Title(o, "Rules that matched");
        // A flood rule matches nearly every request, so it says something only once an IP reaches its limit.
        var matched = r.Rules.Where(x => x.Group != "flood" || x.Triggers > 0).ToArray();
        if (matched.Length == 0) o.WriteLine("None.");
        else
        {
            Table(o, ["Rule", "Group", "Requests", "IPs", "Limit reached", "Responses"], matched.Select(x => new[]
            {
                x.Id, x.Group, N(x.Hits), N(x.Ips), N(x.Triggers), string.Join("  ", x.Responses.Select(p => $"{p.Key}: {N(p.Value)}")),
            }));
            if (matched.Any(x => x.Group is "exploit" or "injection"))
            {
                o.WriteLine();
                o.WriteLine("A match is an attempt. The response code doesn't show whether it worked: check the server itself.");
            }
        }

        Title(o, $"IPs that would have been banned: {N(r.WouldBanIps)}{(r.WouldBanIps > r.WouldBan.Count ? $" (first {r.WouldBan.Count})" : "")}");
        if (r.WouldBan.Count == 0) o.WriteLine("None.");
        foreach (var b in r.WouldBan)
        {
            o.WriteLine($"{b.Ip}  {Count(b.Bans, "ban")}, longest {b.LongestBan}, {Count(b.Requests, "request")}, {string.Join(", ", b.Rules)}{(b.Steady ? $"  STEADY CALLER: active in {Count(b.ActiveHours, "hour")}" : "")}");
            o.WriteLine($"    {Time(b.FirstUtc)}  {b.Site}  {b.Evidence}");
        }

        if (r.Protected.Count > 0)
        {
            Title(o, "Reached a limit, but never banned");
            Table(o, ["IP", "Requests", "Why not banned", "Rules"], r.Protected.Select(p => new[] { p.Ip, N(p.Requests), p.Reason, string.Join(", ", p.Rules) }));
        }

        Title(o, "Steady callers without attacks: check these for the never-ban list");
        if (r.BusyCallers.Count == 0) o.WriteLine("None.");
        else Callers(o, r.BusyCallers);

        Title(o, "Most requests");
        Callers(o, r.TopIps);
    }

    public static void Write(CallerReport r, TextWriter o)
    {
        foreach (var warning in r.Warnings) o.WriteLine("- " + warning);
        if (r.FromUtc is not { } from || r.ToUtc is not { } to)
        {
            o.WriteLine($"No requests from {r.Ip}.");
            return;
        }
        o.WriteLine($"{r.Ip}: {Count(r.Requests, "request")} in {Count(r.ActiveHours, "hour")}, {Time(from)} to {Time(to)} UTC");
        void List(string title, IReadOnlyList<CallerCount> counts)
        {
            Title(o, title);
            Table(o, ["Requests", ""], counts.Select(c => new[] { N(c.Requests).PadLeft(10), c.Text.Length == 0 ? "(none)" : c.Text }));
        }
        List("Sites", r.Sites);
        List("Pages", r.Paths);
        List("Methods", r.Methods);
        List("Status codes", r.Statuses);
        List("User agents", r.UserAgents);
        Title(o, "Requests by hour of the day (UTC)");
        Table(o, ["Hour", "Requests"], r.ByHour.Select((n, hour) => new[] { $"{hour:00}", N(n) }));
    }

    private static void Callers(TextWriter o, IReadOnlyList<Caller> callers) =>
        Table(o, ["IP", "Requests", "Hours active", "Errors", "Would be banned by", "User agent"], callers.Select(c => new[]
        {
            c.Ip, N(c.Requests), N(c.ActiveHours), Inv($"{c.ErrorShare * 100:0}%"), c.Rules.Count == 0 ? "-" : string.Join(", ", c.Rules), c.UserAgent,
        }));

    public static void Table(TextWriter o, string[] header, IEnumerable<string[]> rows)
    {
        var all = rows.Prepend(header).ToArray();
        var widths = header.Select((_, i) => all.Max(row => row[i].Length)).ToArray();
        foreach (var row in all) o.WriteLine(string.Join("  ", row.Select((cell, i) => i == row.Length - 1 ? cell : cell.PadRight(widths[i]))));
    }

    private static void Title(TextWriter o, string text)
    {
        o.WriteLine();
        o.WriteLine(text);
        o.WriteLine(new string('-', text.Length));
    }

    private static string Count(long n, string noun) => N(n) + " " + noun + (n == 1 ? "" : "s");
    private static string N(long value) => value.ToString("N0", CultureInfo.InvariantCulture);
    private static string Time(DateTime t) => t.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    private static string Inv(FormattableString text) => text.ToString(CultureInfo.InvariantCulture);
}
