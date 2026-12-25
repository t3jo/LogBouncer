using System.Net;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;

namespace LogBouncer.Core.Scanning;

/// <summary>What could show that many people share an address.</summary>
public enum SharedSign { Browsers, BrowsersInOneHour, Visits, ActiveHours }

/// <summary>What an address reached: no limit, only those of other rules (sign-ins, floods), or that of an exploit, scanner or injection rule.</summary>
public enum SharedLimit { None, Other, Hostile }

/// <summary>When the sign called an address shared: at its first limit, at least a day before it, at both times, or at neither.</summary>
public enum SharedCall { AtLimit, DayBefore, Both, Neither }

/// <summary>
/// How many addresses look as if many people share them. Only numbers and the ids of rules: no address, browser, referrer, site
/// or file name, so it can be given to others. Keep it that way when something is added.
/// </summary>
/// <param name="FailedFiles">Files that couldn't be read, or not to their end.</param>
/// <param name="SitesWithoutColumns">How many warnings there were about columns that the rules need.</param>
/// <param name="Ips">Addresses that were counted.</param>
/// <param name="NeverBanned">Addresses that weren't: private ones and the server's own.</param>
/// <param name="NoUserAgent">Requests in logs that lack the browser. They are missing in all signs.</param>
/// <param name="NoReferrer">Requests in logs that lack the referrer. They are missing in the visits.</param>
/// <param name="BrowsersAndVisits">Addresses by browsers (rows) and visits (columns), in the groups of these two signs.</param>
/// <param name="AtLimit">What was known when a limit was reached, for addresses with one. Empty when no log has the browser.</param>
/// <param name="Ever">How many addresses the sign called shared at any time, by <see cref="SharedLimit"/>. Empty like <paramref name="AtLimit"/>.</param>
/// <param name="Rules">Each rule whose limit was reached. Those that most often stopped somebody who went on normally come first.</param>
public sealed record SharedReport(DateTime? FromUtc, DateTime? ToUtc, int Files, int FailedFiles, long UnreadableLines, int SitesWithoutColumns, long Requests,
    int Ips, int IPv6, int NeverBanned, bool TooManyIps, long NoUserAgent, long NoReferrer,
    IReadOnlyList<SharedSignReport> Signs, IReadOnlyList<IReadOnlyList<int>> BrowsersAndVisits,
    IReadOnlyList<SharedAtLimit> AtLimit, IReadOnlyList<SharedEver> Ever, IReadOnlyList<SharedRuleReport> Rules);

/// <param name="IsLogged">False when no log has the column. The groups are empty then, not zero.</param>
/// <param name="Traffic">
/// How normal the traffic of the addresses is, over the whole time: tells a provider with one bad customer from an attacker who
/// changes the browser. By <see cref="SharedLimit"/>, then by group, then by <see cref="NormalShares"/>.
/// </param>
public sealed record SharedSignReport(SharedSign Sign, bool IsLogged, IReadOnlyList<SharedGroup> Groups, IReadOnlyList<IReadOnlyList<IReadOnlyList<int>>> Traffic)
{
    /// <summary>Percent of the requests that were answered normally (2xx, 3xx) and match no exploit, scanner or injection rule. Each goes up to the next one.</summary>
    public static IReadOnlyList<int> NormalShares { get; } = [0, 10, 50, 90, 99];
}

/// <param name="From">The group holds addresses from this number up to the next group's.</param>
/// <param name="Reached">How many of them reached the limit of a rule.</param>
/// <param name="Hostile">How many reached the limit of an exploit, scanner or injection rule.</param>
public sealed record SharedGroup(int From, int Ips, int Reached, int Hostile);

/// <summary>
/// Addresses at the first limit they reached, with the 24 hours before it: what the service would know when it bans. With an
/// attack limit, that is the first one of these, even when another came before.
/// </summary>
/// <param name="Limit">Never <see cref="SharedLimit.None"/>.</param>
/// <param name="DayIncomplete">Of them reached within 24 hours of the first request that was read, so requests before may be missing.</param>
/// <param name="Signs">Only those that are logged.</param>
/// <param name="Calls">By <see cref="SharedCall"/>, then by what came in the 24 hours after: nothing, or one of <see cref="SharedSignReport.NormalShares"/>. An address of "Both" is also in the first two.</param>
/// <param name="ActiveHours">Those called shared at the limit, by the groups of <see cref="SharedSign.ActiveHours"/>, then as in <paramref name="Calls"/>.</param>
public sealed record SharedAtLimit(SharedLimit Limit, int Ips, int DayIncomplete, IReadOnlyList<SharedSignAtLimit> Signs,
    IReadOnlyList<IReadOnlyList<int>> Calls, IReadOnlyList<IReadOnlyList<int>> ActiveHours);

/// <param name="Traffic">By the groups of the sign in <see cref="SharedReport.Signs"/>, then by <see cref="SharedSignReport.NormalShares"/>.</param>
public sealed record SharedSignAtLimit(SharedSign Sign, IReadOnlyList<IReadOnlyList<int>> Traffic);

public sealed record SharedEver(SharedLimit Limit, int Ips, int Shared);

/// <summary>Whom a rule would ban, and whether they went on like normal visitors. An address counts for every rule whose limit it reached.</summary>
/// <param name="Shared">Those called shared at any time. Null when no log has the browser.</param>
/// <param name="After">By the requests in the 24 hours after the first time it reached this limit: none, fewer than <see cref="Enough"/>, or one of <see cref="SharedSignReport.NormalShares"/>.</param>
public sealed record SharedRuleReport(string Rule, int Ips, int? Shared, IReadOnlyList<int> After)
{
    /// <summary>Fewer requests say nothing about who sent them: one page is 100% normal.</summary>
    public const int Enough = 10;

    /// <summary>With at least 90% normal requests.</summary>
    public int WentOnNormally => After[^1] + After[^2];
}

/// <summary>
/// Measures by which sign addresses of mobile providers and offices could be recognised, for <c>logbouncer shared</c>. Files are
/// only read.
/// </summary>
public sealed class SharedScanner(IReadOnlyList<Rule> rules, DateTime? sinceUtc)
{
    private const int MaxIps = 2_000_000;

    private static readonly TimeSpan Day = TimeSpan.FromDays(1);

    private static readonly int[] Counts = [0, 1, 2, 3, 5, 10, 20, 50], HourCounts = [0, 1, 2, 3, 5, 10, 20];
    private static readonly int[] Shares = [.. SharedSignReport.NormalShares];
    private static readonly NeverBanList Private = new(NeverBanList.Defaults);

    private readonly MergedLogs _logs = new([.. rules.Where(r => r.Source == EventSources.Iis)], sinceUtc);
    private readonly RuleEngine _engine = new([.. rules.Where(r => r.Source == EventSources.Iis)]);
    private readonly List<RuleHit> _hits = [];
    private readonly Dictionary<IpKey, IpStats> _ips = [];
    private readonly HashSet<IpKey> _own = [];
    private readonly NormalRequests _normal = new([.. rules.Where(r => r.Source == EventSources.Iis)]);
    private readonly SiteVisits _visits = new();
    private string _lastServerIp = "";
    private DateTime? _from, _to;
    private long _requests, _noUserAgent, _noReferrer;
    private bool _tooMany;

    /// <summary>What went wrong. Unlike the report, it can hold names of files and sites.</summary>
    public IReadOnlyList<string> Warnings => _logs.Warnings;

    public SharedReport Scan(IReadOnlyList<string> paths, IProgress<ScanProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        foreach (var request in _logs.Read(paths, progress, cancellationToken)) Process(request);
        return Report();
    }

    private void Process(IisLogEvent e)
    {
        _requests++;
        if (_from is null || e.TimeUtc < _from) _from = e.TimeUtc;
        if (_to is null || e.TimeUtc > _to) _to = e.TimeUtc;
        if (!e.HasUserAgent) _noUserAgent++;
        if (!e.HasReferrer) _noReferrer++;
        if (!e.ServerIp.SequenceEqual(_lastServerIp))
        {
            _lastServerIp = e.ServerIp.ToString();
            if (IPAddress.TryParse(_lastServerIp, out var own)) _own.Add(IpKey.From(own));
        }

        var ip = IpKey.From(e.ClientIp);
        if (!_ips.TryGetValue(ip, out var stats))
        {
            if (_ips.Count >= MaxIps) { _tooMany = true; return; }
            _ips.Add(ip, stats = new IpStats());
        }

        // An hour of this address is over: was it called shared then?
        if (stats.SharedSince == 0 && stats.Traffic.EndedShared(e.TimeUtc)) stats.SharedSince = stats.Traffic.LastHour;

        var limit = SharedLimit.None;
        _engine.Process(e, ip, _hits);
        foreach (var (rule, triggered) in _hits)
        {
            if (triggered && limit != SharedLimit.Hostile) limit = rule.IsHostile ? SharedLimit.Hostile : SharedLimit.Other;
        }

        var normal = _normal.IsNormal(e, _hits);
        stats.Requests++;
        if (normal) stats.Normal++;
        stats.Traffic.Add(e, normal, ip, _visits);

        // Last, so that the request that reached the limit is included.
        if (limit > stats.Limit) stats.First = new FirstLimit(limit, e.TimeUtc, stats);
        else stats.First?.After.Add(e.TimeUtc, normal);
        if (stats.Rules is { } reached)
            foreach (var after in reached.Values) after.Add(e.TimeUtc, normal);
        if (limit == SharedLimit.None) return;
        foreach (var (rule, triggered) in _hits)
            if (triggered) (stats.Rules ??= []).TryAdd(rule, new AfterLimit(e.TimeUtc));
    }

    private SharedReport Report()
    {
        var counted = _ips.Where(p => !_own.Contains(p.Key) && !Private.Contains(p.Key)).ToArray();
        var hasBrowsers = _noUserAgent < _requests;
        var hasVisits = hasBrowsers && _noReferrer < _requests;

        SharedSignReport Sign(SharedSign sign, bool isLogged, int[] from, Func<VisitorCounter, int> valueOf)
        {
            if (!isLogged) return new SharedSignReport(sign, false, [], []);
            var groups = counted.ToLookup(p => GroupOf(from, p.Value.Visitors is { } v ? valueOf(v) : 0), p => p.Value);
            return new SharedSignReport(sign, true, [.. from.Select((n, i) => new SharedGroup(n, groups[i].Count(), groups[i].Count(s => s.Limit != SharedLimit.None), groups[i].Count(s => s.Limit == SharedLimit.Hostile)))],
                [.. Enum.GetValues<SharedLimit>().Select(limit => from.Select((_, i) => TrafficOf(groups[i].Where(s => s.Limit == limit))).ToArray())]);
        }

        var both = Counts.Select(_ => new int[Counts.Length]).ToArray();
        foreach (var (_, stats) in counted) both[GroupOf(Counts, stats.Visitors?.Browsers ?? 0)][GroupOf(Counts, stats.Visitors?.Visits ?? 0)]++;

        return new SharedReport(_from, _to, _logs.Files, _logs.Failed, _logs.Malformed + _logs.TooLong, _logs.ColumnWarnings, _requests,
            counted.Length, counted.Count(p => p.Key.IsIPv6), _ips.Count - counted.Length, _tooMany, _noUserAgent, _noReferrer,
            [
                Sign(SharedSign.Browsers, hasBrowsers, Counts, v => v.Browsers),
                Sign(SharedSign.BrowsersInOneHour, hasBrowsers, Counts, v => v.BrowsersInOneHour),
                Sign(SharedSign.Visits, hasVisits, Counts, v => v.Visits),
                Sign(SharedSign.ActiveHours, hasBrowsers, HourCounts, v => v.ActiveHours),
            ],
            hasVisits ? both : [],
            hasBrowsers ? [AtLimit(SharedLimit.Other), AtLimit(SharedLimit.Hostile)] : [],
            hasBrowsers ? [.. Enum.GetValues<SharedLimit>().Select(limit => Ever(limit, [.. counted.Where(p => p.Value.Limit == limit).Select(p => p.Value)]))] : [],
            [.. counted.Where(p => p.Value.Rules is not null).SelectMany(p => p.Value.Rules!.Select(r => (Rule: r.Key, After: r.Value, Stats: p.Value))).GroupBy(x => x.Rule)
                .Select(g => new SharedRuleReport(g.Key.Id, g.Count(), hasBrowsers ? g.Count(x => x.Stats.WasEverShared) : null, RuleAfter(g.Select(x => x.After))))
                .OrderByDescending(r => r.WentOnNormally).ThenByDescending(r => r.Ips).ThenBy(r => r.Rule, StringComparer.Ordinal)]);

        SharedAtLimit AtLimit(SharedLimit limit)
        {
            FirstLimit[] all = [.. counted.Select(p => p.Value.First).OfType<FirstLimit>().Where(f => f.Limit == limit)];
            SharedSignAtLimit Sign(SharedSign sign, int[] from, Func<VisitorsNow, int> valueOf) =>
                new(sign, Table(all, from.Length, f => GroupOf(from, valueOf(f.Visitors)), Shares.Length, f => GroupOf(Shares, f.NormalShare)));
            int[] After(Func<FirstLimit, bool> isCalled) => Table(all.Where(isCalled), 1, _ => 0, 1 + Shares.Length, AfterOf)[0];

            return new SharedAtLimit(limit, all.Length, all.Count(f => f.TimeUtc - _from < Day),
                [
                    Sign(SharedSign.Browsers, Counts, v => v.Browsers),
                    .. hasVisits ? [Sign(SharedSign.Visits, Counts, v => v.Visits)] : Array.Empty<SharedSignAtLimit>(),
                    Sign(SharedSign.ActiveHours, HourCounts, v => v.ActiveHours),
                ],
                [After(f => f.IsShared), After(f => f.WasShared), After(f => f.IsShared && f.WasShared), After(f => !f.IsShared && !f.WasShared)],
                Table(all.Where(f => f.IsShared), HourCounts.Length, f => GroupOf(HourCounts, f.Visitors.ActiveHours), 1 + Shares.Length, AfterOf));
        }
    }

    private static SharedEver Ever(SharedLimit limit, IpStats[] ips) =>
        new(limit, ips.Length, ips.Count(s => s.WasEverShared));

    private static int AfterOf(FirstLimit f) => f.After.Requests == 0 ? 0 : 1 + GroupOf(Shares, f.After.NormalShare);

    private static int[] RuleAfter(IEnumerable<AfterLimit> addresses)
    {
        var counts = new int[2 + Shares.Length];
        foreach (var a in addresses) counts[a.Requests == 0 ? 0 : a.Requests < SharedRuleReport.Enough ? 1 : 2 + GroupOf(Shares, a.NormalShare)]++;
        return counts;
    }

    private static int[][] Table(IEnumerable<FirstLimit> addresses, int rows, Func<FirstLimit, int> rowOf, int columns, Func<FirstLimit, int> columnOf)
    {
        var table = Enumerable.Range(0, rows).Select(_ => new int[columns]).ToArray();
        foreach (var f in addresses) table[rowOf(f)][columnOf(f)]++;
        return table;
    }

    private static int[] TrafficOf(IEnumerable<IpStats> ips)
    {
        var counts = new int[Shares.Length];
        foreach (var s in ips) counts[GroupOf(Shares, (int)(s.Normal * 100 / s.Requests))]++;
        return counts;
    }

    private static int GroupOf(int[] from, int value) => Array.FindLastIndex(from, n => value >= n);

    private sealed class IpStats
    {
        public readonly AddressTraffic Traffic = new();
        public VisitorCounter? Visitors => Traffic.Visitors;
        public FirstLimit? First;

        /// <summary>Every rule whose limit it reached, from the first time on. Null for nearly all addresses.</summary>
        public Dictionary<Rule, AfterLimit>? Rules;
        public long Requests, Normal;

        /// <summary>The first clock hour that ended with the address called shared, or 0.</summary>
        public int SharedSince;

        public SharedLimit Limit => First?.Limit ?? SharedLimit.None;

        /// <summary>For the report: the hour that isn't over counts as well.</summary>
        public bool WasEverShared => SharedSince != 0 || First is { IsShared: true } || Traffic.IsSharedAt(Traffic.LastHour);
    }

    /// <summary>What was known when an address reached its first limit, and what it did in the 24 hours after.</summary>
    private sealed class FirstLimit
    {
        public readonly SharedLimit Limit;
        public readonly DateTime TimeUtc;
        public readonly VisitorsNow Visitors;
        public readonly int NormalShare;

        /// <summary>Called shared at that moment.</summary>
        public readonly bool IsShared;

        /// <summary>Called shared at least a day before: nothing of the 24 hours before the limit counted for it.</summary>
        public readonly bool WasShared;

        public readonly AfterLimit After;

        public FirstLimit(SharedLimit limit, DateTime timeUtc, IpStats stats)
        {
            var hour = stats.Traffic.LastHour;
            (Limit, TimeUtc, After) = (limit, timeUtc, new AfterLimit(timeUtc));
            Visitors = stats.Visitors?.At(hour) ?? default;
            NormalShare = stats.Traffic.NormalShareAt(hour);
            IsShared = SharedAddressSign.Fits(Visitors, NormalShare);
            WasShared = stats.SharedSince != 0 && stats.SharedSince <= hour - TrafficCounter.Hours;
        }
    }

    /// <summary>The 24 hours after a limit was reached, without the request that reached it.</summary>
    private sealed class AfterLimit(DateTime timeUtc)
    {
        private long _normal;

        public long Requests { get; private set; }
        public int NormalShare => (int)(_normal * 100 / Requests);

        public void Add(DateTime requestUtc, bool isNormal)
        {
            if (requestUtc - timeUtc >= Day) return;
            Requests++;
            if (isNormal) _normal++;
        }
    }
}
