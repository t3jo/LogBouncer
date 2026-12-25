using System.Net;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Scanning;

/// <summary>
/// Counts what rules find in a series of events, and whom they would have banned. The events must come in time order, or as
/// their log has them. Everything it counts has one ladder of bans, as in the service: one tally for all IIS logs, one for each event log.
/// </summary>
/// <param name="shared">Recognises shared addresses. Null for event logs, which can't show it.</param>
internal sealed class ScanTally(IReadOnlyList<Rule> rules, ScanOptions options, SharedAddresses? shared = null)
{
    private const int MinCallerHours = 3;
    private const int MinCallerRequests = 100;
    private const int MinFailingHours = 6;
    internal const int MaxIps = 2_000_000;

    private readonly RuleEngine _engine = new(rules);
    private readonly List<RuleHit> _hits = [];
    private readonly BanSimulator _bans = new();
    private readonly IpMasker _masker = new();
    private readonly Dictionary<IpKey, IpStats> _ips = [];
    private readonly Dictionary<Rule, RuleStats> _rules = rules.ToDictionary(r => r, _ => new RuleStats());
    private readonly HashSet<long> _hours = [];

    /// <summary>Addresses of the server itself. Sites that call each other through a public address show up as clients, and
    /// banning one would cut the server off from itself.</summary>
    private readonly HashSet<IpKey> _own = [];
    private DateTime? _from, _to;

    public long Events { get; private set; }

    public void SeenAsServer(IPAddress address) => _own.Add(IpKey.From(address));

    public void Process(ILogEvent e)
    {
        Events++;
        if (_from is null || e.TimeUtc < _from) _from = e.TimeUtc;
        if (_to is null || e.TimeUtc > _to) _to = e.TimeUtc;
        var hour = e.TimeUtc.Ticks / TimeSpan.TicksPerHour;
        _hours.Add(hour);

        var ip = IpKey.From(e.ClientIp);
        if (!_ips.TryGetValue(ip, out var stats))
        {
            stats = new IpStats();
            if (_ips.Count < MaxIps) _ips.Add(ip, stats);
        }
        stats.Requests++;
        if (hour > stats.LastHour) { stats.LastHour = hour; stats.Hours++; }
        var status = e.GetNumber("status") ?? 0;
        if (status >= 400) stats.Errors++;
        stats.UserAgent ??= e is IisLogEvent request ? Printable.Clean(request.UserAgent, 60) : "";

        _engine.Process(e, ip, _hits);
        if (e is IisLogEvent page) shared?.Add(page, ip, _hits);
        foreach (var (rule, triggered) in _hits)
        {
            var ruleStats = _rules[rule];
            ruleStats.Hits++;
            ruleStats.Ips.Add(ip);
            var kind = e is WindowsLogEvent logon ? logon.Reason : status is >= 100 and < 600 ? $"{status / 100}xx" : "other";
            if (kind is not null) ruleStats.Responses[kind] = ruleStats.Responses.GetValueOrDefault(kind) + 1;
            if (rule.IsHostile) stats.Hostile = true;
            if (!triggered) continue;

            ruleStats.Triggers++;
            if (!stats.Rules.Contains(rule.Id)) stats.Rules.Add(rule.Id);
            if (options.NeverBan.Contains(e.ClientIp)) { stats.Protected = true; continue; }
            if (_bans.Trigger(ip, rule, e.TimeUtc) is not { } ban) continue;
            stats.Bans++;
            stats.Danger = Math.Max(stats.Danger, DangerOf(rule.Group));
            stats.LastBan = ban.FromUtc;
            if (ban.Length > stats.Longest) stats.Longest = ban.Length;
            if (stats.Bans > 1) continue;
            stats.FirstBan = ban.FromUtc;
            stats.Site = e.Site;
            stats.Evidence = Evidence.Describe(e, rule, options.Mask);
        }
    }

    /// <param name="hoursRead">For failed sign-ins: how many hours the log covers. They are too few to tell a steady sender by their number.</param>
    public ScanReport Report(int files, IReadOnlyList<string> warnings, int? hoursRead = null)
    {
        if (_ips.Count >= MaxIps) warnings = [.. warnings, Texts.Get("Scan_TooManyIps", $"{MaxIps}")];

        string Name(IpKey ip) => options.Mask ? _masker.Mask(ip) : ip.ToString();
        Caller ToCaller(KeyValuePair<IpKey, IpStats> p) => new(Name(p.Key), p.Value.Requests, p.Value.Hours,
            Math.Round((double)p.Value.Errors / p.Value.Requests, 3), options.Mask ? Evidence.Scrub(p.Value.UserAgent ?? "") : p.Value.UserAgent ?? "", p.Value.Rules);

        var banned = _ips.Where(p => p.Value.Bans > 0 && !_own.Contains(p.Key)).ToArray();
        var steadyHours = hoursRead is { } read ? Math.Max(MinFailingHours, read / 4) : Math.Max(MinCallerHours, _hours.Count / 4);
        bool IsSteady(IpStats s) => s.Hours >= steadyHours && (hoursRead is not null || s.Requests >= MinCallerRequests);
        return new ScanReport
        {
            FromUtc = _from, ToUtc = _to, Files = files, Requests = Events, UniqueIps = _ips.Count, Masked = options.Mask, KnowsShared = shared?.SinceUtc is not null,
            Warnings = warnings,
            Rules = [.. rules.Select(r => (Rule: r, Stats: _rules[r])).Where(x => x.Stats.Hits > 0)
                .OrderByDescending(x => x.Stats.Triggers).ThenByDescending(x => x.Stats.Hits)
                .Select(x => new RuleSummary(x.Rule.Id, x.Rule.Group, x.Rule.Description, x.Stats.Hits, x.Stats.Ips.Count, x.Stats.Triggers, x.Stats.Responses))],
            WouldBanIps = banned.Length,
            WouldBan = [.. banned.OrderByDescending(p => p.Value.Danger).ThenByDescending(p => p.Value.Longest).ThenByDescending(p => p.Value.Bans).ThenByDescending(p => p.Value.Requests).Take(options.Top)
                .Select(p => new WouldBan(Name(p.Key), p.Value.Bans, Durations.Format(p.Value.Longest), p.Value.FirstBan, p.Value.LastBan, p.Value.Requests, p.Value.Rules, p.Value.Site, p.Value.Evidence, p.Value.Hours, IsSteady(p.Value), shared?.IsShared(p.Key) == true))],
            Protected = [.. _ips.Where(p => p.Value.Rules.Count > 0 && (p.Value.Protected || _own.Contains(p.Key))).OrderByDescending(p => p.Value.Requests).Take(options.Top)
                .Select(p => new ProtectedIp(Name(p.Key), p.Value.Requests, p.Value.Rules, Texts.Get(_own.Contains(p.Key) ? "Skip_OwnAddress" : "Skip_NeverBan")))],
            TopIps = [.. _ips.OrderByDescending(p => p.Value.Requests).Take(options.Top).Select(ToCaller)],
            BusyCallers = [.. _ips.Where(p => !p.Value.Hostile && IsSteady(p.Value) && !_own.Contains(p.Key))
                .OrderByDescending(p => p.Value.Requests).Take(options.Top).Select(ToCaller)],
        };
    }

    private static int DangerOf(string group) => group switch { "exploit" => 5, "injection" => 4, "scanner" => 3, "login" => 2, "flood" => 0, _ => 1 };

    private sealed class IpStats
    {
        public long Requests, Errors, LastHour;
        public int Hours, Bans, Danger;
        public string? UserAgent;
        public bool Hostile, Protected;
        public readonly List<string> Rules = [];
        public TimeSpan Longest;
        public DateTime FirstBan, LastBan;
        public string Site = "", Evidence = "";
    }

    private sealed class RuleStats
    {
        public long Hits, Triggers;
        public readonly HashSet<IpKey> Ips = [];
        public readonly SortedDictionary<string, long> Responses = new(StringComparer.Ordinal);
    }
}
