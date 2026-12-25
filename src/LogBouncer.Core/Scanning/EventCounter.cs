using LogBouncer.Core.Detection;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;

namespace LogBouncer.Core.Scanning;

/// <summary>What the rules find in one event log. Only numbers: no addresses and no user names, so it can be shared.</summary>
/// <param name="Error">Why it couldn't be read, or null. The numbers are incomplete then.</param>
/// <param name="OldestUtc">How far back the log goes.</param>
/// <param name="NoAddress">Failed sign-ins that don't say from where, by how many values the entry has.</param>
/// <param name="Reasons">By reason, or "-" when the source doesn't say.</param>
/// <param name="LogonTypes">By Windows logon type, for the sources that have one.</param>
/// <param name="Processes">By program that asked Windows to check the password.</param>
/// <param name="PrivateIps">How many of the addresses are in private ranges or the server itself.</param>
/// <param name="Busiest">Failed sign-ins of the address with the most.</param>
public sealed record EventSourceReport(EventSource Source, EventLogState State, string? Error, DateTime? OldestUtc, long Failures, IReadOnlyDictionary<string, long> NoAddress,
    IReadOnlyDictionary<string, long> Reasons, IReadOnlyDictionary<string, long> LogonTypes, IReadOnlyDictionary<string, long> Processes, int Ips, int PrivateIps, long Busiest,
    IReadOnlyList<EventRuleReport> Rules);

/// <param name="Triggers">How often an address reached the limit.</param>
/// <param name="TriggerIps">How many addresses did.</param>
public sealed record EventRuleReport(string Id, long Hits, int Ips, long Triggers, int TriggerIps);

/// <summary>Counts what event rules find in the event logs as they are now, for <c>logbouncer events</c>. Whom they would ban, an <see cref="EventScanner"/> says.</summary>
public sealed class EventCounter(IEventLogs logs, IReadOnlyList<Rule> rules)
{
    private static readonly NeverBanList Private = new(NeverBanList.Defaults);

    public IReadOnlyList<EventSourceReport> Scan(DateTime? sinceUtc, CancellationToken cancellationToken = default) =>
        [.. EventSources.All.Select(source => Scan(source, sinceUtc, cancellationToken))];

    private EventSourceReport Scan(EventSource source, DateTime? sinceUtc, CancellationToken cancellationToken)
    {
        var own = rules.Where(r => r.Source == source.Name).ToArray();
        var found = own.ToDictionary(r => r, _ => (Hits: 0L, Ips: new HashSet<IpKey>(), Triggers: 0L, TriggerIps: new HashSet<IpKey>()));
        var engine = new RuleEngine(own);
        var hits = new List<RuleHit>();
        var ips = new Dictionary<IpKey, long>();
        var inside = new HashSet<IpKey>();
        SortedDictionary<string, long> noAddress = [], reasons = [], types = [], processes = [];
        static void Add(SortedDictionary<string, long> counts, string key) => counts[key] = counts.GetValueOrDefault(key) + 1;
        var state = EventLogState.Ready;
        DateTime? oldest = null;
        string? error = null;
        var failures = 0L;
        try
        {
            var info = logs.Look(source.Log);
            state = info.State;
            if (state == EventLogState.Ready && info.Newest >= info.Oldest)
            {
                oldest = logs.TimeOf(source.Log, info.Oldest);
                foreach (var raw in logs.Read(source.Log, source.EventIds, 0, sinceUtc))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (raw.TimeUtc < sinceUtc) continue;
                    var kind = source.Interpret(raw, out var e);
                    if (kind == EventKind.Other) continue;
                    failures++;
                    if (e is null) { Add(noAddress, $"{raw.Values.Count}"); continue; }
                    Add(reasons, e.Reason ?? "-");
                    if (e.LogonType is { } type) Add(types, $"{type}");
                    if (e.Process is { } process) Add(processes, process);
                    var ip = IpKey.From(e.ClientIp);
                    ips[ip] = ips.GetValueOrDefault(ip) + 1;
                    if (Private.Contains(e.ClientIp)) inside.Add(ip);
                    engine.Process(e, ip, hits);
                    foreach (var (rule, triggered) in hits)
                    {
                        var r = found[rule];
                        r.Ips.Add(ip);
                        if (triggered) r.TriggerIps.Add(ip);
                        found[rule] = r with { Hits = r.Hits + 1, Triggers = r.Triggers + (triggered ? 1 : 0) };
                    }
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            error = ex.Message;
        }
        return new EventSourceReport(source, state, error, oldest, failures, noAddress, reasons, types, processes, ips.Count, inside.Count, ips.Count == 0 ? 0 : ips.Values.Max(),
            [.. own.Select(r => new EventRuleReport(r.Id, found[r].Hits, found[r].Ips.Count, found[r].Triggers, found[r].TriggerIps.Count))]);
    }
}
