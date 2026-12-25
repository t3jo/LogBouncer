using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Rules;

namespace LogBouncer.Core.Scanning;

/// <summary>What the rules find in one event log.</summary>
/// <param name="WasRead">False: nothing is known, so the report's zeros mean nothing.</param>
/// <param name="Error">Why it couldn't be read, or not all of it. Null when it could.</param>
/// <param name="OldestUtc">How far back the log goes, or null when it is empty or that isn't known.</param>
/// <param name="NoAddress">Failed sign-ins that don't say from where. They count for nobody and aren't in the report.</param>
/// <param name="Report">Its requests are failed sign-ins, and its responses are reasons.</param>
public sealed record EventScan(EventSource Source, EventLogState State, bool WasRead, string? Error, DateTime? OldestUtc, long NoAddress, ScanReport Report);

/// <summary>
/// Runs event rules over the event logs of this computer: the counterpart of <see cref="LogScanner"/>. It changes nothing, and
/// the service isn't involved. Each log has its own ladder of bans, so the result is what the service observes.
/// </summary>
public sealed class EventScanner(IEventLogs logs, IReadOnlyList<Rule> rules, ScanOptions options)
{
    private const int ReportEvery = 1_000;

    /// <summary>One result for each log that the rules read.</summary>
    public IReadOnlyList<EventScan> Scan(IProgress<ScanProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        var sources = EventSources.All.Where(s => rules.Any(r => r.Source == s.Name)).ToArray();
        var before = 0L;
        var scans = new List<EventScan>();
        foreach (var source in sources)
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report(new ScanProgress(scans.Count, sources.Length, before, OfEventLogs: true));
            var scan = Scan(source, count => progress?.Report(new ScanProgress(scans.Count, sources.Length, before + count, OfEventLogs: true)), cancellationToken);
            before += scan.Report.Requests + scan.NoAddress;
            scans.Add(scan);
        }
        return scans;
    }

    private EventScan Scan(EventSource source, Action<long> progress, CancellationToken cancellationToken)
    {
        var tally = new ScanTally([.. rules.Where(r => r.Source == source.Name)], options);
        var state = EventLogState.Ready;
        DateTime? oldest = null, newest = null;
        string? error = null;
        long entries = 0, noAddress = 0;
        try
        {
            var info = logs.Look(source.Log);
            state = info.State;
            if (state == EventLogState.Ready && info.Newest >= info.Oldest)
            {
                oldest = logs.TimeOf(source.Log, info.Oldest);
                newest = logs.TimeOf(source.Log, info.Newest);
                foreach (var raw in logs.Read(source.Log, source.EventIds, 0, options.SinceUtc))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    entries++;
                    if (raw.TimeUtc < options.SinceUtc) continue;
                    var kind = source.Interpret(raw, out var e);
                    if (e is not null) tally.Process(e);
                    else if (kind == EventKind.NoAddress) noAddress++;
                    if (entries % ReportEvery == 0) progress(tally.Events + noAddress);
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            error = ex.Message;
        }
        var wasRead = state == EventLogState.Ready && (error is null || entries > 0);
        return new EventScan(source, state, wasRead, error, oldest, noAddress, tally.Report(wasRead ? 1 : 0, [], HoursOf(oldest, newest)));
    }

    /// <summary>How many hours of the log were read, whether or not somebody failed in them.</summary>
    private int HoursOf(DateTime? oldest, DateTime? newest)
    {
        var from = oldest is null || options.SinceUtc > oldest ? options.SinceUtc : oldest;
        return newest - from is { } read && read > TimeSpan.Zero ? (int)Math.Ceiling(read.TotalHours) : 0;
    }
}
