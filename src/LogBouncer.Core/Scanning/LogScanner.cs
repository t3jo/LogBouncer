using System.Net;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Scanning;

public sealed record ScanOptions
{
    /// <summary>Skip requests before this time.</summary>
    public DateTime? SinceUtc { get; init; }

    public NeverBanList NeverBan { get; init; } = new(NeverBanList.Defaults);

    /// <summary>Hide IPs, and identifying parts of paths.</summary>
    public bool Mask { get; init; }

    /// <summary>Longest list in the report.</summary>
    public int Top { get; init; } = 25;
}

/// <param name="OfEventLogs">The numbers are event logs and failed sign-ins, not files and requests.</param>
public readonly record struct ScanProgress(int FilesDone, int Files, long Requests, bool OfEventLogs = false);

/// <summary>
/// Runs rules over existing log files. Files are only read, all together in time order: see <see cref="MergedLogs"/>.
/// </summary>
public sealed class LogScanner
{
    private readonly IReadOnlyList<Rule> _rules;
    private readonly ScanOptions _options;

    /// <summary>A rule for event logs would find nothing here, which looks like an answer.</summary>
    private readonly IReadOnlyList<Rule> _iisRules;

    private readonly SharedAddresses _shared = new(ScanTally.MaxIps);
    private readonly ScanTally _tally;
    private string _lastServerIp = "";

    public LogScanner(IReadOnlyList<Rule> rules, ScanOptions options)
    {
        (_rules, _options, _iisRules) = (rules, options, [.. rules.Where(r => r.Source == EventSources.Iis)]);
        _shared.UseRules(_iisRules);
        _tally = new ScanTally(_iisRules, options, _shared);
    }

    /// <summary>All shared addresses in the logs, also those no rule found: an event log can hold them too.</summary>
    public IReadOnlySet<string> SharedIps => _shared.Shared.Select(ip => ip.ToString()).ToHashSet();

    /// <summary>Scans a .log file, or every .log file below a folder.</summary>
    public ScanReport Scan(string path, IProgress<ScanProgress>? progress = null, CancellationToken cancellationToken = default) => Scan([path], progress, cancellationToken);

    public ScanReport Scan(IReadOnlyList<string> paths, IProgress<ScanProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        var logs = new MergedLogs(_iisRules, _options.SinceUtc);
        foreach (var request in logs.Read(paths, progress, cancellationToken)) Process(request);

        var warnings = logs.Warnings;
        if (_rules.Count > _iisRules.Count) warnings.Add(Texts.Get("Scan_EventRules", $"{_rules.Count - _iisRules.Count}"));
        if (logs.Malformed > 0) warnings.Add(Texts.Get("Scan_Malformed", $"{logs.Malformed}"));
        if (logs.TooLong > 0) warnings.Add(Texts.Get("Scan_TooLong", $"{logs.TooLong}"));
        return _tally.Report(logs.Files, warnings);
    }

    private void Process(IisLogEvent e)
    {
        if (!e.ServerIp.SequenceEqual(_lastServerIp))
        {
            _lastServerIp = e.ServerIp.ToString();
            if (IPAddress.TryParse(_lastServerIp, out var own)) _tally.SeenAsServer(own);
        }
        _tally.Process(e);
    }
}
