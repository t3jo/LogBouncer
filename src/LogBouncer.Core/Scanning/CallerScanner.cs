using System.Text.Json;
using System.Text.Json.Serialization;
using LogBouncer.Core.Net;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Scanning;

/// <summary>What one IP does, to find out who it is before a rule bans it. Safe to show, like a <see cref="ScanReport"/>.</summary>
/// <param name="Paths">Without query values.</param>
/// <param name="ByHour">Requests in each hour of the day, UTC: 24 numbers.</param>
/// <param name="ActiveHours">Clock hours with at least one request, over the whole time.</param>
public sealed record CallerReport(string Ip, DateTime? FromUtc, DateTime? ToUtc, long Requests, int ActiveHours, IReadOnlyList<CallerCount> Sites, IReadOnlyList<CallerCount> Paths,
    IReadOnlyList<CallerCount> Methods, IReadOnlyList<CallerCount> Statuses, IReadOnlyList<CallerCount> UserAgents, IReadOnlyList<long> ByHour, IReadOnlyList<string> Warnings)
{
    public string ToJson() => JsonSerializer.Serialize(this, CallerJsonContext.Default.CallerReport);
}

public sealed record CallerCount(string Text, long Requests);

/// <summary>Reads log files for the requests of one IP. Files are only read.</summary>
public sealed class CallerScanner(IpKey ip, ScanOptions options)
{
    private const int MaxDifferent = 20_000;

    private readonly Dictionary<string, long> _sites = [], _paths = new(StringComparer.OrdinalIgnoreCase), _methods = [], _statuses = [], _agents = [];
    private readonly HashSet<long> _hours = [];
    private readonly long[] _byHour = new long[24];
    private readonly List<string> _warnings = [];

    public CallerReport Scan(IReadOnlyList<string> paths, IProgress<ScanProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        DateTime? from = null, to = null;
        long read = 0, requests = 0;
        var files = MergedLogs.FilesOf(paths, options.SinceUtc).ToArray();
        for (var i = 0; i < files.Length; i++)
        {
            using var cursor = new LogFileCursor(files[i]);
            try
            {
                while (cursor.MoveNext())
                {
                    if (++read % 50_000 == 0)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        progress?.Report(new ScanProgress(i, files.Length, read));
                    }
                    var e = cursor.Current!;
                    if (options.SinceUtc is { } since && e.TimeUtc < since || IpKey.From(e.ClientIp) != ip) continue;

                    requests++;
                    if (from is null || e.TimeUtc < from) from = e.TimeUtc;
                    if (to is null || e.TimeUtc > to) to = e.TimeUtc;
                    _hours.Add(e.TimeUtc.Ticks / TimeSpan.TicksPerHour);
                    _byHour[e.TimeUtc.Hour]++;
                    Count(_sites, e.Site);
                    Count(_paths, e.Get("uri.raw") + (e.Get("query.raw") is { } query ? "?" + Evidence.ParameterNames(query) : ""));
                    Count(_methods, e.Get("method") ?? "?");
                    Count(_statuses, e.Get("status") ?? "?");
                    Count(_agents, e.UserAgent ?? "");
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _warnings.Add(Texts.Get("Scan_ReadFailed", Path.GetFileName(files[i]), ex.Message));
            }
            cancellationToken.ThrowIfCancellationRequested();
        }
        return new CallerReport(options.Mask ? new IpMasker().Mask(ip) : ip.ToString(), from, to, requests, _hours.Count, Top(_sites), Top(_paths), Top(_methods), Top(_statuses), Top(_agents), _byHour, _warnings);
    }

    private static void Count(Dictionary<string, long> counts, string text)
    {
        if (counts.Count < MaxDifferent || counts.ContainsKey(text)) counts[text] = counts.GetValueOrDefault(text) + 1;
    }

    private IReadOnlyList<CallerCount> Top(Dictionary<string, long> counts) =>
        [.. counts.OrderByDescending(c => c.Value).ThenBy(c => c.Key, StringComparer.Ordinal).Take(options.Top).Select(c => new CallerCount(Printable.Clean(options.Mask ? Evidence.Scrub(c.Key) : c.Key, 160), c.Value))];
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true)]
[JsonSerializable(typeof(CallerReport))]
internal sealed partial class CallerJsonContext : JsonSerializerContext;
