using System.Globalization;
using System.Text;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;

namespace LogBouncer.Core.Detection;

/// <summary>
/// By which numbers an address is called shared, within 24 hours. Chosen from measurements. The hours
/// are for attackers who quickly open many pages first: two can be a few minutes, three are more than an hour.
/// </summary>
public static class SharedAddressSign
{
    public const int NormalShare = 90, ActiveHours = 3, Browsers = 5, Visits = 10;

    public static bool Fits(VisitorsNow now, int normalShare) =>
        normalShare >= NormalShare && now.ActiveHours >= ActiveHours && (now.Browsers >= Browsers || now.Visits >= Visits);
}

/// <summary>
/// Recognises addresses that many people seem to share, such as those of mobile providers and offices, from IIS requests in time
/// order. It is only a hint for the administrator: it never changes a ban. It keeps numbers and hashes, never what a browser
/// sent, and its memory is limited. Not thread-safe.
/// </summary>
/// <param name="maxIps">Addresses with counters. When there are more, those not seen for a day go first, then the oldest.</param>
public sealed class SharedAddresses(int maxIps = 100_000)
{
    /// <summary>Recognised addresses that are saved, the latest first.</summary>
    private const int MaxSaved = 20_000;

    private readonly Dictionary<IpKey, AddressTraffic> _ips = [];
    private readonly Dictionary<IpKey, int> _recognised = []; // the last clock hour that ended with it called shared
    private readonly SiteVisits _visits = new();
    private NormalRequests _normal = new([]);

    /// <summary>The first request whose log holds the browser. Null: nothing can be said about any address.</summary>
    public DateTime? SinceUtc { get; private set; }

    internal int Tracked => _ips.Count;

    /// <summary>The rules whose matches <see cref="Add"/> gets. What was counted stays.</summary>
    public void UseRules(IReadOnlyList<Rule> rules) => _normal = new NormalRequests(rules);

    /// <param name="hits">What the rules found in this request.</param>
    public void Add(IisLogEvent e, IpKey ip, IReadOnlyList<RuleHit> hits)
    {
        if (e.HasUserAgent) SinceUtc ??= e.TimeUtc;
        if (!_ips.TryGetValue(ip, out var traffic))
        {
            if (_ips.Count >= maxIps) MakeRoom(TrafficCounter.HourOf(e.TimeUtc));
            _ips.Add(ip, traffic = new AddressTraffic());
        }
        if (traffic.EndedShared(e.TimeUtc)) _recognised[ip] = traffic.LastHour;
        traffic.Add(e, _normal.IsNormal(e, hits), ip, _visits);
    }

    /// <summary>Called shared at the end of any hour, or in the one that isn't over.</summary>
    public bool IsShared(IpKey ip) => _recognised.ContainsKey(ip) || (_ips.TryGetValue(ip, out var traffic) && traffic.IsSharedAt(traffic.LastHour));

    /// <summary>All of them.</summary>
    public IEnumerable<IpKey> Shared => _recognised.Keys.Concat(_ips.Where(p => p.Value.IsSharedAt(p.Value.LastHour)).Select(p => p.Key)).Distinct();

    /// <summary>What <see cref="Load"/> needs after a restart: since when, and each recognised address with the hour. The counters aren't in it.</summary>
    /// <param name="oldestUtc">Addresses that weren't recognised since then are forgotten.</param>
    public string Save(DateTime nowUtc, DateTime oldestUtc)
    {
        var now = TrafficCounter.HourOf(nowUtc);
        foreach (var (ip, traffic) in _ips)
            if (traffic.LastHour < now && traffic.IsSharedAt(traffic.LastHour)) _recognised[ip] = traffic.LastHour;
        var oldest = TrafficCounter.HourOf(oldestUtc);
        foreach (var (ip, hour) in _recognised)
            if (hour < oldest) _recognised.Remove(ip);
        if (_recognised.Count > MaxSaved)
            foreach (var ip in _recognised.OrderBy(p => p.Value).Take(_recognised.Count - MaxSaved).Select(p => p.Key).ToArray()) _recognised.Remove(ip);

        var text = new StringBuilder().Append(CultureInfo.InvariantCulture, $"{SinceUtc?.Ticks ?? 0}");
        foreach (var (ip, hour) in _recognised) text.Append(CultureInfo.InvariantCulture, $"\n{ip} {hour}");
        return text.ToString();
    }

    /// <summary>Takes over what <see cref="Save"/> wrote. What it can't read is left out: a hint less, not an error.</summary>
    public void Load(string? text)
    {
        if (text is null) return;
        var lines = text.Split('\n');
        if (long.TryParse(lines[0], NumberStyles.None, CultureInfo.InvariantCulture, out var ticks) && ticks > 0 && ticks <= DateTime.MaxValue.Ticks) SinceUtc = new DateTime(ticks, DateTimeKind.Utc);
        foreach (var line in lines.Skip(1))
            if (line.Split(' ') is [var ip, var hour] && IpKey.TryParse(ip, out var key) && int.TryParse(hour, NumberStyles.None, CultureInfo.InvariantCulture, out var last)) _recognised[key] = last;
    }

    private void MakeRoom(int hour)
    {
        foreach (var (ip, traffic) in _ips)
            if (traffic.LastHour <= hour - TrafficCounter.Hours) Remove(ip, traffic);
        var target = maxIps - Math.Max(1, maxIps / 10);
        if (_ips.Count <= target) return;
        foreach (var (ip, traffic) in _ips.OrderBy(p => p.Value.LastHour).Take(_ips.Count - target).ToArray()) Remove(ip, traffic);
    }

    private void Remove(IpKey ip, AddressTraffic traffic)
    {
        if (traffic.IsSharedAt(traffic.LastHour)) _recognised[ip] = traffic.LastHour;
        _ips.Remove(ip);
    }
}

/// <summary>The last 24 hours of one address: how much of it was normal, and who may be behind it.</summary>
internal sealed class AddressTraffic
{
    private readonly TrafficCounter _requests = new();

    /// <summary>Null without a normal answer to a browser.</summary>
    public VisitorCounter? Visitors { get; private set; }

    /// <summary>The clock hour of the newest request.</summary>
    public int LastHour => _requests.LastHour;

    public int NormalShareAt(int hour) => _requests.NormalShareAt(hour);

    public bool IsSharedAt(int hour) => Visitors is not null && Visitors.ActiveHoursAt(hour) >= SharedAddressSign.ActiveHours && SharedAddressSign.Fits(Visitors.At(hour), NormalShareAt(hour));

    /// <summary>To ask before <see cref="Add"/>: this request starts a new hour, and at the end of the last one the address was called shared.</summary>
    public bool EndedShared(DateTime timeUtc) => TrafficCounter.HourOf(timeUtc) > LastHour && IsSharedAt(LastHour);

    public void Add(IisLogEvent e, bool isNormal, IpKey ip, SiteVisits visits)
    {
        _requests.Add(e.TimeUtc, isNormal);
        if (!isNormal) return;
        var browser = VisitorCounter.HashOf(e.RawUserAgent);
        if (Visitors?.Knows(browser) == true || VisitorCounter.IsBrowser(e.RawUserAgent)) (Visitors ??= new VisitorCounter()).Add(e.TimeUtc, browser, visits.IsVisit(e, ip));
    }
}

/// <summary>
/// Which requests are normal: answered with 2xx or 3xx, and found by no built-in exploit, scanner or injection rule. An exploit can
/// be answered with 200 as well, and its sender can change the browser each time.
/// </summary>
internal sealed class NormalRequests
{
    private static readonly Lazy<Rule[]> Hostile = new(() => [.. RuleLoader.LoadDefaults().Rules.Where(r => r.IsHostile && r.Source == EventSources.Iis)]);

    private readonly HashSet<Rule> _counted = [];
    private readonly Rule[] _others;

    /// <param name="counted">The rules whose matches are known already. It is always decided by all built-in ones, whatever these are: a test of one rule must recognise the same addresses as the service.</param>
    public NormalRequests(IReadOnlyList<Rule> counted)
    {
        var others = new List<Rule>();
        foreach (var rule in Hostile.Value)
        {
            if (counted.FirstOrDefault(r => r.Fingerprint == rule.Fingerprint) is { } same) _counted.Add(same);
            else others.Add(rule);
        }
        _others = [.. others];
    }

    public bool IsNormal(IisLogEvent e, IReadOnlyList<RuleHit> hits)
    {
        if (e.GetNumber("status") is not (>= 200 and < 400)) return false;
        for (var i = 0; i < hits.Count; i++)
            if (_counted.Contains(hits[i].Rule)) return false;
        foreach (var rule in _others)
            if (rule.Match.IsMatch(e)) return false;
        return true;
    }
}

/// <summary>Tells a visit, which starts outside the site, from the pages opened after it. For that it learns the site's own hosts.</summary>
internal sealed class SiteVisits
{
    private const int MaxHosts = 10_000;

    /// <summary>One visitor can send any referrer, so one alone doesn't make a host part of the site.</summary>
    private const int IpsForOwnHost = 3;

    private readonly Dictionary<string, HashSet<IpKey>> _hosts;
    private readonly Dictionary<string, HashSet<IpKey>>.AlternateLookup<ReadOnlySpan<char>> _byHost;

    public SiteVisits()
    {
        _hosts = new Dictionary<string, HashSet<IpKey>>(StringComparer.OrdinalIgnoreCase);
        _byHost = _hosts.GetAlternateLookup<ReadOnlySpan<char>>();
    }

    /// <summary>A page was opened, and not by a link on the site itself.</summary>
    public bool IsVisit(IisLogEvent e, IpKey ip)
    {
        if (!e.HasReferrer) return false;
        var referrer = HostOf(e.RawReferrer);
        var extension = ExtensionOf(e.Uri);
        // Only a site's own pages load its styles and scripts. IIS doesn't log the host by default, so this tells which it is.
        if (Is(extension, ".css") || Is(extension, ".js"))
        {
            if (!referrer.IsEmpty) SeenOnOwnPage(referrer, ip);
            return false;
        }
        if (!extension.IsEmpty && !Is(extension, ".aspx") && !Is(extension, ".asp") && !Is(extension, ".html") && !Is(extension, ".htm")) return false;
        // A redirect leads to the page that is counted.
        if (e.Method is not "GET" || e.GetNumber("status") is not (200 or 304)) return false;
        if (referrer.IsEmpty) return true;
        return !Is(referrer, HostOf(e.RawHost)) && !(_byHost.TryGetValue(referrer, out var ips) && ips.Count >= IpsForOwnHost);
    }

    private void SeenOnOwnPage(ReadOnlySpan<char> host, IpKey ip)
    {
        if (!_byHost.TryGetValue(host, out var ips))
        {
            // Made-up referrers fill it up. Those that never became a host of the site go, or a new one couldn't be learned any more.
            if (_hosts.Count >= MaxHosts)
                foreach (var (name, seen) in _hosts)
                    if (seen.Count < IpsForOwnHost) _hosts.Remove(name);
            if (_hosts.Count >= MaxHosts) return;
            _hosts.Add(host.ToString(), ips = []);
        }
        if (ips.Count < IpsForOwnHost) ips.Add(ip);
    }

    private static bool Is(ReadOnlySpan<char> text, ReadOnlySpan<char> other) => text.Equals(other, StringComparison.OrdinalIgnoreCase);

    /// <summary>As the field "extension", with its dot. Empty when there is none.</summary>
    private static ReadOnlySpan<char> ExtensionOf(ReadOnlySpan<char> uri)
    {
        var dot = uri.LastIndexOf('.');
        return dot > uri.LastIndexOf('/') && dot < uri.Length - 1 ? uri[dot..] : default;
    }

    /// <summary>The host of a URL, or of "host:port".</summary>
    private static ReadOnlySpan<char> HostOf(ReadOnlySpan<char> text)
    {
        if (text.IndexOf("://", StringComparison.Ordinal) is >= 0 and var scheme) text = text[(scheme + 3)..];
        var end = text.IndexOfAny("/?#:");
        return end < 0 ? text : text[..end];
    }
}
