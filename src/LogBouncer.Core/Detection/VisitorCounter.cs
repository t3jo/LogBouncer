using System.Buffers;

namespace LogBouncer.Core.Detection;

/// <summary>What one address has at one time, within the clock hour and the 23 before.</summary>
public readonly record struct VisitorsNow(int Browsers, int Visits, int ActiveHours);

/// <summary>
/// Estimates how many people are behind one address, by what they had at the same time: within one clock hour, or within 24 of
/// them. It gets normal answers to browsers only, and keeps hashes, never what a browser sent. Not thread-safe.
/// </summary>
public sealed class VisitorCounter
{
    /// <summary>More than this many browsers aren't told apart, which limits the memory an attacker can use up.</summary>
    public const int MaxBrowsers = 64;

    private const int Hours = TrafficCounter.Hours;

    private static readonly SearchValues<string> Programs = SearchValues.Create(
        ["bot", "crawl", "spider", "slurp", "headless", "phantomjs", "selenium", "lighthouse", "monitor", "http:", "https:"], StringComparison.OrdinalIgnoreCase);

    private readonly int[] _visits = new int[Hours]; // by hour modulo 24
    private (int Hash, int LastHour)[] _browsers = [];
    private int _known, _knownThisHour, _visitsNow, _hour;
    private uint _active; // one bit per hour, the lowest is the current one

    /// <summary>The most different browsers within 24 hours.</summary>
    public int Browsers { get; private set; }

    /// <summary>The most different browsers within one clock hour.</summary>
    public int BrowsersInOneHour { get; private set; }

    /// <summary>The most visits within 24 hours.</summary>
    public int Visits { get; private set; }

    /// <summary>The most hours with requests, of 24.</summary>
    public int ActiveHours { get; private set; }

    /// <summary>A browser, or a phone app that names the device. Bots that say so, scripts and monitoring tools aren't.</summary>
    /// <param name="userAgent">As logged, with + for a space.</param>
    public static bool IsBrowser(ReadOnlySpan<char> userAgent) =>
        (userAgent.StartsWith("Mozilla/", StringComparison.Ordinal) || userAgent.StartsWith("Opera/", StringComparison.Ordinal)
            || userAgent.StartsWith("Dalvik/", StringComparison.Ordinal) || userAgent.Contains("+CFNetwork/", StringComparison.Ordinal))
        && !userAgent.ContainsAny(Programs);

    /// <summary>Seeded per process, so it means nothing outside of it.</summary>
    public static int HashOf(ReadOnlySpan<char> userAgent) => string.GetHashCode(userAgent);

    /// <summary>It counted this browser before. Saves asking <see cref="IsBrowser"/> for every request.</summary>
    public bool Knows(int browser)
    {
        for (var i = 0; i < _known; i++)
            if (_browsers[i].Hash == browser) return true;
        return false;
    }

    /// <param name="browser">From <see cref="HashOf"/>.</param>
    /// <param name="isVisit">Somebody opened a page from outside the site.</param>
    public void Add(DateTime timeUtc, int browser, bool isVisit)
    {
        // Lines can be slightly out of order. A late one counts for the current hour.
        var hour = TrafficCounter.HourOf(timeUtc);
        if (hour > _hour) GoTo(hour);

        _active |= 1;
        ActiveHours = Math.Max(ActiveHours, int.PopCount((int)_active));
        AddBrowser(browser);
        Browsers = Math.Max(Browsers, _known);
        BrowsersInOneHour = Math.Max(BrowsersInOneHour, _knownThisHour);
        if (!isVisit) return;
        _visits[_hour % Hours]++;
        Visits = Math.Max(Visits, ++_visitsNow);
    }

    /// <summary>
    /// What it has in this hour (<see cref="TrafficCounter.HourOf"/>), unlike the properties, which keep the highest. It changes nothing.
    /// An hour before the latest request counts as that request's.
    /// </summary>
    public VisitorsNow At(int hour)
    {
        hour = Math.Max(hour, _hour);
        if (hour - _hour >= Hours) return default;
        var (browsers, visits) = (0, 0);
        for (var i = 0; i < _known; i++)
            if (_browsers[i].LastHour > hour - Hours) browsers++;
        for (var h = hour - Hours + 1; h <= _hour; h++) visits += _visits[h % Hours];
        return new VisitorsNow(browsers, visits, ActiveHoursAt(hour));
    }

    /// <summary>As in <see cref="At"/>, but quick: most addresses can be ruled out by it.</summary>
    public int ActiveHoursAt(int hour)
    {
        var passed = Math.Max(hour, _hour) - _hour;
        return passed >= Hours ? 0 : int.PopCount((int)((_active << passed) & ((1u << Hours) - 1)));
    }

    private void GoTo(int hour)
    {
        var passed = hour - _hour;
        _active = passed >= Hours ? 0 : (_active << passed) & ((1u << Hours) - 1);
        for (var h = Math.Max(_hour + 1, hour - Hours + 1); h <= hour; h++)
        {
            _visitsNow -= _visits[h % Hours];
            _visits[h % Hours] = 0;
        }
        var kept = 0;
        for (var i = 0; i < _known; i++)
            if (_browsers[i].LastHour > hour - Hours) _browsers[kept++] = _browsers[i];
        _known = kept;
        _knownThisHour = 0;
        _hour = hour;
    }

    private void AddBrowser(int hash)
    {
        var oldest = 0;
        for (var i = 0; i < _known; i++)
        {
            ref var browser = ref _browsers[i];
            if (browser.Hash == hash)
            {
                if (browser.LastHour == _hour) return;
                browser.LastHour = _hour;
                _knownThisHour++;
                return;
            }
            if (browser.LastHour < _browsers[oldest].LastHour) oldest = i;
        }
        if (_known == MaxBrowsers)
        {
            // Full. A browser of this hour is worth more than an older one, so that the count for one hour stays right.
            if (_browsers[oldest].LastHour == _hour) return;
            _browsers[oldest] = (hash, _hour);
            _knownThisHour++;
            return;
        }
        if (_known == _browsers.Length) Array.Resize(ref _browsers, Math.Clamp(_known * 2, 2, MaxBrowsers));
        _browsers[_known++] = (hash, _hour);
        _knownThisHour++;
    }
}
