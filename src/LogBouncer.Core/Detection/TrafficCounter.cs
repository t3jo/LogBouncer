namespace LogBouncer.Core.Detection;

/// <summary>
/// How many requests of one address were normal, within 24 clock hours: the current one and the 23 before. It stays small for
/// an address with few requests. Not thread-safe.
/// </summary>
public sealed class TrafficCounter
{
    public const int Hours = 24;

    private (int Hour, int Requests, int Normal)[] _hours = []; // the oldest first
    private int _used;

    /// <summary>The clock hour of the newest request, as <see cref="HourOf"/> counts them. 0 without requests.</summary>
    public int LastHour => _used == 0 ? 0 : _hours[_used - 1].Hour;

    /// <summary>Clock hours in UTC, counted through.</summary>
    public static int HourOf(DateTime timeUtc) => (int)(timeUtc.Ticks / TimeSpan.TicksPerHour);

    public void Add(DateTime timeUtc, bool isNormal)
    {
        // Lines can be slightly out of order. A late one counts for the current hour.
        var hour = HourOf(timeUtc);
        if (_used == 0 || hour > LastHour) GoTo(hour);
        ref var current = ref _hours[_used - 1];
        current.Requests++;
        if (isNormal) current.Normal++;
    }

    /// <summary>Percent of the requests that were normal, rounded down, in this hour and the 23 before. 0 without requests.</summary>
    public int NormalShareAt(int hour)
    {
        long requests = 0, normal = 0;
        foreach (var h in _hours.AsSpan(0, _used))
        {
            if (h.Hour <= hour - Hours || h.Hour > hour) continue;
            requests += h.Requests;
            normal += h.Normal;
        }
        return requests == 0 ? 0 : (int)(normal * 100 / requests);
    }

    private void GoTo(int hour)
    {
        var old = 0;
        while (old < _used && _hours[old].Hour <= hour - Hours) old++;
        _hours.AsSpan(old, _used - old).CopyTo(_hours);
        _used -= old;
        if (_used == _hours.Length) Array.Resize(ref _hours, Math.Clamp(_used * 2, 1, Hours));
        _hours[_used++] = (hour, 0, 0);
    }
}
