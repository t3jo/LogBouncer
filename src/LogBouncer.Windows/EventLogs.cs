using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;

namespace LogBouncer.Windows;

/// <summary>Reads Windows event logs. "Security" needs administrator rights.</summary>
public sealed class EventLogs : IEventLogs
{
    public EventLogInfo Look(string log)
    {
        try
        {
            using (var configuration = new EventLogConfiguration(log))
                if (!configuration.IsEnabled) return new EventLogInfo(EventLogState.Off);
            // Not GetLogInformation: it can say that the oldest entry is number 1 while it is 157. The log then looks as if it had been cleared.
            return End(log, newest: false) is { } oldest && End(log, newest: true) is { } last
                ? new EventLogInfo(EventLogState.Ready, oldest, last) : new EventLogInfo(EventLogState.Ready, 1, 0);
        }
        catch (EventLogNotFoundException)
        {
            return new EventLogInfo(EventLogState.Missing);
        }
    }

    private static long? End(string log, bool newest)
    {
        using var reader = new EventLogReader(new EventLogQuery(log, PathType.LogName, "*") { ReverseDirection = newest });
        using var e = reader.ReadEvent();
        return e?.RecordId;
    }

    public IEnumerable<RawEvent> Read(string log, IReadOnlyList<int> ids, long after, DateTime? sinceUtc)
    {
        // Windows does the filtering, so only entries that count are handed over.
        var query = $"({string.Join(" or ", ids.Select(id => string.Create(CultureInfo.InvariantCulture, $"EventID={id}")))})";
        if (sinceUtc is { } since) query += string.Create(CultureInfo.InvariantCulture, $" and TimeCreated[@SystemTime>='{since:yyyy-MM-ddTHH:mm:ss.fffffff}Z']");
        using var reader = Open(log, $"*[System[{query}]]", after);
        while (reader.ReadEvent() is { } e)
        {
            RawEvent raw;
            using (e) raw = new RawEvent(e.RecordId ?? 0, TimeOf(e), e.Id, e.ProviderName ?? "", ValuesOf(e)) { UserSid = e.UserId?.Value };
            yield return raw;
        }
    }

    public DateTime? TimeOf(string log, long record)
    {
        using var reader = Open(log, "*", record - 1);
        using var e = reader.ReadEvent();
        return e?.RecordId == record ? TimeOf(e) : null;
    }

    /// <summary>
    /// Going on from a bookmark takes less than a millisecond, also in a large log; a search by number reads all of it. A
    /// bookmark is only the log's name and the entry's number. The entry needn't match the query, or still be there.
    /// </summary>
    private static EventLogReader Open(string log, string query, long after)
    {
        var events = new EventLogQuery(log, PathType.LogName, query);
        return after <= 0 ? new EventLogReader(events)
            : new EventLogReader(events, new EventBookmark(string.Create(CultureInfo.InvariantCulture, $"<BookmarkList><Bookmark Channel='{log}' RecordId='{after}' IsCurrent='true'/></BookmarkList>")));
    }

    private static DateTime TimeOf(EventRecord e) => e.TimeCreated?.ToUniversalTime() ?? DateTime.UnixEpoch;

    private static IReadOnlyList<KeyValuePair<string, string>> ValuesOf(EventRecord e)
    {
        try
        {
            return RawEvent.ValuesOf(e.ToXml());
        }
        catch (EventLogException)
        {
            return []; // it has no address then, so it counts for nobody
        }
    }
}
