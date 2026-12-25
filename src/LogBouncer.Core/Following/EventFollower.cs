using LogBouncer.Core.Logs;

namespace LogBouncer.Core.Following;

public enum EventLogState
{
    Ready,

    /// <summary>This Windows doesn't have the log, for example because OpenSSH isn't installed.</summary>
    Missing,

    /// <summary>The log is there but switched off, so nothing is written to it.</summary>
    Off,
}

/// <param name="Oldest">Number of the oldest entry.</param>
/// <param name="Newest">Number of the newest entry; lower than <paramref name="Oldest"/> when the log is empty.</param>
public sealed record EventLogInfo(EventLogState State, long Oldest = 0, long Newest = 0);

/// <summary>Reads Windows event logs. It decides nothing: what an entry means and which were handled is up to the caller.</summary>
public interface IEventLogs
{
    /// <summary>Throws when the log is there but can't be read.</summary>
    EventLogInfo Look(string log);

    /// <summary>Entries with one of these ids, the oldest first.</summary>
    /// <param name="after">Only entries behind this number. 0: from the beginning.</param>
    /// <param name="sinceUtc">Only entries from then on, or null.</param>
    IEnumerable<RawEvent> Read(string log, IReadOnlyList<int> ids, long after, DateTime? sinceUtc);

    /// <summary>When an entry was written, or null when it isn't there any more.</summary>
    DateTime? TimeOf(string log, long record);
}

/// <summary>A place in an event log: everything up to this entry was handled.</summary>
/// <param name="Record">0: the log's beginning, but nothing older than <paramref name="TimeUtc"/>.</param>
public readonly record struct EventMark(long Record, DateTime TimeUtc);

/// <summary>How far the log of a source was read.</summary>
/// <param name="Warm">After a restart, reading starts here to fill the rules' counters again.</param>
public sealed record EventCheckpoint(string Source, EventMark At, EventMark Warm, DateTime? LastEventUtc);

/// <param name="replay">The event was handled before a restart. It only fills the counters again.</param>
public delegate void FollowedWindowsEvent(WindowsLogEvent e, bool replay);

/// <param name="Events">Failed sign-ins read since the start.</param>
/// <param name="NoAddress">And those that don't say from where, so they count for nobody.</param>
/// <param name="LostUtc">When entries were found to be gone before they were read, or null.</param>
public sealed record EventProgress(EventSource Source, EventLogState State, DateTime? LastEventUtc, long Events, long NoAddress, DateTime? LostUtc, string? Error);

/// <summary>
/// Reads new events of the sources that rules use. Together with the saved checkpoints, a restart neither misses an event nor
/// handles one twice. Not thread-safe.
/// </summary>
/// <param name="warmUp">The longest window of the event rules.</param>
public sealed class EventFollower(IEventLogs logs, TimeSpan warmUp, TimeProvider time, IReadOnlyCollection<EventCheckpoint> saved)
{
    /// <summary>How far back the first start reads, so there is something to see at once. It is too old to ban for.</summary>
    public static readonly TimeSpan FirstRead = TimeSpan.FromDays(1);

    private static readonly TimeSpan MarkEvery = TimeSpan.FromMinutes(1);

    private readonly Dictionary<string, Followed> _all = [];
    private IReadOnlyList<Followed> _active = [];

    private DateTime Now => time.GetUtcNow().UtcDateTime;

    public void Follow(IEnumerable<EventSource> sources)
    {
        _active = [.. sources.Select(source =>
        {
            if (!_all.TryGetValue(source.Name, out var followed))
                _all[source.Name] = followed = new Followed(source, saved.FirstOrDefault(c => c.Source == source.Name), Now - FirstRead);
            return followed;
        })];
    }

    /// <summary>Hands over what is new. A log that can't be read is tried again next time, and doesn't stop the others.</summary>
    /// <param name="maxEvents">Per source.</param>
    public PollResult Poll(FollowedWindowsEvent handle, int maxEvents = 5_000, CancellationToken cancellationToken = default)
    {
        var events = 0;
        var more = false;
        foreach (var source in _active)
        {
            var result = Poll(source, handle, maxEvents, cancellationToken);
            events += result.Events;
            more |= result.More;
        }
        return new PollResult(events, more);
    }

    /// <summary>What changed since the last call. Save it together with what the events led to.</summary>
    public IReadOnlyList<EventCheckpoint> TakeChanges()
    {
        var changes = new List<EventCheckpoint>();
        foreach (var f in _all.Values)
        {
            if (!f.Changed) continue;
            f.Changed = false;
            changes.Add(new EventCheckpoint(f.Source.Name, f.At, f.Marks.TryPeek(out var warm) ? warm : f.At, f.LastEventUtc));
        }
        return changes;
    }

    public IReadOnlyList<EventProgress> Progress() => [.. _active.Select(f => new EventProgress(f.Source, f.State, f.LastEventUtc, f.Events, f.NoAddress, f.LostUtc, f.Error))];

    private PollResult Poll(Followed f, FollowedWindowsEvent handle, int max, CancellationToken cancellationToken)
    {
        var count = 0;
        // Only what comes from the log is caught. When handling fails, the whole step has to be repeated.
        T? Try<T>(Func<T> read)
        {
            try { return read(); }
            catch (Exception ex)
            {
                f.Error = ex.Message;
                return default;
            }
        }

        f.Error = null;
        if (Try(() => logs.Look(f.Source.Log)) is not { } info) return default;
        f.State = info.State;
        if (info.State != EventLogState.Ready) return default;
        if (!f.IsChecked || info.Newest < f.At.Record)
        {
            var isSame = Try(() => (bool?)IsSameLog(f, info));
            if (isSame is null) return default;
            f.IsChecked = true;
            if (!isSame.Value) f.StartOver(Now);
        }
        // Entries nobody looked at were overwritten. Whether a failed sign-in was among them can't be known.
        if (f.At.Record > 0 && info.Oldest > f.At.Record + 1 && info.Newest >= info.Oldest) f.LostUtc = Now;
        if (info.Newest < info.Oldest || info.Newest <= f.At.Record && !f.IsWarming) return default;

        var from = f.IsWarming ? f.Read : f.At;
        using var entries = Try(() => logs.Read(f.Source.Log, f.Source.EventIds, from.Record, from.Record == 0 ? from.TimeUtc : null).GetEnumerator());
        if (entries is null) return default;
        while (true)
        {
            if (count >= max || cancellationToken.IsCancellationRequested) return new PollResult(count, true);
            var next = Try(entries.MoveNext);
            if (f.Error is not null) return new PollResult(count, false);
            if (!next) break;
            var raw = entries.Current;
            // The log may hand over more than was asked for. This decides.
            if (raw.Record <= f.Read.Record || (from.Record == 0 && raw.TimeUtc < from.TimeUtc)) continue;

            var replay = raw.Record <= f.At.Record;
            var kind = f.Source.Interpret(raw, out var e);
            if (kind != EventKind.Other)
            {
                count++;
                if (e is not null) handle(e, replay);
                if (!replay)
                {
                    f.Events++;
                    if (e is null) f.NoAddress++;
                    if (f.LastEventUtc is null || raw.TimeUtc > f.LastEventUtc) f.LastEventUtc = raw.TimeUtc;
                }
            }
            f.MoveTo(new EventMark(raw.Record, raw.TimeUtc), warmUp);
        }
        // Up to the newest entry nothing else was found, so the next step needn't search there again.
        // When that entry is gone already, the place stays: a made-up time would look like another log after a restart.
        if (info.Newest > f.Read.Record && Try(() => logs.TimeOf(f.Source.Log, info.Newest)) is { } newest)
            f.MoveTo(new EventMark(info.Newest, newest), warmUp);
        f.IsWarming = false;
        return new PollResult(count, false);
    }

    /// <summary>
    /// False when the log was cleared and its numbers began again, so the saved place means nothing any more. A wrong "cleared"
    /// would count events twice, so the last entry that was handled decides first: while it is there, it is the same log.
    /// </summary>
    private bool IsSameLog(Followed f, EventLogInfo info)
    {
        if (f.At.Record == 0) return true;
        var written = logs.TimeOf(f.Source.Log, f.At.Record);
        if (written == f.At.TimeUtc) return true;
        if (info.Newest < f.At.Record) return false;
        // Overwritten: the numbers still go on.
        return info.Oldest > f.At.Record || written is null;
    }

    private sealed class Followed
    {
        private EventMark? _lastMark;

        public Followed(EventSource source, EventCheckpoint? saved, DateTime firstUtc)
        {
            Source = source;
            At = saved?.At ?? new EventMark(0, firstUtc);
            Read = saved?.Warm ?? At;
            IsWarming = Read != At;
            LastEventUtc = saved?.LastEventUtc;
        }

        public EventSource Source { get; }

        /// <summary>Everything up to here was handled.</summary>
        public EventMark At { get; private set; }

        /// <summary>Behind <see cref="At"/> only while the counters fill again.</summary>
        public EventMark Read { get; private set; }
        public bool IsWarming { get; set; }
        public Queue<EventMark> Marks { get; } = new();
        public bool IsChecked { get; set; }
        public bool Changed { get; set; }
        public EventLogState State { get; set; }
        public DateTime? LastEventUtc { get; set; }
        public DateTime? LostUtc { get; set; }
        public long Events { get; set; }
        public long NoAddress { get; set; }
        public string? Error { get; set; }

        public void MoveTo(EventMark mark, TimeSpan warmUp)
        {
            if (_lastMark is null || mark.TimeUtc - _lastMark.Value.TimeUtc >= MarkEvery)
            {
                // The place before this entry, with its time: reading from here on finds everything since then.
                Marks.Enqueue(new EventMark(Read.Record, Read.Record == 0 ? Read.TimeUtc : mark.TimeUtc));
                _lastMark = mark;
            }
            // Keep the last mark that lies before the window, and drop those before it.
            while (Marks.Count > 1 && Marks.ElementAt(1).TimeUtc <= mark.TimeUtc - warmUp) Marks.Dequeue();
            Read = mark;
            if (mark.Record <= At.Record) return;
            At = mark;
            Changed = true;
        }

        /// <summary>
        /// The log was cleared. Nothing older than the last entry that was handled counts, in case that is ever wrong. Entries
        /// of the same time do: times are only exact to about 15 ms. When the clock was set back, times say nothing.
        /// </summary>
        public void StartOver(DateTime nowUtc)
        {
            Read = At = new EventMark(0, At.TimeUtc <= nowUtc ? At.TimeUtc : DateTime.UnixEpoch);
            Marks.Clear();
            (_lastMark, IsWarming, LostUtc, Changed) = (null, false, nowUtc, true);
        }
    }
}
