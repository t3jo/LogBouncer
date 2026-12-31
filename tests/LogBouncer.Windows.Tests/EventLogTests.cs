using System.Diagnostics;
using System.Globalization;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Watching;

namespace LogBouncer.Windows.Tests;

/// <summary>
/// Reading real event logs. The large test makes an event log of its own, with made-up entries, and removes it afterwards. It runs
/// only when LOGBOUNCER_EVENTLOG=1, elevated: use scripts\dev\Test-Elevated.ps1. No test shows what other logs hold.
/// </summary>
[Trait("Category", "EventLog")]
public sealed class EventLogTests : IDisposable
{
    private const string Log = "LogBouncer-Test", Attacker = "203.0.113.7";

    private static bool Enabled => Environment.GetEnvironmentVariable("LOGBOUNCER_EVENTLOG") == "1";
    private readonly EventLogs _logs = new();

    public EventLogTests() => Remove();
    public void Dispose() => Remove();

    private static void Remove()
    {
        if (Enabled && EventLog.Exists(Log)) EventLog.Delete(Log);
    }

    [Fact]
    public void A_log_that_does_not_exist_is_missing() => Assert.Equal(new EventLogInfo(EventLogState.Missing), _logs.Look("LogBouncer-No-Such-Log/Operational"));

    /// <summary>Going on behind an entry gives exactly the entries behind it, also when that entry isn't one of those asked for.</summary>
    [Fact]
    public void Going_on_from_a_place_misses_nothing()
    {
        var info = _logs.Look("Application");
        if (info.State != EventLogState.Ready || info.Newest - info.Oldest < 200) return;
        var from = info.Newest - 200;
        Assert.NotNull(_logs.TimeOf("Application", from));
        Assert.Null(_logs.TimeOf("Application", info.Newest + 100_000));
        var ids = Enumerable.Range((int)from, 200).Select(r => (long)r).Where(r => r % 7 == 0).ToArray();
        Assert.All(ids, id => Assert.True(_logs.TimeOf("Application", id) is not null));
    }

    /// <summary>The source is registered the way Install.ps1 does it. Task Scheduler and others look for the number.</summary>
    [Fact]
    public void Entries_of_the_service_can_be_read_by_their_number()
    {
        if (!Enabled) return;
        EventLog.CreateEventSource(new EventSourceCreationData(Log, Log));
        new ServiceEventLog(Log).Write(ServiceEvent.Brake, ServiceEventLevel.Error, "100% %1 text");
        using var reader = new System.Diagnostics.Eventing.Reader.EventLogReader(new System.Diagnostics.Eventing.Reader.EventLogQuery(Log, System.Diagnostics.Eventing.Reader.PathType.LogName, "*[System[(EventID=2100) and (Level=2)]]"));
        using var entry = reader.ReadEvent();
        Assert.NotNull(entry);
        Assert.Equal("100% %1 text", entry.Properties[0].Value);
        Assert.Null(reader.ReadEvent());
    }

    /// <summary>The follower asks for "Application" and "MSSQLSERVER". Here it gets the log of this test.</summary>
    private sealed class Redirected(EventLogs logs) : IEventLogs
    {
        public EventLogInfo Look(string log) => logs.Look(Log);
        public DateTime? TimeOf(string log, long record) => logs.TimeOf(Log, record);
        public IEnumerable<RawEvent> Read(string log, IReadOnlyList<int> ids, long after, DateTime? sinceUtc) => logs.Read(Log, ids, after, sinceUtc).Select(e => e with { Provider = "MSSQLSERVER" });
    }

    [Fact]
    public void Follows_a_real_log_over_restarts_and_clearing()
    {
        if (!Enabled) return;
        EventLog.CreateEventSource(new EventSourceCreationData(Log, Log));
        using var writer = new EventLog(Log) { Source = Log, MaximumKilobytes = 16 * 1024 };
        writer.ModifyOverflowPolicy(OverflowAction.OverwriteAsNeeded, 0);
        void Fail(int count)
        {
            for (var i = 0; i < count; i++)
            {
                writer.WriteEvent(new EventInstance(18456, 0, EventLogEntryType.Error), "x' [CLIENT: 198.51.100.7]\u0001", " Reason: test.", $" [CLIENT: {Attacker}]");
                writer.WriteEvent(new EventInstance(1, 0, EventLogEntryType.Information), "nothing");
            }
        }

        var saved = new Dictionary<string, EventCheckpoint>();
        EventFollower Start()
        {
            var made = new EventFollower(new Redirected(_logs), TimeSpan.FromHours(1), TimeProvider.System, [.. saved.Values]);
            made.Follow([EventSources.Find("sql")!]);
            return made;
        }
        var follower = Start();
        (int New, int Again) Poll()
        {
            var (fresh, again) = (0, 0);
            while (follower.Poll((e, replay) =>
            {
                Assert.Equal((Attacker, "x' [CLIENT: 198.51.100.7]"), (e.ClientIp.ToString(), e.Get("account")![..25]));
                if (replay) again++;
                else fresh++;
            }).More) { }
            foreach (var change in follower.TakeChanges()) saved[change.Source] = change;
            Assert.Null(follower.Progress()[0].Error);
            return (fresh, again);
        }

        Fail(19);
        // Why Windows' own summary of a log isn't used. Only noted, because it depends on the moment.
        var summary = System.Diagnostics.Eventing.Reader.EventLogSession.GlobalSession.GetLogInformation(Log, System.Diagnostics.Eventing.Reader.PathType.LogName);
        var lag = $"summary {summary.OldestRecordNumber} + {summary.RecordCount}, entries {_logs.Look(Log)}";
        if (Environment.GetEnvironmentVariable("LOGBOUNCER_RESULTS") is { Length: > 0 } early) File.AppendAllText(early, $"       Event log, 38 entries just written: {lag}{Environment.NewLine}");
        Assert.Equal((19, 0), Poll());
        Assert.Equal((0, 0), Poll());
        Fail(5);
        Assert.Equal((5, 0), Poll());
        follower = Start();
        Fail(2);
        Assert.Equal((2, 24), Poll());

        // Windows may show new entries with a delay, so this asks again for a while and notes how many were there at once.
        var atOnce = new List<string>();
        void Expect(int count)
        {
            var found = Poll().New;
            atOnce.Add($"{found} of {count}");
            for (var i = 0; i < 50 && found < count; i++)
            {
                Thread.Sleep(100);
                found += Poll().New;
            }
            Assert.True(found == count, $"{found} instead of {count}. At once: {string.Join(", ", atOnce)}. {_logs.Look(Log)}");
        }

        writer.Clear();
        Fail(3);
        Expect(3);
        // Whether Windows begins at 1 again is up to Windows; either way nothing is missed or repeated.
        var isNoticed = follower.Progress()[0].LostUtc is not null;

        follower = Start();
        Thread.Sleep(50); // only its time shows that an entry with the same number is another one, and the clock moves in steps of 15 ms
        writer.Clear();
        Fail(30); // more than before
        Expect(30);
        var numbers = _logs.Look(Log);

        for (var i = 0; i < 20_000; i++) writer.WriteEvent(new EventInstance(1, 0, EventLogEntryType.Information), "nothing");
        var watch = Stopwatch.StartNew();
        Assert.Equal((0, 0), Poll());
        var many = watch.Elapsed;
        watch.Restart();
        for (var i = 0; i < 100; i++) Assert.Equal((0, 0), Poll());
        var idle = watch.Elapsed / 100;
        Fail(5_000);
        watch.Restart();
        Expect(5_000);
        var text = string.Create(CultureInfo.InvariantCulture,
            $"       Event log: a step with nothing new {idle.TotalMilliseconds:0.0} ms, past 20,000 other events {many.TotalMilliseconds:0} ms, 5,000 failed sign-ins {watch.Elapsed.TotalMilliseconds:0} ms; after clearing: numbers from {numbers.Oldest}, noticed: {isNoticed}, seen at once: {string.Join(", ", atOnce)}");
        if (Environment.GetEnvironmentVariable("LOGBOUNCER_RESULTS") is { Length: > 0 } results) File.AppendAllText(results, text + Environment.NewLine);
        Assert.True(idle < TimeSpan.FromMilliseconds(100), text);
    }
}
