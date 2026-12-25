using LogBouncer.Core.Control;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;

namespace LogBouncer.Core.Tests;

/// <summary>The Tester's way through the event logs.</summary>
public sealed class EventScannerTests
{
    private const string Attacker = TestEvents.Attacker;

    private readonly FakeEventLogs _logs = new();

    private IReadOnlyList<EventScan> Scan(ScanOptions? options = null, IReadOnlyList<Rule>? rules = null) =>
        new EventScanner(_logs, rules ?? RuleLoader.LoadDefaults().Rules, options ?? new ScanOptions { Top = 1000 }).Scan();

    private EventScan Scan(string source, ScanOptions? options = null) => Scan(options).Single(s => s.Source.Name == source);

    private void Fail(string source, int count, string ip = Attacker, double startMinute = 0, string user = "guess")
    {
        for (var i = 0; i < count; i++) _logs.Add(source, TestLog.Start.AddMinutes(startMinute).AddSeconds(i), TestEvents.Failure(source, ip, user));
    }

    /// <summary>The Tester has to find what the service observes, whatever the pieces and restarts, and whichever log is read first.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void The_service_observes_what_a_scan_finds(int seed)
    {
        var random = new Random(seed);
        using var h = new WatcherHarness();
        h.EventBatchSize = 83;
        string[] sources = [.. EventSources.All.Select(s => s.Name)];
        for (var step = 0; step < 60; step++)
        {
            var from = h.Time.GetUtcNow().UtcDateTime;
            var minutes = random.Next(5, 180);
            // Some addresses fail in several logs at the same time, some change their user name, one is protected, one has no address.
            var events = Enumerable.Range(0, random.Next(1, 6)).SelectMany(_ =>
            {
                var ip = random.Next(12) switch { 0 => "10.1.2.3", var n => $"203.0.113.{n}" };
                var at = random.NextDouble() * minutes / 2;
                return sources.Where(_ => random.Next(2) == 0).ToArray().SelectMany(source => Enumerable.Range(0, random.Next(5, 90)).Select(i =>
                    (Source: source, Time: from.AddMinutes(at).AddSeconds(i * 2 + random.NextDouble()), Xml: source == "windows-logon" && random.Next(20) == 0 ? TestEvents.Logon("-") : TestEvents.Failure(source, ip, "u" + random.Next(30)))));
            }).OrderBy(e => e.Time).ToArray();
            foreach (var e in events) h.Events.Add(e.Source, e.Time, e.Xml);
            h.Run(TimeSpan.FromMinutes(minutes));
            if (random.Next(3) == 0) h.Restart();
        }

        var live = h.Bans(observed: true, all: true).GroupBy(b => (b.Site, b.Ip))
            .Select(g => (g.Key.Site, g.Key.Ip, g.Count(), g.Min(b => b.FromUtc), g.Max(b => b.FromUtc), g.MinBy(b => b.FromUtc)!.Evidence)).Order().ToArray();
        var scan = new EventScanner(h.Events, RuleLoader.LoadDefaults().Rules, new ScanOptions { Top = 1000 }).Scan();
        var expected = scan.SelectMany(s => s.Report.WouldBan).Select(b => (b.Site, b.Ip, b.Bans, b.FirstUtc, b.LastUtc, b.Evidence)).Order().ToArray();
        Assert.Equal(5, expected.Select(e => e.Site).Distinct().Count());
        Assert.True(expected.Sum(e => e.Bans) > 40 && expected.Any(e => e.Bans > 1));
        Assert.Contains(expected.GroupBy(e => e.Ip), g => g.Count() > 1);
        Assert.Equal(expected, live);
    }

    [Fact]
    public void An_attacker_in_two_logs_is_observed_once_per_log_also_after_a_restart()
    {
        using var h = new WatcherHarness();
        void Attack()
        {
            var now = h.Time.GetUtcNow().UtcDateTime;
            foreach (var source in new[] { "sql", "windows-logon" })
                for (var i = 0; i < 30; i++) h.Events.Add(source, now.AddSeconds(i), TestEvents.Failure(source));
            h.Run(TimeSpan.FromMinutes(1));
        }
        Attack();
        Assert.Equal(["event:sql", "event:windows-logon"], h.Bans(observed: true).Select(b => b.Site).Order());
        h.Restart();
        h.Run(TimeSpan.FromHours(3));
        Attack();
        // The second step of the ladder in both, not the third in the one that was read last.
        Assert.Equal([24, 24], h.Bans(observed: true).Select(b => (b.UntilUtc - b.FromUtc).TotalHours));
        // An unban clears all of them.
        h.Ask(ControlCommand.Unban, Attacker);
        h.Restart();
        h.Run(TimeSpan.FromHours(3));
        Attack();
        Assert.Equal([1, 1], h.Bans(observed: true).Select(b => (b.UntilUtc - b.FromUtc).TotalHours));
    }

    [Fact]
    public void Shows_addresses_and_reasons_but_no_user_name()
    {
        Fail("windows-logon", 45, user: "Hunter2!");
        Fail("windows-logon", 45, "198.51.100.9", user: "Hunter2!");
        Fail("windows-logon", 45, "10.1.2.3", user: "Hunter2!");
        _logs.Add("windows-logon", TestLog.Start, TestEvents.Logon("-", "Hunter2!"));
        Assert.True(NeverBanList.TryParse("198.51.100.0/24", out var partner));
        var scan = Scan("windows-logon", new ScanOptions { NeverBan = new NeverBanList([.. NeverBanList.Defaults, partner.Value]) });
        Assert.Equal((true, 1L, 135L, 3), (scan.WasRead, scan.NoAddress, scan.Report.Requests, scan.Report.UniqueIps));
        var ban = Assert.Single(scan.Report.WouldBan);
        Assert.Equal((Attacker, "event:windows-logon", "Windows logon over the network: unknown user"), (ban.Ip, ban.Site, ban.Evidence));
        Assert.Equal(["10.1.2.3", "198.51.100.9"], scan.Report.Protected.Select(p => p.Ip).Order());
        var rule = scan.Report.Rules.Single(r => r.Id == "logon-guess");
        Assert.Equal((135L, 3, 3L), (rule.Hits, rule.Ips, rule.Triggers));
        Assert.Equal(135, Assert.Single(rule.Responses, r => r.Key == "unknown-user").Value);
        Assert.DoesNotContain("Hunter2", scan.Report.ToJson());
    }

    [Fact]
    public void Reads_only_what_its_rules_need()
    {
        Fail("ssh", 40);
        Fail("sql", 40);
        var rules = RuleLoader.LoadDefaults().Rules;
        Assert.Equal(["ssh"], Scan(rules: [.. rules.Where(r => r.Id == "ssh-guess")]).Select(s => s.Source.Name));
        Assert.Equal(40, _logs.HandedOver);
        Assert.Empty(Scan(rules: [.. rules.Where(r => r.Source == EventSources.Iis)]));
    }

    [Fact]
    public void Says_what_could_not_be_read()
    {
        _logs.States[FakeEventLogs.SshLog] = EventLogState.Missing;
        _logs.States[FakeEventLogs.RdpLog] = EventLogState.Off;
        _logs.Fails[FakeEventLogs.SmbLog] = "denied";
        Fail("sql", 40);
        var scans = Scan().ToDictionary(s => s.Source.Name);
        Assert.Equal((false, EventLogState.Missing), (scans["ssh"].WasRead, scans["ssh"].State));
        Assert.Equal((false, EventLogState.Off), (scans["rdp"].WasRead, scans["rdp"].State));
        Assert.Equal((false, "denied"), (scans["smb"].WasRead, scans["smb"].Error));
        Assert.Equal((true, null, TestLog.Start), (scans["sql"].WasRead, scans["sql"].Error, scans["sql"].OldestUtc));
        Assert.Equal((true, null), (scans["windows-logon"].WasRead, scans["windows-logon"].OldestUtc)); // empty
    }

    private sealed class Breaks(IEventLogs logs, int after) : IEventLogs
    {
        public EventLogInfo Look(string log) => logs.Look(log);
        public DateTime? TimeOf(string log, long record) => logs.TimeOf(log, record);
        public IEnumerable<RawEvent> Read(string log, IReadOnlyList<int> ids, long after1, DateTime? sinceUtc)
        {
            var i = 0;
            foreach (var e in logs.Read(log, ids, after1, sinceUtc)) yield return i++ < after ? e : throw new InvalidOperationException("broken");
        }
    }

    [Fact]
    public void A_log_that_breaks_off_keeps_what_was_read_and_says_so()
    {
        Fail("sql", 40);
        RuleSet rules = RuleLoader.LoadDefaults();
        EventScan Sql(int after) => new EventScanner(new Breaks(_logs, after), rules.Rules, new ScanOptions()).Scan().Single(s => s.Source.Name == "sql");
        Assert.Equal((true, "broken", 35L), (Sql(35).WasRead, Sql(35).Error, Sql(35).Report.Requests));
        Assert.Equal((false, "broken"), (Sql(0).WasRead, Sql(0).Error));
    }

    [Fact]
    public void Since_and_stop_are_respected()
    {
        Fail("ssh", 40);
        Fail("ssh", 10, startMinute: 90);
        _logs.StartsTooEarly = true; // a log may hand over more than was asked for
        Assert.Equal(10, Scan("ssh", new ScanOptions { SinceUtc = TestLog.Start.AddHours(1) }).Report.Requests);

        using var stop = new CancellationTokenSource();
        var before = _logs.HandedOver;
        var progress = new Direct(p => { if (p is { OfEventLogs: true, FilesDone: 4 }) stop.Cancel(); }); // ssh is the last of five
        Assert.Throws<OperationCanceledException>(() => new EventScanner(_logs, RuleLoader.LoadDefaults().Rules, new ScanOptions()).Scan(progress, stop.Token));
        Assert.Equal(before + 1, _logs.HandedOver);
    }

    private sealed class Direct(Action<ScanProgress> report) : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value) => report(value);
    }

    /// <summary>An office with an expired password fails all day; an attack of a few hours in a log where nothing else happens doesn't.</summary>
    [Fact]
    public void Marks_who_fails_through_much_of_the_day()
    {
        for (var hour = 0; hour < 24; hour++)
        {
            if (hour % 2 == 0) Fail("windows-logon", 35, "198.51.100.20", hour * 60);
            if (hour is >= 10 and < 14) Fail("windows-logon", 60, startMinute: hour * 60 + 5);
        }
        for (var hour = 0; hour < 3; hour++) Fail("sql", 120, startMinute: hour * 60);
        Assert.Equal([("198.51.100.20", true), (Attacker, false)], Scan("windows-logon").Report.WouldBan.Select(b => (b.Ip, b.Steady)).Order());
        Assert.False(Assert.Single(Scan("sql").Report.WouldBan).Steady);
        // Twelve hours are much of a day, but little of ten.
        _logs.Add("windows-logon", TestLog.Start.AddDays(10), TestEvents.Logon("192.0.2.1"));
        Assert.DoesNotContain(Scan("windows-logon").Report.WouldBan, b => b.Steady);
    }
}
