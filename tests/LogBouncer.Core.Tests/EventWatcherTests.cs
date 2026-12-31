using System.Text;
using LogBouncer.Core.Control;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;
using LogBouncer.Core.Watching;

namespace LogBouncer.Core.Tests;

/// <summary>The service on made-up event logs.</summary>
public sealed class EventWatcherTests
{
    private const string Attacker = TestEvents.Attacker;
    private const string EnforceAll = """{ "enforce": [ "rdp-guess", "logon-guess", "smb-guess", "sql-guess", "ssh-guess" ] }""";

    public static TheoryData<string> Sources => [.. EventSources.All.Select(s => s.Name)];

    /// <summary>Failed sign-ins, one per second, the last one now.</summary>
    private static void Fail(WatcherHarness h, string source, int count, string ip = Attacker, string user = "guess", TimeSpan? ago = null)
    {
        var end = h.Time.GetUtcNow().UtcDateTime - (ago ?? TimeSpan.Zero);
        for (var i = count - 1; i >= 0; i--) h.Events.Add(source, end.AddSeconds(-i), TestEvents.Failure(source, ip, user));
    }

    private static string[] Problems(WatcherHarness h) => [.. h.Status().Problems.Select(p => p.Code).Where(c => c.StartsWith("Problem_EventLog", StringComparison.Ordinal))];

    [Theory]
    [MemberData(nameof(Sources))]
    public void Built_in_rules_only_observe(string source)
    {
        using var h = new WatcherHarness();
        Fail(h, source, 40);
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        var ban = Assert.Single(h.Bans(observed: true));
        Assert.Equal((Attacker, "event:" + source, TimeSpan.FromHours(1)), (ban.Ip, ban.Site, ban.UntilUtc - ban.FromUtc));
        Assert.EndsWith("-guess", ban.Rule);
    }

    /// <summary>The status says "since the service started". A changed rule file makes a new follower, which begins at zero.</summary>
    [Fact]
    public void The_numbers_read_go_on_when_rules_change()
    {
        using var h = new WatcherHarness();
        (long, long) Read() => h.Status().EventSources.Where(e => e.Source == "ssh").Select(e => (e.Events, e.NoAddress)).Single();
        void Save(string name)
        {
            const string rule = """{ "version": 1, "rules": [ { "id": "NAME", "source": "ssh", "match": { "field": "event", "equals": 4 }, "trigger": { "count": 90, "window": "5m" } } ] }""";
            Assert.Null(h.Watcher.Answer(new ControlRequest { Command = ControlCommand.SaveRuleFile, FileName = name + ".json", FileText = rule.Replace("NAME", name) }).Error);
            h.Run();
        }
        Fail(h, "ssh", 3);
        h.Run();
        Assert.Equal((3, 0), Read());
        Save("one");
        Assert.Equal((3, 0), Read()); // read again for the counters, but not counted again
        Fail(h, "ssh", 2);
        h.Run();
        Assert.Equal((5, 0), Read());
        Save("two");
        Save("three");
        Assert.Equal((5, 0), Read());
        h.Restart();
        h.Run();
        Assert.Equal((0, 0), Read());
    }

    [Theory]
    [MemberData(nameof(Sources))]
    public void An_enforced_rule_bans_at_its_limit_and_not_before(string source)
    {
        using var h = new WatcherHarness(EnforceAll);
        var limit = RuleLoader.LoadDefaults().Rules.Single(r => r.Source == source && r.Id.EndsWith("-guess", StringComparison.Ordinal)).Count;
        Fail(h, source, limit - 1);
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Fail(h, source, 1);
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
        Assert.Equal(TimeSpan.FromHours(1), Assert.Single(h.Bans()) is var ban ? ban.UntilUtc - ban.FromUtc : default);
    }

    [Theory]
    [MemberData(nameof(Sources))]
    public void Local_and_own_addresses_are_never_banned(string source)
    {
        using var h = new WatcherHarness(EnforceAll);
        h.Machine.Own = ["203.0.113.50"];
        h.Machine.Admins = ["203.0.113.60"];
        foreach (var ip in new[] { "127.0.0.1", "::1", "192.168.1.9", "203.0.113.50", "203.0.113.60" }) Fail(h, source, 40, ip);
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Assert.Equal(5, h.Status().Skipped.Select(s => s.Ip).Distinct().Count());
    }

    /// <summary>People type passwords in the user name field.</summary>
    [Fact]
    public void A_user_name_is_nowhere_to_be_found()
    {
        const string secret = "Hunter2!";
        using var h = new WatcherHarness(EnforceAll);
        foreach (var source in EventSources.All)
        {
            Fail(h, source.Name, 40, user: secret);
            Fail(h, source.Name, 40, "10.1.2.3", secret);
            Fail(h, source.Name, 40, "203.0.113.99", secret, ago: TimeSpan.FromHours(3));
        }
        h.Run();
        Assert.NotEmpty(h.Bans());
        Assert.NotEmpty(h.Status().Skipped);
        var answers = string.Join("\n", h.Bans(all: true).Concat(h.Bans(observed: true, all: true)).Select(b => b.ToString()).Append(System.Text.Json.JsonSerializer.Serialize(h.Status()))
            .Append(System.Text.Json.JsonSerializer.Serialize(h.Watcher.Answer(new ControlRequest { Command = ControlCommand.RuleImpact, Rule = "logon-names" }))));
        Assert.DoesNotContain(secret, answers);
        h.Restart();
        foreach (var file in Directory.GetFiles(h.Data, "*", SearchOption.AllDirectories))
        {
            var bytes = File.ReadAllBytes(file);
            Assert.True(bytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes(secret)) < 0 && bytes.AsSpan().IndexOf(Encoding.Unicode.GetBytes(secret)) < 0, file);
        }
    }

    // --- the place in the log

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_restart_in_the_middle_of_an_attack_counts_once(bool logStartsTooEarly)
    {
        using var h = new WatcherHarness(EnforceAll);
        h.Events.StartsTooEarly = logStartsTooEarly;
        Fail(h, "rdp", 19);
        h.Run();
        for (var i = 0; i < 3; i++)
        {
            h.Restart();
            h.Run();
        }
        Assert.Empty(h.Firewall.Rules);
        Assert.Empty(h.Status().Skipped);
        Fail(h, "rdp", 1);
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
    }

    /// <summary>Whatever the pieces, limits and restarts: each event is new exactly once and in order, and after a restart at least the whole window before it comes again.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void Every_event_is_new_once_and_the_window_is_replayed(int seed)
    {
        var random = new Random(seed);
        var logs = new FakeEventLogs { StartsTooEarly = seed % 2 == 0 };
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(new DateTimeOffset(TestLog.Start));
        var window = TimeSpan.FromMinutes(20);
        var written = new List<DateTime>();
        var handled = new List<DateTime>();
        var saved = new Dictionary<string, EventCheckpoint>();
        EventFollower Start()
        {
            var follower = new EventFollower(logs, window, time, [.. saved.Values]);
            follower.Follow([EventSources.Find("ssh")!]);
            return follower;
        }
        var follower = Start();
        var restarts = 0;
        List<DateTime>? replayed = null;
        for (var i = 0; i < 400; i++)
        {
            for (var n = random.Next(12); n > 0; n--)
            {
                time.Advance(TimeSpan.FromSeconds(random.NextDouble() * (random.Next(40) == 0 ? 3000 : 20)));
                var now = time.GetUtcNow().UtcDateTime;
                if (random.Next(3) == 0) logs.Add("ssh", now, TestEvents.Ssh("Connection closed"));
                else { logs.Add("ssh", now); written.Add(now); }
            }
            // Whatever comes later is newer than the saved place, so the window reaches back from there.
            DateTime Place() => saved.TryGetValue("ssh", out var c) && c.At.Record > 0 ? c.At.TimeUtc : DateTime.MaxValue;
            var before = Place();
            var known = handled.Count;
            bool more;
            do
            {
                more = follower.Poll((e, replay) => (replay ? replayed ??= [] : handled).Add(e.TimeUtc), 1 + random.Next(30)).More;
                foreach (var change in follower.TakeChanges()) saved[change.Source] = change;
                if (more && random.Next(10) == 0) { follower = Start(); replayed = null; restarts++; known = handled.Count; before = Place(); }
            } while (more);
            if (replayed is not null)
            {
                var tail = handled.Take(known).Where(t => t > before - window).ToArray();
                Assert.Equal(tail, replayed.Where(t => t > before - window));
                replayed = null;
            }
            if (random.Next(4) == 0) { follower = Start(); restarts++; }
        }
        Assert.True(restarts > 50);
        Assert.Equal(written, handled);
        Assert.Null(follower.Progress()[0].LostUtc);
    }

    /// <summary>Whatever the pieces and limits per step: the counters see each event once.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Pieces_change_nothing(int seed)
    {
        var random = new Random(seed);
        using var h = new WatcherHarness();
        h.EventBatchSize = 13;
        h.Events.StartsTooEarly = seed == 3;
        var all = new List<(string Source, DateTime Time, string Xml)>();
        var time = h.Time.GetUtcNow().UtcDateTime;
        for (var i = 0; i < 4000; i++)
        {
            time = time.AddSeconds(random.NextDouble() * 6);
            var source = random.Next(2) == 0 ? "ssh" : "windows-logon";
            all.Add((source, time, TestEvents.Failure(source, $"203.0.113.{random.Next(1, 12)}", "u" + random.Next(40))));
        }
        for (var i = 0; i < all.Count;)
        {
            var part = all.Skip(i).Take(random.Next(1, 300)).ToArray();
            foreach (var e in part)
            {
                h.Events.Add(e.Source, e.Time, e.Xml);
                if (random.Next(3) == 0) h.Events.Add(TestEvents.Of(e.Source).Log, e.Time, 1, "x", "<Event/>"); // entries nobody asks for
            }
            i += part.Length;
            h.Run(part[^1].Time - h.Time.GetUtcNow().UtcDateTime + TimeSpan.FromSeconds(1));
        }

        // The same events at once, each source by itself: how often a rule reached its limit.
        var expected = new SortedDictionary<string, long>(StringComparer.Ordinal);
        var engine = new RuleEngine(RuleLoader.LoadDefaults().Rules);
        var hits = new List<RuleHit>();
        foreach (var (source, at, xml) in all)
        {
            var e = TestEvents.Read(source, xml, at);
            engine.Process(e, IpKey.From(e.ClientIp), hits);
            foreach (var hit in hits.Where(x => x.Triggered)) expected[hit.Rule.Id] = expected.GetValueOrDefault(hit.Rule.Id) + 1;
        }
        var live = new SortedDictionary<string, long>(StringComparer.Ordinal);
        foreach (var rule in expected.Keys)
            live[rule] = h.Watcher.Answer(new ControlRequest { Command = ControlCommand.RuleImpact, Rule = rule, Top = 1000 }).Impact!.Entries.Sum(e => e.Count);
        Assert.True(expected.Values.Sum() > 50);
        Assert.Equal(expected, live);
    }

    [Fact]
    public void The_first_start_reads_one_day_and_bans_for_nothing_old()
    {
        using var h = new WatcherHarness(EnforceAll);
        Fail(h, "rdp", 40, "203.0.113.1", ago: TimeSpan.FromHours(25));
        Fail(h, "rdp", 40, "203.0.113.2", ago: TimeSpan.FromHours(20));
        Fail(h, "rdp", 40, "203.0.113.3");
        h.Run();
        Assert.Equal(["203.0.113.3"], h.Firewall.Blocked);
        Assert.Equal(("203.0.113.2", Storage.Skip.TooOld), h.Status().Skipped.Select(s => (s.Ip, s.Reason)).Single());
        Assert.Equal(80, h.Status().EventSources.Single(s => s.Source == "rdp").Events);
        Assert.Empty(Problems(h));
    }

    [Fact]
    public void A_cleared_log_goes_on_and_repeats_nothing()
    {
        using var h = new WatcherHarness(EnforceAll);
        Fail(h, "rdp", 15);
        h.Run();
        h.Events.Clear(FakeEventLogs.RdpLog); // its numbers begin at 1 again
        Fail(h, "rdp", 4);
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Assert.Equal(["Problem_EventLogLost"], Problems(h));
        Fail(h, "rdp", 1);
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
        h.Run(TimeSpan.FromHours(1.1));
        Assert.Empty(Problems(h)); // said long enough
    }

    /// <summary>Found by the test with a real log: the first events after clearing can have the very time of the last one before.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    public void Events_right_after_clearing_count_also_with_the_same_time(int seconds)
    {
        using var h = new WatcherHarness(EnforceAll);
        var time = h.Time.GetUtcNow().UtcDateTime;
        for (var i = 0; i < 30; i++) h.Events.Add("rdp", time, TestEvents.Failure("rdp", "203.0.113.1"));
        h.Run();
        h.Events.Clear(FakeEventLogs.RdpLog);
        for (var i = 0; i < 20; i++) h.Events.Add("rdp", time.AddSeconds(seconds));
        h.Run();
        Assert.Equal(50, h.Status().EventSources.Single(s => s.Source == "rdp").Events);
        h.Restart();
        h.Run();
        Assert.Equal(0, h.Status().EventSources.Single(s => s.Source == "rdp").Events);
    }

    /// <summary>Found by the test with a real log: a log whose numbers are too low looks like a cleared one. Counting twice could ban somebody who mistyped.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Numbers_that_are_too_low_count_nothing_twice(bool restart)
    {
        using var h = new WatcherHarness(EnforceAll);
        Fail(h, "rdp", 15);
        h.Run();
        foreach (var lag in new[] { 1, 5, 14, 15, 0 })
        {
            h.Events.Lags = lag;
            if (restart) h.Restart();
            h.Run();
        }
        Assert.Empty(h.Firewall.Rules);
        Assert.Empty(Problems(h));
        Fail(h, "rdp", 4);
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Fail(h, "rdp", 1);
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
    }

    [Fact]
    public void An_empty_cleared_log_is_no_reason_to_stop()
    {
        using var h = new WatcherHarness(EnforceAll);
        Fail(h, "rdp", 5);
        h.Run();
        h.Events.Clear(FakeEventLogs.RdpLog);
        h.Run();
        h.Run();
        Fail(h, "rdp", 15);
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
    }

    /// <summary>Its numbers have passed the saved one again, so only the time shows that it isn't the same entry.</summary>
    [Fact]
    public void A_log_that_was_cleared_and_filled_while_the_service_was_off()
    {
        using var h = new WatcherHarness(EnforceAll);
        Fail(h, "rdp", 10, "203.0.113.1");
        h.Run();
        h.Restart();
        h.Events.Clear(FakeEventLogs.RdpLog);
        h.Time.Advance(TimeSpan.FromMinutes(5));
        Fail(h, "rdp", 25); // the first ten have numbers that were handled before
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
        Assert.Equal(["Problem_EventLogLost"], Problems(h));
        Assert.Equal(25, h.Status().EventSources.Single(s => s.Source == "rdp").Events);
    }

    [Fact]
    public void Overwritten_events_are_reported_and_the_rest_is_read()
    {
        using var h = new WatcherHarness(EnforceAll);
        Fail(h, "ssh", 5);
        h.Run();
        Fail(h, "ssh", 60);
        h.Events.Logs[FakeEventLogs.SshLog].RemoveRange(0, 30); // a small log during an attack
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
        Assert.Equal(["Problem_EventLogLost"], Problems(h));
        Assert.Equal(40, h.Status().EventSources.Single(s => s.Source == "ssh").Events);
    }

    /// <summary>In a busy "Security" log, failed logons can be rare. Each step must begin behind everything seen, not behind the last match.</summary>
    [Fact]
    public void Nothing_is_searched_twice()
    {
        using var h = new WatcherHarness();
        h.Events.StartsTooEarly = false;
        for (var i = 0; i < 50; i++) h.Events.Add(FakeEventLogs.SshLog, h.Time.GetUtcNow().UtcDateTime.AddSeconds(i - 50), 4, "OpenSSH", TestEvents.Ssh("Connection closed"));
        h.Run();
        Assert.Equal(50, h.Events.HandedOver);
        for (var i = 0; i < 5; i++) h.Run();
        Assert.Equal(50, h.Events.HandedOver);
        h.Events.Add(FakeEventLogs.SshLog, h.Time.GetUtcNow().UtcDateTime, 1, "x", "<Event/>");
        h.Run();
        h.Restart();
        h.Run(TimeSpan.FromHours(3));
        h.Restart();
        h.Run();
        Assert.True(h.Events.HandedOver <= 150);
        Assert.Equal(51, Mark(h, "ssh").Record); // also past the entry nobody asked for
    }

    private static EventMark Mark(WatcherHarness h, string source)
    {
        h.Restart();
        using var store = new Storage.Store(Path.Combine(h.Data, Watcher.DatabaseName));
        return store.EventCheckpoints().Single(c => c.Source == source).At;
    }

    // --- logs that can't be used

    [Theory]
    [InlineData(EventLogState.Missing, "Problem_EventLogMissing")]
    [InlineData(EventLogState.Off, "Problem_EventLogOff")]
    public void A_log_that_is_not_there_matters_only_to_rules_that_ban(EventLogState state, string problem)
    {
        using var h = new WatcherHarness();
        h.Events.States[FakeEventLogs.SshLog] = state;
        h.Run();
        Assert.Empty(Problems(h));
        Assert.Equal(state, h.Status().EventSources.Single(s => s.Source == "ssh").State);
        h.Settings(EnforceAll);
        h.Run(TimeSpan.FromSeconds(20));
        Assert.Equal([problem], Problems(h));
        Assert.Contains("ssh-guess", h.Status().Problems.Single(p => p.Code == problem).ToString());
    }

    [Fact]
    public void One_unreadable_log_does_not_stop_the_others()
    {
        using var h = new WatcherHarness(EnforceAll);
        h.Events.Fails[FakeEventLogs.LogonLog] = "Access is denied.";
        Fail(h, "windows-logon", 40, "203.0.113.1");
        Fail(h, "ssh", 40, "203.0.113.2");
        h.Append(TestLog.Line(uri: "/.env", status: 404, ip: "203.0.113.3"));
        h.Run();
        Assert.Equal(["203.0.113.2"], h.Firewall.Blocked);
        Assert.Equal(1, h.Status().Requests);
        Assert.Equal("Access is denied.", h.Status().EventSources.Single(s => s.Source == "windows-logon").Error);
        Assert.Equal(["Problem_EventLog"], Problems(h));
        h.Events.Fails.Clear();
        h.Run(); // and nothing of it was lost
        Assert.Equal(["203.0.113.1", "203.0.113.2"], h.Firewall.Blocked);
        Assert.Empty(Problems(h));
    }

    [Fact]
    public void Only_logs_that_active_rules_need_are_read()
    {
        using var h = new WatcherHarness();
        Directory.CreateDirectory(Path.Combine(h.Data, SettingsSource.RulesFolder));
        File.WriteAllText(Path.Combine(h.Data, SettingsSource.RulesFolder, "off.json"), """
            { "rules": [ { "id": "rdp-guess", "enabled": false, "source": "rdp", "match": { "field": "event", "equals": 140 }, "trigger": { "count": 9, "window": "5m" } } ] }
            """);
        h.Events.Fails[FakeEventLogs.RdpLog] = "must not be read";
        h.Run();
        Assert.Equal(["windows-logon", "smb", "sql", "ssh"], h.Status().EventSources.Select(s => s.Source));
        Assert.Empty(Problems(h));
    }

    [Fact]
    public void Events_without_an_address_are_counted_for_nobody()
    {
        using var h = new WatcherHarness(EnforceAll);
        for (var i = 0; i < 100; i++) h.Events.Add("windows-logon", h.Time.GetUtcNow().UtcDateTime, TestEvents.Logon("-", "198.51.100.7", workstation: "198.51.100.7"));
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Assert.Empty(h.Bans(observed: true));
        Assert.Equal((100, 100), h.Status().EventSources.Where(s => s.Source == "windows-logon").Select(s => (s.Events, s.NoAddress)).Single());
    }

    // --- bans

    [Fact]
    public void Unbanning_forgets_the_events_before_it()
    {
        using var h = new WatcherHarness(EnforceAll);
        Fail(h, "ssh", 30);
        h.Run();
        Assert.Null(h.Ask(ControlCommand.Unban, Attacker).Error);
        h.Run();
        h.Restart();
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Fail(h, "ssh", 19, ago: TimeSpan.Zero);
        h.Run();
        Assert.Empty(h.Firewall.Rules);
    }

    [Fact]
    public void Two_logs_for_one_attack_make_one_ban()
    {
        using var h = new WatcherHarness(EnforceAll);
        for (var i = 0; i < 3; i++)
        {
            Fail(h, "rdp", 60);
            Fail(h, "windows-logon", 60);
            h.Run();
        }
        Assert.Equal(TimeSpan.FromHours(1), Assert.Single(h.Bans(all: true)) is var ban ? ban.UntilUtc - ban.FromUtc : default);
    }

    /// <summary>What IIS rules observe must stay the same as a scan of the logs finds, also for addresses that guess passwords.</summary>
    [Fact]
    public void Events_do_not_change_what_iis_rules_observe()
    {
        using var h = new WatcherHarness();
        var random = new Random(5);
        for (var hour = 0; hour < 8; hour++)
        {
            for (var ip = 1; ip <= 12; ip++)
            {
                if (random.Next(2) == 0) Fail(h, "ssh", 40, $"203.0.113.{ip}");
                if (random.Next(2) == 0) h.Append(TestLog.Line(hour * 3600 + ip + 60, ip: $"203.0.113.{ip}", uri: "/.git/config", status: 404), TestLog.Line(hour * 3600 + ip + 70, ip: $"203.0.113.{ip}", uri: "/.env", status: 404), TestLog.Line(hour * 3600 + ip + 80, ip: $"203.0.113.{ip}", uri: "/x/.env", status: 404));
            }
            h.Run(TimeSpan.FromHours(1));
            if (random.Next(3) == 0) h.Restart();
        }
        var observed = h.Bans(observed: true, all: true);
        var live = observed.Where(b => !b.Site.StartsWith(EventSources.SitePrefix, StringComparison.Ordinal)).Select(b => (b.Ip, b.FromUtc)).GroupBy(b => b.Ip)
            .Select(g => (g.Key, g.Count(), g.Min(b => b.FromUtc))).OrderBy(b => b.Key, StringComparer.Ordinal).ToArray();
        Assert.Contains(observed, b => b.Site == "event:ssh");

        var scan = new LogScanner(RuleLoader.LoadDefaults().Rules, new ScanOptions { Top = 1000 }).Scan(h.Folder.Path("W3SVC1"));
        Assert.Equal(scan.WouldBan.Select(b => (b.Ip, b.Bans, b.FirstUtc)).OrderBy(b => b.Ip, StringComparer.Ordinal), live);
        Assert.Contains(scan.Warnings, w => w.EndsWith("not IIS logs: 12", StringComparison.Ordinal));
        Assert.DoesNotContain(scan.Rules, r => r.Id == "ssh-guess");
    }

    /// <summary>
    /// The ban lasts an hour and the window a day, so the old names are still in the window when the ban ends. After a restart
    /// they are read again and must not lead to a second ban together with a few new ones. The first names have left the window by
    /// then: with all 20, the count would reach the limit again while reading, and nobody would notice the mistake.
    /// </summary>
    [Theory]
    [InlineData("203.0.113.7", false)]
    [InlineData("203.0.113.7", true)]
    [InlineData("2001:db8::7", true)]
    public void Names_that_led_to_a_ban_do_not_count_for_the_next_one(string ip, bool restart)
    {
        using var h = new WatcherHarness();
        var name = 0;
        void Guess(int count, int minutesApart)
        {
            for (var i = 0; i < count; i++)
            {
                h.Events.Add("ssh", h.Time.GetUtcNow().UtcDateTime, TestEvents.SshFailed(ip, $"name{name++}"));
                h.Run(TimeSpan.FromMinutes(minutesApart));
            }
        }
        BanEntry[] Slow() => [.. h.Bans(observed: true, all: true).Where(b => b.Rule == "ssh-names-slow")];

        Guess(20, 20);
        Assert.Single(Slow());
        h.Run(TimeSpan.FromHours(19));
        if (restart) h.Restart();
        Guess(19, 7);
        Assert.Single(Slow());
        if (restart) h.Restart();
        Guess(1, 7); // these are 20 new ones
        Assert.Equal(2, Slow().Length);
    }

    [Fact]
    public void Remembered_limits_are_deleted_in_time()
    {
        using var h = new WatcherHarness();
        for (var i = 0; i < 20; i++) h.Events.Add("ssh", h.Time.GetUtcNow().UtcDateTime.AddSeconds(i), TestEvents.SshFailed(user: $"name{i}"));
        h.Run(TimeSpan.FromMinutes(1));
        int Count()
        {
            h.Restart();
            using var store = new LogBouncer.Core.Storage.Store(Path.Combine(h.Data, Watcher.DatabaseName));
            return store.Limits().Count;
        }
        Assert.Equal(1, Count()); // the rules of an hour need none
        h.Run(TimeSpan.FromDays(1));
        Assert.Equal(1, Count());
        h.Run(TimeSpan.FromDays(2));
        Assert.Equal(0, Count());
    }

    // --- logbouncer events

    [Fact]
    public void The_scan_of_event_logs_only_gives_numbers()
    {
        var logs = new FakeEventLogs();
        logs.States[FakeEventLogs.SshLog] = EventLogState.Missing;
        logs.Fails[FakeEventLogs.SmbLog] = "denied";
        for (var i = 0; i < 45; i++) logs.Add("windows-logon", TestLog.Start.AddSeconds(i), TestEvents.Logon(i % 3 == 0 ? "10.0.0.9" : Attacker, "secret" + i, sub: i % 2 == 0 ? "0xc0000064" : "0xc000006a"));
        logs.Add("windows-logon", TestLog.Start.AddSeconds(50), TestEvents.Logon("-"));
        logs.Add("windows-logon", TestLog.Start.AddDays(-3), TestEvents.Logon());
        var report = new EventCounter(logs, RuleLoader.LoadDefaults().Rules).Scan(TestLog.Start.AddDays(-1));
        Assert.Equal(["rdp", "windows-logon", "smb", "sql", "ssh"], report.Select(r => r.Source.Name));
        var logon = report[1];
        Assert.Equal((46, 2, 1, 30), (logon.Failures, logon.Ips, logon.PrivateIps, logon.Busiest));
        Assert.Equal((1, 23, 22, 45), (logon.NoAddress["12"], logon.Reasons["unknown-user"], logon.Reasons["wrong-password"], logon.LogonTypes["3"]));
        Assert.Equal((45, 2, 1, 1), logon.Rules.Where(r => r.Id == "logon-guess").Select(r => (r.Hits, r.Ips, r.Triggers, r.TriggerIps)).Single());
        Assert.Equal(("denied", EventLogState.Missing), (report[2].Error, report[4].State));
    }
}
