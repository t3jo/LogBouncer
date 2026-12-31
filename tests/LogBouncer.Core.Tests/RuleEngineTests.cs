using LogBouncer.Core.Detection;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;

namespace LogBouncer.Core.Tests;

public sealed class RuleEngineTests
{
    private const string Is404 = """{ "field": "status", "equals": 404 }""";

    /// <summary>The numbers of the events that reached the limit.</summary>
    private static List<int> Triggers(RuleEngine engine, params IEnumerable<IisLogEvent> events)
    {
        var hits = new List<RuleHit>();
        var result = new List<int>();
        var i = 0;
        foreach (var e in events)
        {
            engine.Process(e, IpKey.From(e.ClientIp), hits);
            if (hits.Any(h => h.Triggered)) result.Add(i);
            i++;
        }
        return result;
    }

    private static RuleEngine Engine(string trigger, string match = Is404, string more = "", int maxIps = 1000) =>
        new([RuleLoaderTests.One(match, trigger, more)], maxIps);

    [Fact]
    public void Counts_within_the_window_and_starts_again_after_the_limit()
    {
        var engine = Engine("""{ "count": 3, "window": "1m" }""");
        Assert.Equal([2, 5], Triggers(engine, Enumerable.Range(0, 7).Select(i => TestLog.Event(i, status: 404))));
    }

    [Fact]
    public void Slow_requests_never_reach_the_limit()
    {
        var engine = Engine("""{ "count": 3, "window": "1m" }""");
        Assert.Empty(Triggers(engine, Enumerable.Range(0, 50).Select(i => TestLog.Event(i * 30, status: 404))));
        Assert.Equal([2], Triggers(Engine("""{ "count": 3, "window": "1m" }"""), Enumerable.Range(0, 3).Select(i => TestLog.Event(i * 29.5, status: 404))));
    }

    [Fact]
    public void A_burst_within_one_second_is_counted_in_full() =>
        Assert.Equal([4], Triggers(Engine("""{ "count": 5, "window": "5m" }"""), Enumerable.Range(0, 5).Select(_ => TestLog.Event(0, status: 404))));

    [Fact]
    public void Ips_are_counted_apart_and_an_ipv6_64_together()
    {
        const string trigger = """{ "count": 3, "window": "1m" }""";
        Assert.Empty(Triggers(Engine(trigger), Enumerable.Range(1, 9).Select(i => TestLog.Event(i, ip: $"203.0.113.{i}", status: 404))));
        Assert.Equal([2], Triggers(Engine(trigger), Enumerable.Range(1, 3).Select(i => TestLog.Event(i, ip: $"2001:db8::{i}", status: 404))));
    }

    [Fact]
    public void Slightly_late_lines_count_and_very_late_ones_do_not()
    {
        var engine = Engine("""{ "count": 3, "window": "1m" }""");
        Assert.Equal([3], Triggers(engine, new double[] { 100, 98, 10, 99 }.Select(s => TestLog.Event(s, status: 404))));
    }

    [Fact]
    public void Distinct_counts_different_values()
    {
        const string trigger = """{ "count": 3, "window": "1m", "distinct": "uri" }""";
        Assert.Empty(Triggers(Engine(trigger), Enumerable.Range(0, 20).Select(i => TestLog.Event(i, uri: i % 2 == 0 ? "/a" : "/A", status: 404))));
        Assert.Equal([3], Triggers(Engine(trigger), new[] { "/a", "/a", "/b", "/c" }.Select((u, i) => TestLog.Event(i, uri: u, status: 404))));
        Assert.Empty(Triggers(Engine(trigger), new[] { "/a", "/b", "/c", "/d" }.Select((u, i) => TestLog.Event(i * 40, uri: u, status: 404))));
    }

    [Fact]
    public void Ratio_needs_the_share_as_well()
    {
        const string trigger = """{ "count": 4, "window": "10m", "ratio": 0.5 }""";
        Assert.Empty(Triggers(Engine(trigger), Enumerable.Range(0, 100).Select(i => TestLog.Event(i, status: i % 10 == 0 ? 404 : 200))));
        Assert.Equal([6], Triggers(Engine(trigger), Enumerable.Range(0, 7).Select(i => TestLog.Event(i, status: i % 2 == 0 ? 404 : 200))));
    }

    [Fact]
    public void Site_filter()
    {
        var engine = Engine("""{ "count": 1, "window": "1m" }""", more: ", \"sites\": \"W3SVC2\"");
        Assert.Equal([1], Triggers(engine, TestLog.Event(status: 404), TestLog.Event(status: 404, site: "w3svc2")));
    }

    [Fact]
    public void Forgetting_an_ip_clears_its_count()
    {
        var engine = Engine("""{ "count": 3, "window": "1m" }""");
        Triggers(engine, TestLog.Event(0, status: 404), TestLog.Event(1, status: 404));
        engine.Forget(IpKey.From(TestLog.Event().ClientIp));
        Assert.Empty(Triggers(engine, TestLog.Event(2, status: 404)));
    }

    [Fact]
    public void Tracked_ips_stay_below_the_limit_and_the_newest_are_kept()
    {
        var engine = Engine("""{ "count": 2, "window": "1h" }""", maxIps: 100);
        Triggers(engine, Enumerable.Range(0, 1000).Select(i => TestLog.Event(i, ip: $"10.0.{i / 250}.{i % 250}", status: 404)));
        Assert.InRange(engine.TrackedIps, 80, 100);
        Assert.Equal([0], Triggers(engine, TestLog.Event(1001, ip: "10.0.3.249", status: 404)));
    }

    [Fact]
    public void Ips_whose_time_is_over_are_forgotten()
    {
        var engine = Engine("""{ "count": 5, "window": "1h" }""", maxIps: 1_000_000);
        var most = 0;
        for (var i = 0; i < 14 * 24 * 60; i++) // one new visitor each minute, for 14 days
        {
            Triggers(engine, TestLog.Event(i * 60, ip: $"10.{i / 62500}.{i / 250 % 250}.{i % 250}", status: 404));
            most = Math.Max(most, engine.TrackedIps);
        }
        Assert.InRange(most, 70, 131); // the window, 10 minutes for late lines, and up to an hour until the next round
    }

    /// <summary>After a restart the event logs are at once at the present, while the web logs can be hours behind.</summary>
    [Fact]
    public void A_source_that_is_ahead_does_not_cost_the_others_their_counts()
    {
        const string trigger = """{ "count": 3, "window": "1h" }""";
        var ssh = RuleLoader.Load([("a.json", """{ "rules": [ { "id": "s", "source": "ssh", "match": { "field": "event", "equals": 4 }, "trigger": { "count": 3, "window": "24h" } } ] }""")]).Rules[0];
        var engine = new RuleEngine([RuleLoaderTests.One(Is404, trigger), ssh]);
        var hits = new List<RuleHit>();
        var reached = 0;
        for (var i = 0; i < 3; i++)
        {
            var web = TestLog.Event(i * 1000, status: 404);
            engine.Process(web, IpKey.From(web.ClientIp), hits);
            reached += hits.Count(h => h.Triggered);
            var ahead = TestEvents.Read(EventSources.Ssh, TestEvents.SshFailed("198.51.100.9"), TestLog.Start.AddHours(12 + 5 * i));
            engine.Process(ahead, IpKey.From(ahead.ClientIp), hits);
            reached += 10 * hits.Count(h => h.Triggered);
        }
        Assert.Equal(11, reached);
    }

    /// <summary>Forgetting saves memory and must change nothing else. The lines are up to 9 minutes late, as with several sites.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Forgetting_changes_no_result(int seed)
    {
        var random = new Random(seed);
        string[] uris = ["/", "/a.php", "/.env", "/missing/", "/webLogin.aspx"];
        var events = Enumerable.Range(0, 20_000).Select(i =>
        {
            var uri = uris[random.Next(uris.Length)];
            return TestLog.Event(i * 13 - random.Next(540), ip: $"203.0.113.{(int)(i / 400) % 40 + random.Next(4)}", uri: uri == "/missing/" ? uri + i : uri,
                status: uri is "/missing/" or "/.env" ? 404 : 200, method: uri == "/webLogin.aspx" ? "POST" : "GET");
        }).ToArray();
        var rules = RuleLoader.LoadDefaults().Rules;
        var forgets = new RuleEngine(rules);
        var keeps = new RuleEngine(rules, 200_000, TimeSpan.MaxValue);
        var expected = Triggers(keeps, events);
        Assert.Equal(expected, Triggers(forgets, events));
        Assert.True(expected.Count > 50, $"{expected.Count}");
        Assert.True(forgets.TrackedIps < keeps.TrackedIps, $"{forgets.TrackedIps} of {keeps.TrackedIps}");
    }
}

public sealed class BanLadderTests
{
    private static readonly IpKey Ip = IpKey.From(TestLog.Event().ClientIp);

    [Fact]
    public void Bans_get_longer_and_then_stay_at_30_days()
    {
        var rule = RuleLoaderTests.One("""{ "field": "uri", "contains": "a" }""");
        var bans = new BanSimulator();
        var time = TestLog.Start;
        var lengths = new List<TimeSpan>();
        for (var i = 0; i < 5; i++)
        {
            var ban = bans.Trigger(Ip, rule, time)!;
            lengths.Add(ban.Length);
            Assert.Null(bans.Trigger(Ip, rule, time.AddMinutes(1))); // still banned
            time = ban.UntilUtc.AddMinutes(1);
        }
        Assert.Equal([TimeSpan.FromHours(1), TimeSpan.FromHours(24), TimeSpan.FromDays(7), TimeSpan.FromDays(30), TimeSpan.FromDays(30)], lengths);
    }

    [Fact]
    public void Start_step_and_memory()
    {
        var rule = RuleLoaderTests.One("""{ "field": "uri", "contains": "a" }""", more: """, "ban": { "startAt": "24h" }""");
        var bans = new BanSimulator();
        var first = bans.Trigger(Ip, rule, TestLog.Start)!;
        Assert.Equal(TimeSpan.FromHours(24), first.Length);
        Assert.Equal(TimeSpan.FromDays(7), bans.Trigger(Ip, rule, first.UntilUtc)!.Length);
        Assert.Equal(TimeSpan.FromHours(24), bans.Trigger(Ip, rule, first.UntilUtc.AddDays(200))!.Length);
    }
}
