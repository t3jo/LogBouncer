using System.Text;
using LogBouncer.Core.Control;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;
using LogBouncer.Core.Storage;
using LogBouncer.Core.Watching;

namespace LogBouncer.Core.Tests;

public sealed class SharedAddressesTests
{
    private const string Provider = "198.51.100.1", Attacker = "203.0.113.7";
    private const int Hour = 3600;

    private static readonly IpKey Ip = Key(Provider);

    private static IpKey Key(string ip) => IpKey.TryParse(ip, out var key) ? key : throw new ArgumentException(ip);
    private static string Phone(int model) => $"Mozilla/5.0+(Linux;+Android+14;+SM-{model})+Chrome/143.0.0.0+Mobile";

    /// <summary>Visitors with 7 kinds of phones, one every 5 minutes.</summary>
    private static IEnumerable<string> Visitors(string ip, int fromHour, int hours) =>
        Enumerable.Range(0, hours * 12).Select(i => TestLog.Line(fromHour * Hour + i * 300, ip: ip, agent: Phone(i % 7)));

    /// <summary>Reaches the limit of scan-php.</summary>
    private static IEnumerable<string> Php(string ip, int second) => Enumerable.Range(0, 5).Select(i => TestLog.Line(second + i, ip: ip, uri: $"/{i}.php", status: 404, agent: Phone(1)));

    private static RuleImpact Impact(WatcherHarness h, string rule = "scan-php") => h.Watcher.Answer(new ControlRequest { Command = ControlCommand.RuleImpact, Rule = rule, Top = 1000 }).Impact!;

    private static SharedAddresses Read(IEnumerable<string> lines, int maxIps = 100_000)
    {
        var shared = new SharedAddresses(maxIps);
        foreach (var line in lines) { var e = TestLog.Parse(line); shared.Add(e, IpKey.From(e.ClientIp), []); }
        return shared;
    }

    [Fact]
    public void Many_visitors_over_some_hours_are_recognised()
    {
        Assert.True(Read(Visitors(Provider, 0, 3)).IsShared(Ip));
        // Fast is not enough: two hours, however many pages and browsers.
        Assert.False(Read(Enumerable.Range(0, 2000).Select(i => TestLog.Line(i * 3, ip: Provider, agent: Phone(i % 50)))).IsShared(Ip));
        // One visitor who opens a few pages all day.
        Assert.False(Read(Enumerable.Range(0, 9).Select(i => TestLog.Line(i * Hour, ip: Provider))).IsShared(Ip));
        // 1,000 browsers and nothing but missing pages, or exploits that a server without the update answers with 200.
        Assert.False(Read(Enumerable.Range(0, 1000).Select(i => TestLog.Line(i * 40, ip: Provider, uri: $"/missing{i}", status: 404, agent: Phone(i)))).IsShared(Ip));
        Assert.False(Read(Enumerable.Range(0, 1000).Select(i => TestLog.Line(i * 40, ip: Provider, uri: "/.../.../.../x.aspx", agent: Phone(i)))).IsShared(Ip));
    }

    [Fact]
    public void Once_recognised_it_stays_so()
    {
        var shared = Read([.. Visitors(Provider, 0, 5), TestLog.Line(100 * Hour, ip: Provider)]);
        Assert.True(shared.IsShared(Ip));
        Assert.Equal([Ip], shared.Shared);
        Assert.Equal(TestLog.Start, shared.SinceUtc);
    }

    [Fact]
    public void What_is_saved_comes_back_until_it_is_too_old()
    {
        var shared = Read(Visitors(Provider, 0, 5));
        var end = TestLog.Start.AddHours(6);
        var text = shared.Save(end, end.AddDays(-90));
        Assert.Matches(@"^[0-9]+\n198\.51\.100\.1 [0-9]+$", text); // no browser, no host

        var loaded = new SharedAddresses();
        loaded.Load(text);
        Assert.Equal((true, TestLog.Start), (loaded.IsShared(Ip), loaded.SinceUtc));
        loaded.Save(end.AddDays(89), end.AddDays(-1));
        Assert.True(loaded.IsShared(Ip));
        loaded.Save(end.AddDays(91), end.AddDays(1));
        Assert.False(loaded.IsShared(Ip));

        foreach (var broken in new[] { null, "", "x\ny z\n", "0\n1.2.3 5\n198.51.100.1 -4\n198.51.100.1", "99999999999999999999" })
        {
            loaded.Load(broken);
            Assert.False(loaded.IsShared(Ip));
        }
    }

    [Fact]
    public void An_attacker_with_many_addresses_does_not_fill_the_memory()
    {
        var many = Enumerable.Range(0, 5000).Select(i => TestLog.Line(6 * Hour + i * 0.01, ip: $"198.18.{i / 250}.{i % 250}"));
        var shared = Read([.. Visitors(Provider, 0, 5), .. many], maxIps: 1000);
        Assert.InRange(shared.Tracked, 900, 1000);
        Assert.True(shared.IsShared(Ip)); // its counters had to go, but not what they showed
    }

    [Fact]
    public void Made_up_referrers_do_not_keep_the_own_host_from_being_learned()
    {
        const string own = "https://shop.example/";
        var made = Enumerable.Range(0, 10_500).Select(i => TestLog.Line(i * 0.01, ip: Attacker, uri: "/site.css", referer: $"https://{i}.example/"));
        var learned = Enumerable.Range(1, 3).Select(i => TestLog.Line(200 + i, ip: $"198.51.100.{i + 10}", uri: "/site.css", referer: own));
        // 30 pages opened by links on the site itself, over 5 hours with one browser: nobody came from outside.
        var pages = Enumerable.Range(0, 30).Select(i => TestLog.Line(300 + i * 600, ip: Provider, referer: own));
        Assert.False(Read([.. made, .. learned, .. pages]).IsShared(Ip));
        Assert.True(Read([.. made, .. pages]).IsShared(Ip)); // the host isn't known, so each looks like a visit
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void The_service_marks_what_a_scan_marks(int seed)
    {
        var random = new Random(seed);
        string[] sites = ["W3SVC1", "W3SVC2", "W3SVC3"];
        // Addresses from a single visitor to a busy provider, each with its own share of bad requests. All reach the limit of scan-php.
        var kinds = Enumerable.Range(1, 40).Select(i => (Ip: $"203.0.113.{i}", PerHour: random.Next(1, 14), Phones: random.Next(1, 12), Bad: random.Next(4) * 0.06, Hours: random.Next(1, 11))).ToArray();
        using var h = new WatcherHarness(null, sites);
        for (var day = 0; day < 3; day++)
        {
            for (var hour = 0; hour < 10; hour++)
            {
                var start = (day * 48 + hour) * Hour;
                var lines = kinds.Where(k => hour < k.Hours).SelectMany(k => Enumerable.Range(0, k.PerHour).Select(_ =>
                {
                    var bad = random.NextDouble() < k.Bad;
                    var second = start + random.Next(Hour);
                    return (Second: second, Site: sites[random.Next(3)], Line: TestLog.Line(second, ip: k.Ip, agent: Phone(random.Next(k.Phones)),
                        uri: !bad ? "/products" : random.Next(2) == 0 ? "/.env" : "/.../.../.../x.aspx", status: bad && random.Next(2) == 0 ? 404 : 200));
                })).Concat(day > 0 || hour > 0 ? [] : kinds.SelectMany(k => Php(k.Ip, 60).Select((line, i) => (Second: 60 + i, Site: "W3SVC1", Line: line)))).OrderBy(l => l.Second).ToArray();
                foreach (var site in lines.GroupBy(l => l.Site)) h.AppendTo(site.Key, "u_ex261209.log", site.Select(l => l.Line));
                h.Time.SetUtcNow(new DateTimeOffset(TestLog.Start.AddSeconds(start + Hour - 10)));
                h.Run();
            }
            // Nothing for more than a day, so the counters are empty anyway when the service starts again.
            h.Run(TimeSpan.FromHours(20));
            h.Restart();
            h.Run(TimeSpan.FromHours(9));
        }

        var live = Impact(h).Entries.Where(e => e.Shared).Select(e => e.Ip).Order().ToArray();
        Assert.InRange(live.Length, 5, 35);
        IEnumerable<string> Scan(IReadOnlyList<Rule> rules)
        {
            var report = new LogScanner(rules, new ScanOptions { Top = 1000 }).Scan([.. sites.Select(s => h.Folder.Path(s))]);
            Assert.Equal((40, true), (report.WouldBanIps, report.KnowsShared));
            return report.WouldBan.Where(b => b.Shared).Select(b => b.Ip).Order();
        }
        var all = RuleLoader.LoadDefaults().Rules;
        Assert.Equal(live, Scan(all));
        // A test of one rule doesn't know what the others find, but must mark the same.
        Assert.Equal(live, Scan([.. all.Where(r => r.Id == "scan-php")]));
    }

    [Fact]
    public void What_a_rule_found_shows_shared_addresses_first_also_after_a_restart()
    {
        using var h = new WatcherHarness();
        h.Append([.. Php(Attacker, 0), .. Php(Attacker, 10)]);
        h.Append(Visitors(Provider, 0, 4).Concat(Php(Provider, 4 * Hour)));
        h.Run(TimeSpan.FromHours(5));
        void Check()
        {
            var impact = Impact(h);
            Assert.Equal([(Provider, true), (Attacker, false)], impact.Entries.Select(e => (e.Ip, e.Shared)));
            Assert.Equal((2L, 1L, TestLog.Start), (impact.Ips, impact.SharedIps, impact.SharedSinceUtc));
        }
        Check();
        h.Run(TimeSpan.FromMinutes(11));
        h.Restart();
        h.Run();
        Check();

        // Protected addresses can't be banned, so they aren't counted.
        h.Settings("""{ "neverBan": [ "198.51.100.1" ] }""");
        h.Run(TimeSpan.FromSeconds(20));
        Assert.Equal((1L, 0L), (Impact(h).ProtectedIps, Impact(h).SharedIps));
    }

    /// <summary>The counters aren't saved, so a mark can be missing for a day. The answer must say so.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_restart_can_lose_a_mark_and_the_answer_says_since_when_it_counts(bool restart)
    {
        using var h = new WatcherHarness();
        // 12 visits over 4 hours with one browser: enough together, but not in either half.
        IEnumerable<string> Visits(int from) => Enumerable.Range(0, 6).Select(i => TestLog.Line(from + i * 1100, ip: Provider));
        h.Append(Visits(0));
        h.Run(TimeSpan.FromHours(2));
        h.Run(TimeSpan.FromMinutes(11));
        var counts = h.Time.GetUtcNow().UtcDateTime;
        if (restart) h.Restart();
        h.Run();
        h.Append([.. Visits(8000), TestLog.Line(13600, ip: Provider, uri: "/cmd.aspx", status: 404)]);
        h.Run(TimeSpan.FromHours(2));

        var impact = Impact(h, "scan-webshells");
        Assert.Equal(!restart, impact.Entries.Single().Shared);
        Assert.True(new LogScanner(RuleLoader.LoadDefaults().Rules, new ScanOptions()).Scan(h.Folder.Path("W3SVC1")).WouldBan.Single().Shared);
        Assert.Equal(restart, impact.SharedCountsSinceUtc >= counts);

        // A changed rule reads the logs again, but keeps these counters.
        Assert.Null(h.Watcher.Answer(new ControlRequest { Command = ControlCommand.SaveRuleFile, FileName = "own.json", FileText = """
            { "version": 1, "rules": [ { "id": "own", "group": "own", "match": { "field": "uri", "equals": "/own" }, "trigger": { "count": 5, "window": "1h" } } ] }
            """ }).Error);
        h.Run();
        Assert.Equal(impact.SharedCountsSinceUtc, Impact(h, "scan-webshells").SharedCountsSinceUtc);
    }

    [Fact]
    public void Without_the_browser_in_the_logs_it_is_not_known()
    {
        using var h = new WatcherHarness();
        Directory.CreateDirectory(h.Folder.Path("W3SVC1"));
        File.WriteAllText(h.LogPath(), "#Fields: date time c-ip cs-method cs-uri-stem sc-status\r\n" + string.Concat(Enumerable.Range(0, 5).Select(i => $"2026-12-09 10:00:0{i} 203.0.113.7 GET /{i}.php 404\r\n")));
        h.Run();
        Assert.Equal((1L, 0L, null), (Impact(h).Ips, Impact(h).SharedIps, Impact(h).SharedSinceUtc));
        Assert.False(new LogScanner(RuleLoader.LoadDefaults().Rules, new ScanOptions()).Scan(h.Folder.Path("W3SVC1")).KnowsShared);
    }

    [Fact]
    public void A_changed_rule_does_not_count_the_last_hour_twice()
    {
        // 9 visits over 3 hours with one browser: one more, and it would be called shared.
        using var h = new WatcherHarness();
        h.Append([.. Enumerable.Range(0, 9).Select(i => TestLog.Line(i * 1000, ip: Provider)), .. Php(Provider, 8500)]);
        h.Run(TimeSpan.FromMinutes(145));
        Assert.False(Impact(h).Entries.Single().Shared);
        Assert.Null(h.Watcher.Answer(new ControlRequest { Command = ControlCommand.SaveRuleFile, FileName = "own.json", FileText = """
            { "version": 1, "rules": [ { "id": "own", "group": "own", "match": { "field": "uri", "equals": "/own" }, "trigger": { "count": 5, "window": "1h" } } ] }
            """ }).Error);
        h.Run();
        Assert.False(Impact(h).Entries.Single().Shared);
        h.Append(TestLog.Line(8600, ip: Provider)); // and what was counted before is still there
        h.Run();
        Assert.False(Impact(h).Entries.Single().Shared); // 10 visits, but 5 of 15 requests weren't normal
        h.Append(Enumerable.Range(0, 40).Select(i => TestLog.Line(8610 + i, ip: Provider)));
        h.Run();
        Assert.True(Impact(h).Entries.Single().Shared);
    }

    [Fact]
    public void A_shared_address_is_banned_like_any_other()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "scan-php" ] }""");
        // Provider and attacker do the same: 3 attacks, each after the last ban has ended.
        h.Append(Visitors(Provider, 0, 4));
        h.Run(TimeSpan.FromHours(4));
        foreach (var hour in new[] { 4, 6, 40 })
        {
            h.Time.SetUtcNow(new DateTimeOffset(TestLog.Start.AddHours(hour).AddMinutes(1)));
            h.Run(); // ends the last ban
            h.Append([.. Php(Provider, hour * Hour), .. Php(Attacker, hour * Hour)]);
            h.Run();
        }
        var bans = h.Bans(all: true).ToLookup(b => b.Ip, b => b.UntilUtc - b.FromUtc);
        Assert.Equal([TimeSpan.FromDays(7), TimeSpan.FromHours(24), TimeSpan.FromHours(1)], bans[Provider]);
        Assert.Equal(bans[Attacker], bans[Provider]);
        Assert.True(h.Watcher.IsShared(Ip));
        Assert.False(h.Watcher.IsShared(Key(Attacker)));
    }

    [Fact]
    public void The_database_holds_no_browser_and_no_host()
    {
        using var h = new WatcherHarness();
        h.Append(Visitors(Provider, 0, 4).Select(l => l.Replace(") - 200", ") https://www.search.example/ 200").Replace("Mobile - ", "Mobile https://www.search.example/ ")));
        h.Run(TimeSpan.FromHours(5));
        h.Run(TimeSpan.FromMinutes(11));
        Assert.True(h.Watcher.IsShared(Ip));
        h.Restart();
        using (var store = new Store(Path.Combine(h.Data, Watcher.DatabaseName))) Assert.Matches(@"^[0-9]+\n198\.51\.100\.1 [0-9]+$", store.GetState("shared_addresses"));
        foreach (var file in Directory.GetFiles(h.Data, "*.db*"))
        {
            var text = Encoding.UTF8.GetString(File.ReadAllBytes(file));
            Assert.DoesNotContain("SM-", text);
            Assert.DoesNotContain("search.example", text);
        }
    }
}
