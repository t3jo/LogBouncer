using System.Diagnostics;
using System.Text.Json;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;

namespace LogBouncer.Core.Tests;

public sealed class SharedScannerTests : IDisposable
{
    private const string Exploit = "/.../.../.../x.aspx";
    private const string Own = "https://shop.example/products";

    private readonly TempFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    private static string Phone(int model) => $"Mozilla/5.0+(Linux;+Android+14;+SM-{model})+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/143.0.0.0+Mobile+Safari/537.36";

    private SharedReport Scan(DateTime? since = null) => new SharedScanner(RuleLoader.LoadDefaults().Rules, since).Scan([_folder.Dir]);

    private SharedReport Scan(params IEnumerable<string> lines)
    {
        _folder.Write("W3SVC1", "u_ex261209.log", lines);
        return Scan();
    }

    /// <summary>The group with the only address, or the one asked for, as its lowest number.</summary>
    private static int GroupOf(SharedReport report, SharedSign sign) => Assert.Single(report.Signs.Single(s => s.Sign == sign).Groups, g => g.Ips > 0).From;

    private static (int Browsers, int InOneHour, int Visits, int Hours) GroupsOf(SharedReport r) =>
        (GroupOf(r, SharedSign.Browsers), GroupOf(r, SharedSign.BrowsersInOneHour), GroupOf(r, SharedSign.Visits), GroupOf(r, SharedSign.ActiveHours));

    [Fact]
    public void A_provider_has_many_browsers_all_day()
    {
        // 240 customers with 60 kinds of phones, 10 in each hour.
        var report = Scan(Enumerable.Range(0, 240).Select(i => TestLog.Line(i * 360, agent: Phone(i % 60))));
        Assert.Equal((50, 10, 50, 20), GroupsOf(report));
    }

    [Fact]
    public void A_provider_whose_phones_all_send_the_same_text_has_many_visits()
    {
        var report = Scan(Enumerable.Range(0, 240).Select(i => TestLog.Line(i * 360, agent: Phone(1))));
        Assert.Equal((1, 1, 50, 20), GroupsOf(report));
        Assert.Equal(1, report.BrowsersAndVisits[1][7]);
        Assert.Equal(1, report.BrowsersAndVisits.Sum(row => row.Sum()));
    }

    [Fact]
    public void An_office_and_a_family_are_told_apart()
    {
        // 12 colleagues at one time in the morning; 3 people in the evening.
        var office = Enumerable.Range(0, 12).Select(i => TestLog.Line(i * 60, ip: "198.51.100.1", agent: Phone(i)));
        var family = Enumerable.Range(0, 3).Select(i => TestLog.Line(30000 + i * 3600, ip: "198.51.100.2", agent: Phone(i)));
        var browsers = Scan(office.Concat(family)).Signs;
        Assert.Equal([3, 10], browsers[0].Groups.Where(g => g.Ips == 1).Select(g => g.From));
        Assert.Equal([1, 10], browsers[1].Groups.Where(g => g.Ips == 1).Select(g => g.From));
        Assert.Equal([1, 3], browsers[3].Groups.Where(g => g.Ips == 1).Select(g => g.From));
    }

    [Fact]
    public void An_attacker_who_changes_the_browser_is_not_many_visitors()
    {
        var missing = Enumerable.Range(0, 100).Select(i => TestLog.Line(i, ip: "198.51.100.1", uri: $"/missing{i}", status: 404, agent: Phone(i)));
        // As on a server without the update: the exploit is answered with 200.
        var exploits = Enumerable.Range(0, 100).Select(i => TestLog.Line(100 + i, ip: "198.51.100.2", uri: Exploit, agent: Phone(i)));
        var report = Scan(missing.Concat(exploits));
        Assert.All(report.Signs, s => Assert.Equal(new SharedGroup(0, 2, 2, 2), s.Groups[0]));
    }

    [Fact]
    public void Sign_ins_reach_a_limit_but_are_not_hostile()
    {
        var report = Scan(Enumerable.Range(0, 100).Select(i => TestLog.Line(i, uri: "/login.aspx", method: "POST", agent: Phone(i % 30))));
        Assert.Equal(new SharedGroup(20, 1, 1, 0), report.Signs[0].Groups[6]);
        Assert.Equal(0, GroupOf(report, SharedSign.Visits));
    }

    [Fact]
    public void A_provider_with_one_bad_customer_differs_from_an_attacker()
    {
        // Both have 20 browsers and reached the limit of an exploit rule. The attacker opens normal pages too, but mostly attacks.
        var provider = Enumerable.Range(0, 400).Select(i => TestLog.Line(i * 60, ip: "198.51.100.1", agent: Phone(i % 20))).Append(TestLog.Line(24001, ip: "198.51.100.1", uri: Exploit));
        var attacker = Enumerable.Range(0, 100).Select(i => TestLog.Line(i, ip: "198.51.100.2", uri: i < 20 ? "/" : i < 60 ? Exploit : $"/missing{i}", status: i < 60 ? 200 : 404, agent: Phone(i % 20)));
        var visitor = TestLog.Line(5, ip: "198.51.100.3");
        var login = Enumerable.Range(0, 100).Select(i => TestLog.Line(i, ip: "198.51.100.4", uri: "/login.aspx", method: "POST"));
        var browsers = Scan([.. provider, .. attacker, visitor, .. login]).Signs[0];
        Assert.Equal(new SharedGroup(20, 2, 2, 2), browsers.Groups[6]);
        Assert.Equal([0, 1, 0, 0, 1], browsers.Traffic[(int)SharedLimit.Hostile][6]);
        Assert.Equal([0, 0, 0, 0, 1], browsers.Traffic[(int)SharedLimit.None][1]);
        Assert.Equal([0, 0, 0, 0, 1], browsers.Traffic[(int)SharedLimit.Other][1]);
        Assert.Equal(4, browsers.Traffic.Sum(limit => limit.Sum(group => group.Sum())));
    }

    private const int Hour = 3600, Day = 24 * Hour;

    /// <summary>One customer every 6 minutes, with 20 kinds of phones.</summary>
    private static IEnumerable<string> Provider(int from, int until, string ip = "198.51.100.1") =>
        Enumerable.Range(0, (until - from) / 360).Select(i => TestLog.Line(from + i * 360, ip: ip, agent: Phone(i % 20)));

    private static SharedAtLimit AtLimit(SharedReport report, SharedLimit limit) => report.AtLimit.Single(a => a.Limit == limit);

    /// <summary>The only address with an attack limit: at the limit, a day before, both, neither; and the group of what came after.</summary>
    private static (string Calls, int After) CallOf(SharedReport report)
    {
        var at = AtLimit(report, SharedLimit.Hostile);
        Assert.Equal(1, at.Ips);
        return (string.Join(" ", at.Calls.Select(row => row.Sum())), at.Calls.First(row => row.Sum() == 1).ToList().IndexOf(1));
    }

    [Fact]
    public void A_provider_is_known_before_its_bad_customer_attacks()
    {
        var report = Scan([.. Provider(0, 2 * Day), TestLog.Line(2 * Day, ip: "198.51.100.1", uri: Exploit), .. Provider(2 * Day + 5, 4 * Day)]);
        var (calls, after) = CallOf(report);
        Assert.Equal("1 1 1 0", calls);
        Assert.Equal(5, after); // 99% or more
        var at = AtLimit(report, SharedLimit.Hostile);
        Assert.Equal(0, at.DayIncomplete);
        Assert.Equal(1, at.Signs[0].Traffic[6][4]); // 20 browsers, 99% or more
        Assert.Equal([SharedSign.Browsers, SharedSign.Visits, SharedSign.ActiveHours], at.Signs.Select(s => s.Sign));
        Assert.Equal(1, at.ActiveHours[6][5]);
        Assert.Equal(0, AtLimit(report, SharedLimit.Other).Ips);
        Assert.Equal([new(SharedLimit.None, 0, 0), new(SharedLimit.Other, 0, 0), new(SharedLimit.Hostile, 1, 1)], report.Ever);
    }

    [Fact]
    public void An_attacker_who_quickly_opens_normal_pages_first_is_not_called_shared()
    {
        // At the first exploit there are 30 normal pages, 5 browsers and one bad request. Only the hours tell.
        var before = Enumerable.Range(0, 30).Select(i => TestLog.Line(2 * Day + i, ip: "198.51.100.2", agent: Phone(i % 5)));
        var attack = Enumerable.Range(0, 200).Select(i => TestLog.Line(2 * Day + 60 + i, ip: "198.51.100.2", uri: Exploit, agent: Phone(i % 5)));
        var report = Scan([TestLog.Line(0), .. before, .. attack]);
        var (calls, after) = CallOf(report);
        Assert.Equal("0 0 0 1", calls);
        Assert.Equal(1, after); // under 10%
        var at = AtLimit(report, SharedLimit.Hostile);
        Assert.Equal([0, 0, 0, 1, 0], at.Signs[0].Traffic[4]); // 30 of 31
        Assert.Equal(0, at.ActiveHours.Sum(row => row.Sum()));
        Assert.Equal([0, 1, 0, 0, 0], report.Signs[0].Traffic[(int)SharedLimit.Hostile][4]); // 30 of 230
        Assert.Equal([new(SharedLimit.None, 1, 0), new(SharedLimit.Other, 0, 0), new(SharedLimit.Hostile, 1, 0)], report.Ever);

        // Patient enough for a third hour, it is called shared.
        report = Scan([TestLog.Line(0), TestLog.Line(2 * Day - 2 * Hour, ip: "198.51.100.2"), TestLog.Line(2 * Day - Hour, ip: "198.51.100.2"), .. before, .. attack]);
        Assert.Equal(("1 0 0 0", 1), CallOf(report));
        Assert.Equal(1, AtLimit(report, SharedLimit.Hostile).ActiveHours[3][1]);
    }

    [Fact]
    public void An_attacker_who_starts_with_the_exploit_is_never_called_shared()
    {
        var report = Scan(TestLog.Line(0, uri: Exploit));
        Assert.Equal(("0 0 0 1", 0), CallOf(report)); // and nothing after
        Assert.Equal(1, AtLimit(report, SharedLimit.Hostile).DayIncomplete);
        Assert.Equal(1, AtLimit(report, SharedLimit.Hostile).Signs[0].Traffic[0][0]);
        Assert.Equal(0, report.Ever.Sum(e => e.Shared));
    }

    [Fact]
    public void Only_the_24_hours_before_the_limit_count()
    {
        // 25 missing pages a day earlier are too few for a limit, and too long ago to matter. Those after it don't change what was known.
        IEnumerable<string> Missing(int from, int count) => Enumerable.Range(0, count).Select(i => TestLog.Line(from + i * 30, ip: "198.51.100.1", uri: $"/missing{i}", status: 404));
        var limit = 2 * Day;
        IEnumerable<string> Lines(int missingAt) =>
            [.. Missing(missingAt, 25), .. Provider(limit - 5 * Hour, limit), TestLog.Line(limit, ip: "198.51.100.1", uri: Exploit), .. Missing(limit + 10, 25), .. Missing(limit + 30 * Hour, 25)];

        var longAgo = Scan(Lines(limit - 30 * Hour));
        Assert.Equal(("1 0 0 0", 1), CallOf(longAgo));
        Assert.Equal(1, AtLimit(longAgo, SharedLimit.Hostile).Signs[0].Traffic[6][3]); // 50 of 51

        var sameDay = Scan(Lines(limit - 20 * Hour));
        Assert.Equal(("0 0 0 1", 1), CallOf(sameDay));
        Assert.Equal(1, AtLimit(sameDay, SharedLimit.Hostile).Signs[0].Traffic[6][2]); // 50 of 76
    }

    [Fact]
    public void An_address_counts_once_with_its_first_attack_limit()
    {
        IEnumerable<string> SignIns(string ip) => Enumerable.Range(0, 100).Select(i => TestLog.Line(i, ip: ip, uri: "/login.aspx", method: "POST", agent: Phone(i % 6)));
        var report = Scan([.. SignIns("198.51.100.1"), .. SignIns("198.51.100.2"), TestLog.Line(100, ip: "198.51.100.2", uri: "/missing", status: 404), TestLog.Line(101, ip: "198.51.100.2", uri: Exploit), TestLog.Line(200, ip: "198.51.100.2")]);
        var (signIns, attack) = (AtLimit(report, SharedLimit.Other), AtLimit(report, SharedLimit.Hostile));
        Assert.Equal((1, 1), (signIns.Ips, attack.Ips));
        // The request that reaches the limit is included: 100 of 100, and 100 of 102.
        Assert.Equal((1, 1), (signIns.Signs[0].Traffic[4][4], attack.Signs[0].Traffic[4][3]));
        Assert.Equal((1, 1), (signIns.Calls[3][0], attack.Calls[3][5])); // nothing after; one normal request
    }

    [Fact]
    public void Each_rule_shows_who_went_on_normally()
    {
        static IEnumerable<string> Pages(string ip, int from, int count) => Enumerable.Range(0, count).Select(i => TestLog.Line(from + i, ip: ip));
        static IEnumerable<string> Php(string ip, int from) => Enumerable.Range(0, 5).Select(i => TestLog.Line(from + i, ip: ip, uri: $"/{i}.php", status: 404));
        var report = Scan([
            // Two rules: after the first there are the 5 for the second, and 10 pages. After the second only the pages.
            TestLog.Line(0, ip: "198.51.100.1", uri: Exploit), .. Php("198.51.100.1", 10), .. Pages("198.51.100.1", 20, 10),
            // Nine requests are too few. Those a day later are too late.
            .. Php("198.51.100.2", 100), .. Pages("198.51.100.2", 200, 9), .. Pages("198.51.100.2", 200 + Day, 50),
            // It reaches the limit again: only the first time counts, and the later requests are what came after.
            .. Php("198.51.100.3", 2 * Day), .. Php("198.51.100.3", 2 * Day + 10), .. Php("198.51.100.3", 2 * Day + 20), .. Php("198.51.100.3", 2 * Day + 30), .. Php("198.51.100.3", 2 * Day + 40),
            .. Php("198.51.100.4", 2 * Day + 50), .. Php("10.1.2.3", 2 * Day + 60)]);
        Assert.Equal(["scan-php", "nemesiis-strong"], report.Rules.Select(r => r.Rule).Where(r => r != "nemesiis-weak"));
        Assert.Equal((4, 0, 1), (report.Rules[0].Ips, report.Rules[0].Shared, report.Rules[0].WentOnNormally));
        Assert.Equal([1, 1, 1, 0, 0, 0, 1], report.Rules[0].After);
        Assert.Equal([0, 0, 0, 0, 1, 0, 0], report.Rules.Single(r => r.Rule == "nemesiis-strong").After); // 10 of 15
    }

    [Fact]
    public void A_rule_that_stops_a_provider_says_so()
    {
        var report = Scan([.. Provider(0, Day), .. Enumerable.Range(0, 5).Select(i => TestLog.Line(Day + i, ip: "198.51.100.1", uri: $"/{i}.php", status: 404)), .. Provider(Day + 10, 2 * Day)]);
        var rule = Assert.Single(report.Rules);
        Assert.Equal(("scan-php", 1, 1, 1), (rule.Rule, rule.Ips, rule.Shared, rule.WentOnNormally));
    }

    [Theory]
    [InlineData("-")]
    [InlineData("curl/8.0")]
    [InlineData("python-requests/2.32")]
    [InlineData("Mozilla/5.0+(compatible;+Googlebot/2.1;++http://www.google.com/bot.html)")]
    [InlineData("Mozilla/5.0+(compatible;+Example/1.0;++https://example.com/about)")]
    [InlineData("Mozilla/5.0+(X11;+Linux+x86_64)+HeadlessChrome/143.0.0.0")]
    public void Programs_are_not_visitors(string agent) => Assert.Equal((0, 0, 0, 0), GroupsOf(Scan(TestLog.Line(agent: agent))));

    [Theory]
    [InlineData(TestLog.Chrome)]
    [InlineData("Dalvik/2.1.0+(Linux;+U;+Android+14;+SM-G991B+Build/UP1A)")]
    [InlineData("Shop/12+CFNetwork/1498.700.2+Darwin/23.6.0")]
    public void Browsers_and_phone_apps_are_visitors(string agent) => Assert.Equal((1, 1, 1, 1), GroupsOf(Scan(TestLog.Line(agent: agent))));

    [Fact]
    public void A_visit_starts_outside_the_site()
    {
        // Three visitors load the site's styles, so its host is known. The fourth is the one that is looked at.
        var others = Enumerable.Range(1, 3).Select(i => TestLog.Line(i, ip: $"198.51.100.{i}", uri: "/site.css", referer: Own));
        var report = Scan([.. others,
            TestLog.Line(10, uri: "/", referer: "-"),
            TestLog.Line(11, uri: "/products.aspx", referer: "https://www.search.example/"),
            TestLog.Line(12, uri: "/items", referer: Own),
            TestLog.Line(13, uri: "/logo.png", referer: "https://www.search.example/"),
            TestLog.Line(14, uri: "/products.aspx", method: "POST", referer: "https://pay.example/"),
            TestLog.Line(15, uri: "/old", status: 302)]);
        Assert.Equal([(0, 3), (2, 1)], report.Signs[2].Groups.Where(g => g.Ips > 0).Select(g => (g.From, g.Ips)));
    }

    [Fact]
    public void One_sender_can_not_make_a_host_part_of_the_site()
    {
        var report = Scan([.. Enumerable.Range(0, 20).Select(i => TestLog.Line(i, uri: "/site.css", referer: "https://www.search.example/")), TestLog.Line(30, referer: "https://www.search.example/")]);
        Assert.Equal(1, GroupOf(report, SharedSign.Visits));
    }

    [Fact]
    public void The_logged_host_is_the_site()
    {
        Directory.CreateDirectory(_folder.Path("W3SVC1"));
        File.WriteAllText(Path.Combine(_folder.Path("W3SVC1"), "a.log"), $"{TestLog.Fields} cs-host\r\n{TestLog.Line(referer: Own)} shop.example:443\r\n{TestLog.Line(1, referer: Own)} other.example\r\n");
        Assert.Equal(1, GroupOf(Scan(), SharedSign.Visits));
    }

    [Fact]
    public void Requests_to_several_sites_count_together()
    {
        foreach (var site in Enumerable.Range(1, 3)) _folder.Write($"W3SVC{site}", "u_ex261209.log", TestLog.Line(site, agent: Phone(site)));
        var report = Scan();
        Assert.Equal((3, 3, 1), (report.Files, GroupOf(report, SharedSign.Browsers), report.Ips));
        Assert.Equal(0, Scan(TestLog.Start.AddDays(2)).Requests);
    }

    [Fact]
    public void Addresses_that_are_never_banned_are_left_out()
    {
        _folder.Write("W3SVC1", "u_ex261209.log", TestLog.Line(0), TestLog.Line(1, ip: "10.1.2.3"), TestLog.Line(2, ip: "198.51.100.9"), TestLog.Line(3, ip: "2001:db8::1"),
            TestLog.Line(4, ip: "203.0.113.8").Replace("10.0.0.5", "198.51.100.9"));
        var report = Scan();
        Assert.Equal((3, 1, 2), (report.Ips, report.IPv6, report.NeverBanned));
        Assert.All(report.Signs, s => Assert.Equal(3, s.Groups.Sum(g => g.Ips)));
    }

    [Fact]
    public void What_is_not_logged_is_not_zero()
    {
        Directory.CreateDirectory(_folder.Path("W3SVC1"));
        var file = Path.Combine(_folder.Path("W3SVC1"), "a.log");
        File.WriteAllText(file, "#Fields: date time c-ip cs-method cs-uri-stem sc-status cs(User-Agent)\r\n2026-12-09 10:00:00 203.0.113.7 GET / 200 Mozilla/5.0\r\n");
        var report = Scan();
        Assert.Equal([true, true, false, true], report.Signs.Select(s => s.IsLogged));
        Assert.Empty(report.Signs[2].Groups);
        Assert.Empty(report.Signs[2].Traffic);
        Assert.Empty(report.BrowsersAndVisits);
        Assert.All(report.AtLimit, a => Assert.Equal([SharedSign.Browsers, SharedSign.ActiveHours], a.Signs.Select(s => s.Sign)));
        Assert.Equal((0L, 1L, 1), (report.NoUserAgent, report.NoReferrer, report.SitesWithoutColumns));

        File.WriteAllText(file, "#Fields: date time c-ip cs-method cs-uri-stem sc-status cs(Referer)\r\n2026-12-09 10:00:00 203.0.113.7 GET / 200 -\r\n");
        report = Scan();
        Assert.All(report.Signs, s => Assert.False(s.IsLogged));
        Assert.Empty(report.AtLimit);
        Assert.Empty(report.Ever);

        File.WriteAllText(file, "#Fields: date time c-ip cs-method cs-uri-stem sc-status\r\n" + string.Concat(Enumerable.Range(0, 5).Select(i => $"2026-12-09 10:00:0{i} 203.0.113.7 GET /{i}.php 404\r\n")));
        Assert.Null(Assert.Single(Scan().Rules).Shared);
    }

    [Fact]
    public void The_report_names_nobody()
    {
        _folder.Write("W3SVC77", "secret-name.log", TestLog.Line(agent: Phone(4711), referer: "https://www.search.example/", uri: "/private", query: "token=SECRET"), TestLog.Line(1, uri: Exploit, agent: Phone(4711)), "broken");
        _folder.Write("W3SVC77", "locked-name.log", TestLog.Line());
        using var locked = new FileStream(Path.Combine(_folder.Path("W3SVC77"), "locked-name.log"), FileMode.Open, FileAccess.Read, FileShare.None);
        var scanner = new SharedScanner(RuleLoader.LoadDefaults().Rules, null);
        var report = scanner.Scan([_folder.Dir]);
        Assert.Equal((1, 1, 1L), (report.Files, report.FailedFiles, report.UnreadableLines));
        Assert.Contains(scanner.Warnings, w => w.Contains("locked-name.log"));
        Assert.Equal(1, AtLimit(report, SharedLimit.Hostile).Ips);
        var text = JsonSerializer.Serialize(report);
        foreach (var secret in new[] { "203.0.113", "4711", "search.example", "private", "SECRET", "/...", "W3SVC", "name.log", "10.0.0.5" }) Assert.DoesNotContain(secret, text);
    }

    [Fact, Trait("Category", "Perf")]
    public void Five_million_requests_with_changing_browsers()
    {
        if (Environment.GetEnvironmentVariable("LOGBOUNCER_PERF") != "1") return;
        const int total = 5_000_000;
        var random = new Random(1);
        Directory.CreateDirectory(_folder.Path("W3SVC1"));
        using (var writer = new StreamWriter(Path.Combine(_folder.Path("W3SVC1"), "u_ex261209.log")))
        {
            writer.WriteLine(TestLog.Fields);
            for (var i = 0; i < total; i++)
                writer.WriteLine(TestLog.Line(i * 86400.0 / total, ip: $"198.{random.Next(18, 20)}.{random.Next(256)}.{random.Next(256)}", agent: Phone(random.Next(100_000)), referer: $"https://{random.Next(100_000)}.example/"));
        }
        var watch = Stopwatch.StartNew();
        var report = Scan();
        watch.Stop();
        var peak = Process.GetCurrentProcess().PeakWorkingSet64 / 1024 / 1024;
        Assert.Equal(total, report.Requests);
        Assert.True(peak < 1000, $"Peak memory {peak} MB, {watch.Elapsed.TotalSeconds:0} s");
    }
}

public sealed class VisitorCounterTests
{
    private static readonly DateTime Noon = new(2026, 12, 9, 12, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Twenty_four_hours_slide_over_midnight()
    {
        // 5 browsers at 20:00, 5 others at 4:00: together, although it is another day. 5 more at 22:00 are too late for the first.
        var counter = new VisitorCounter();
        foreach (var (hour, first) in new[] { (8, 0), (16, 5), (34, 10) })
            for (var i = 0; i < 5; i++) counter.Add(Noon.AddHours(hour), VisitorCounter.HashOf($"browser {first + i}"), isVisit: true);
        Assert.Equal((10, 5, 10, 2), (counter.Browsers, counter.BrowsersInOneHour, counter.Visits, counter.ActiveHours));
    }

    [Fact]
    public void The_busiest_day_stays()
    {
        var counter = new VisitorCounter();
        for (var i = 0; i < 48; i++) counter.Add(Noon.AddMinutes(i * 30), VisitorCounter.HashOf($"browser {i}"), isVisit: true);
        counter.Add(Noon.AddDays(30), VisitorCounter.HashOf("browser 1"), isVisit: true);
        Assert.Equal((48, 2, 48, 24), (counter.Browsers, counter.BrowsersInOneHour, counter.Visits, counter.ActiveHours));
    }

    [Fact]
    public void More_browsers_than_it_keeps_stay_many()
    {
        var counter = new VisitorCounter();
        for (var i = 0; i < 1000; i++) counter.Add(Noon, VisitorCounter.HashOf($"browser {i}"), isVisit: false);
        Assert.Equal((VisitorCounter.MaxBrowsers, VisitorCounter.MaxBrowsers, 0), (counter.Browsers, counter.BrowsersInOneHour, counter.Visits));

        // Full with older ones: those of this hour are still counted right.
        counter = new VisitorCounter();
        for (var i = 0; i < 70; i++) counter.Add(Noon.AddMinutes(i * 6), VisitorCounter.HashOf($"browser {i}"), isVisit: false);
        for (var i = 0; i < 30; i++) counter.Add(Noon.AddHours(10), VisitorCounter.HashOf($"new browser {i}"), isVisit: false);
        Assert.Equal((VisitorCounter.MaxBrowsers, 30), (counter.Browsers, counter.BrowsersInOneHour));
    }

    [Fact]
    public void The_same_browser_counts_once_and_a_late_line_does_no_harm()
    {
        var counter = new VisitorCounter();
        counter.Add(Noon, VisitorCounter.HashOf("a"), isVisit: true);
        counter.Add(Noon.AddMinutes(-1), VisitorCounter.HashOf("a"), isVisit: true);
        counter.Add(Noon.AddHours(1), VisitorCounter.HashOf("a"), isVisit: false);
        Assert.Equal((1, 1, 2, 2), (counter.Browsers, counter.BrowsersInOneHour, counter.Visits, counter.ActiveHours));
    }

    [Fact]
    public void What_it_has_now_is_not_the_highest()
    {
        var counter = new VisitorCounter();
        var hour = TrafficCounter.HourOf(Noon);
        for (var i = 0; i < 6; i++) counter.Add(Noon.AddHours(i / 2), VisitorCounter.HashOf($"browser {i}"), isVisit: i < 4); // two in each of three hours
        Assert.Equal(new VisitorsNow(6, 4, 3), counter.At(hour + 2));
        Assert.Equal(new VisitorsNow(6, 4, 3), counter.At(hour)); // a late line counts for the current hour
        Assert.Equal(new VisitorsNow(6, 4, 3), counter.At(hour + 23));
        // Old hours fall out without a new request.
        Assert.Equal(new VisitorsNow(4, 2, 2), counter.At(hour + 24));
        Assert.Equal(new VisitorsNow(2, 0, 1), counter.At(hour + 25));
        Assert.Equal(default, counter.At(hour + 26));
        Assert.Equal(default, counter.At(hour + 1000));
        // Looking changed nothing.
        Assert.Equal(new VisitorsNow(6, 4, 3), counter.At(hour + 2));
        counter.Add(Noon.AddHours(25), VisitorCounter.HashOf("browser 9"), isVisit: true);
        Assert.Equal(new VisitorsNow(3, 1, 2), counter.At(hour + 25));
        Assert.Equal((6, 2, 4, 3), (counter.Browsers, counter.BrowsersInOneHour, counter.Visits, counter.ActiveHours));
    }
}

public sealed class TrafficCounterTests
{
    private static readonly DateTime Noon = new(2026, 12, 9, 12, 0, 0, DateTimeKind.Utc);
    private static readonly int Hour = TrafficCounter.HourOf(Noon);

    [Fact]
    public void Only_24_hours_count()
    {
        var counter = new TrafficCounter();
        Assert.Equal((0, 0), (counter.LastHour, counter.NormalShareAt(Hour)));
        for (var i = 0; i < 3; i++) counter.Add(Noon, isNormal: false);
        counter.Add(Noon.AddHours(5), isNormal: true);
        Assert.Equal((Hour + 5, 25), (counter.LastHour, counter.NormalShareAt(Hour + 5)));
        Assert.Equal(25, counter.NormalShareAt(Hour + 23));
        Assert.Equal(100, counter.NormalShareAt(Hour + 24));
        Assert.Equal(0, counter.NormalShareAt(Hour + 29));
    }

    [Fact]
    public void A_late_line_counts_for_the_current_hour()
    {
        var counter = new TrafficCounter();
        counter.Add(Noon, isNormal: true);
        counter.Add(Noon.AddMinutes(-1), isNormal: false);
        Assert.Equal((Hour, 50), (counter.LastHour, counter.NormalShareAt(Hour)));
    }

    [Fact]
    public void The_same_as_counting_every_request_for_weeks()
    {
        var random = new Random(1);
        var counter = new TrafficCounter();
        var all = new List<(int Hour, bool Normal)>();
        var time = Noon;
        for (var i = 0; i < 3000; i++)
        {
            time = time.AddMinutes(random.Next(100) == 0 ? random.Next(3000) : random.Next(40));
            var normal = random.Next(3) > 0;
            counter.Add(time, normal);
            var hour = TrafficCounter.HourOf(time);
            all.Add((hour, normal));
            var day = all.Where(r => r.Hour > hour - 24).ToArray();
            Assert.Equal(day.Count(r => r.Normal) * 100 / day.Length, counter.NormalShareAt(hour));
        }
    }
}
