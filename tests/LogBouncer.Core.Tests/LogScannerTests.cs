using System.Diagnostics;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;

namespace LogBouncer.Core.Tests;

public sealed class LogScannerTests : IDisposable
{
    private readonly TempFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    private ScanReport Scan(ScanOptions? options = null, IReadOnlyList<Rule>? rules = null) =>
        new LogScanner(rules ?? RuleLoader.LoadDefaults().Rules, options ?? new ScanOptions()).Scan(_folder.Dir);

    [Fact]
    public void Reports_an_attacker_and_not_a_visitor()
    {
        _folder.Write("W3SVC1", "u_ex261209.log",
            TestLog.Line(0, ip: "198.51.100.1", uri: "/default.aspx"),
            TestLog.Line(1, ip: "203.0.113.7", uri: "/.../.../.../x.aspx", status: 404),
            TestLog.Line(2, ip: "198.51.100.1", uri: "/products"));
        var report = Scan();
        Assert.Equal(3, report.Requests);
        Assert.Equal(2, report.UniqueIps);
        var ban = Assert.Single(report.WouldBan);
        Assert.Equal(("203.0.113.7", "24h", "W3SVC1"), (ban.Ip, ban.LongestBan, ban.Site));
        Assert.Contains("GET /.../.../.../x.aspx -> 404", ban.Evidence);
        Assert.Equal(1, report.Rules.Single(r => r.Id == "nemesiis-strong").Responses["4xx"]);
    }

    [Fact]
    public void Only_c_ip_is_ever_banned()
    {
        // The first rule for EvlWatcher took the last thing that looks like an IP: here 143.0.0.0, or an address the attacker typed.
        _folder.Write("W3SVC1", "u_ex261209.log",
            TestLog.Line(0, uri: "/x.aspx", query: "a=WinSxS"),
            TestLog.Line(1, uri: "/198.51.100.1/x.aspx", query: "a=WinSxS&ip=198.51.100.2", user: "198.51.100.3", referer: "http://198.51.100.4/", agent: "198.51.100.5"));
        var report = Scan();
        Assert.Equal("203.0.113.7", Assert.Single(report.WouldBan).Ip);
        Assert.Equal(1, report.UniqueIps);
    }

    [Fact]
    public void Requests_spread_over_sites_are_counted_together_in_time_order()
    {
        var rule = RuleLoaderTests.One("""{ "field": "status", "equals": 404 }""", """{ "count": 6, "window": "10s" }""");
        _folder.Write("W3SVC1", "u_ex261209.log", new[] { 0, 2, 4, 4000 }.Select(s => TestLog.Line(s, status: 404)));
        _folder.Write("W3SVC2", "u_ex261209.log", new[] { 1, 3, 5, 8000 }.Select(s => TestLog.Line(s, status: 404)));
        var ban = Assert.Single(Scan(rules: [rule]).WouldBan);
        Assert.Equal(TestLog.Start.AddSeconds(5), ban.FirstUtc);
        Assert.Equal("W3SVC2", ban.Site);
    }

    [Fact]
    public void Never_ban_list_is_respected_and_reported()
    {
        _folder.Write("W3SVC1", "u_ex261209.log", TestLog.Line(0, uri: "/a", query: "x=WinSxS"), TestLog.Line(1, ip: "10.1.2.3", uri: "/a", query: "x=WinSxS"));
        Assert.True(NeverBanList.TryParse("203.0.113.0/24", out var partner));
        var report = Scan(new ScanOptions { NeverBan = new NeverBanList([.. NeverBanList.Defaults, partner.Value]) });
        Assert.Empty(report.WouldBan);
        Assert.Equal(["10.1.2.3", "203.0.113.7"], report.Protected.Select(p => p.Ip).Order());
    }

    [Fact]
    public void The_servers_own_address_is_never_banned()
    {
        // Web services on a server often call it by its public address. Here it calls before it is seen as a server.
        var line = TestLog.Line(0, ip: "198.51.100.80", uri: "/a", query: "x=WinSxS");
        _folder.Write("W3SVC1", "u_ex261209.log", line, TestLog.Line(1).Replace(" 10.0.0.5 ", " 198.51.100.80 "));
        var report = Scan();
        Assert.Empty(report.WouldBan);
        Assert.Equal(0, report.WouldBanIps);
        Assert.Equal("the server's own address", Assert.Single(report.Protected).Reason);
    }

    [Fact]
    public void Exploits_are_listed_before_longer_bans_for_less()
    {
        _folder.Write("W3SVC1", "u_ex261209.log", [
            .. Enumerable.Range(0, 5).SelectMany(day => Enumerable.Range(0, 5).Select(i => TestLog.Line(day * 90000 + i, ip: "203.0.113.70", uri: "/a.php"))),
            TestLog.Line(500000, ip: "203.0.113.50", uri: "/a", query: "x=WinSxS")]);
        var report = Scan(new ScanOptions { Top = 1 });
        Assert.Equal(2, report.WouldBanIps);
        Assert.Equal("203.0.113.50", Assert.Single(report.WouldBan).Ip);
    }

    [Fact]
    public void Since_leaves_out_older_requests()
    {
        _folder.Write("W3SVC1", "u_ex261209.log", TestLog.Line(0), TestLog.Line(100), TestLog.Line(200));
        Assert.Equal(2, Scan(new ScanOptions { SinceUtc = TestLog.Start.AddSeconds(100) }).Requests);
    }

    [Fact]
    public void Evidence_shows_parameter_names_but_no_values()
    {
        _folder.Write("W3SVC1", "u_ex261209.log", TestLog.Line(uri: "/pay.aspx", query: "token=SECRET1&card=SECRET2&x=WinSxS&SECRET3"));
        var json = Scan().ToJson();
        Assert.DoesNotContain("SECRET", json);
        Assert.Contains("token=*", Assert.Single(Scan().WouldBan).Evidence);
    }

    [Fact]
    public void Masked_report_holds_no_ip_and_nothing_identifying()
    {
        _folder.Write("W3SVC1", "u_ex261209.log",
            TestLog.Line(0, uri: "/order/1234567/bob@example.com/WinSxS/203.0.113.7", agent: "App/1.0+(bob@example.com)"));
        var report = Scan(new ScanOptions { Mask = true });
        var json = report.ToJson();
        foreach (var secret in new[] { "203.0.113", "1234567", "bob", "example.com" }) Assert.DoesNotContain(secret, json);
        Assert.StartsWith("ip-", Assert.Single(report.WouldBan).Ip);
        Assert.Equal(report.WouldBan[0].Ip, report.TopIps[0].Ip); // the same code everywhere in one report
    }

    [Fact]
    public void Busy_callers_are_the_steady_ones_without_attacks()
    {
        var lines = new List<(int Second, string Line)>();
        for (var hour = 0; hour < 8; hour++)
            for (var i = 0; i < 40; i++)
            {
                var second = hour * 3600 + i * 60;
                lines.Add((second, TestLog.Line(second, ip: "198.51.100.10", uri: "/api/sessions", agent: "Kiosk/2.1")));
                lines.Add((second, TestLog.Line(second, ip: "203.0.113.7", uri: "/a.php")));
            }
        lines.AddRange(Enumerable.Range(0, 200).Select(i => (i, TestLog.Line(i, ip: "198.51.100.20"))));
        _folder.Write("W3SVC1", "u_ex261209.log", lines.OrderBy(l => l.Second).Select(l => l.Line));
        var caller = Assert.Single(Scan().BusyCallers);
        Assert.Equal(("198.51.100.10", 320, 8, "Kiosk/2.1"), (caller.Ip, caller.Requests, caller.ActiveHours, caller.UserAgent));
    }

    [Fact]
    public void Warns_about_other_logs_missing_columns_and_broken_lines()
    {
        _folder.Write("W3SVC1", "u_ex261209.log", TestLog.Line(), "broken line");
        Directory.CreateDirectory(_folder.Path("W3SVC2"));
        File.WriteAllText(Path.Combine(_folder.Path("W3SVC2"), "u_ex261209.log"), "#Fields: date time c-ip cs-uri-stem\r\n2026-12-09 10:00:00 203.0.113.9 /a\r\n");
        Directory.CreateDirectory(_folder.Path("HTTPERR"));
        File.WriteAllText(Path.Combine(_folder.Path("HTTPERR"), "httperr1.log"), "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename\r\n2026-12-09 10:00:00 203.0.113.9 1 10.0.0.5 443 HTTP/1.1 GET / 400 - BadRequest -\r\n");
        File.WriteAllText(_folder.Path("empty.log"), "");
        var report = Scan();
        Assert.Equal(2, report.Requests);
        Assert.Contains(report.Warnings, w => w.Contains("httperr1.log"));
        Assert.Contains(report.Warnings, w => w.StartsWith("W3SVC2 doesn't log") && w.Contains("sc-status"));
        Assert.Contains(report.Warnings, w => w == "Lines that could not be read and were left out: 1");
        Assert.Contains(report.Warnings, w => w.StartsWith("Rules left out"));
        Assert.Equal(4, report.Warnings.Count);
    }

    [Fact]
    public void Reads_a_file_that_IIS_has_open_and_its_last_line_without_a_line_break()
    {
        _folder.Write("W3SVC1", "u_ex261209.log", TestLog.Line(0));
        using var writer = new FileStream(Path.Combine(_folder.Path("W3SVC1"), "u_ex261209.log"), FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
        writer.Write(System.Text.Encoding.UTF8.GetBytes(TestLog.Line(1)));
        writer.Flush();
        Assert.Equal(2, Scan().Requests);
    }

    [Fact, Trait("Category", "Perf")]
    public void Five_million_requests_with_steady_memory()
    {
        if (Environment.GetEnvironmentVariable("LOGBOUNCER_PERF") != "1") return;
        const int total = 5_000_000;
        var random = new Random(1);
        string[] uris = ["/", "/api/sessions", "/products/list.aspx", "/img/a.png", "/Orders/SelectItems.aspx", "/.env", "/missing"];
        Directory.CreateDirectory(_folder.Path("W3SVC1"));
        using (var writer = new StreamWriter(Path.Combine(_folder.Path("W3SVC1"), "u_ex261209.log")))
        {
            writer.WriteLine(TestLog.Fields);
            for (var i = 0; i < total; i++)
            {
                var uri = uris[random.Next(200) switch { 0 => 5, < 4 => 6, var n => n % 5 }];
                writer.WriteLine(TestLog.Line(i * 86400.0 / total, ip: $"198.{random.Next(18, 20)}.{random.Next(256)}.{random.Next(256)}", uri: uri,
                    query: random.Next(2) == 0 ? "-" : $"storecode={random.Next(100)}&session={random.Next()}", status: uri is "/.env" or "/missing" ? 404 : 200));
            }
        }
        if (Environment.GetEnvironmentVariable("LOGBOUNCER_PERF_COPY") is { } copy) File.Copy(Path.Combine(_folder.Path("W3SVC1"), "u_ex261209.log"), copy, true);
        var watch = Stopwatch.StartNew();
        var report = Scan();
        watch.Stop();
        var peak = Process.GetCurrentProcess().PeakWorkingSet64 / 1024 / 1024;
        Assert.Equal(total, report.Requests);
        Assert.True(peak < 1000, $"Peak memory {peak} MB, {watch.Elapsed.TotalSeconds:0} s");
    }
}

public sealed class CallerScannerTests : IDisposable
{
    private readonly TempFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void One_caller_is_described_without_what_it_sent()
    {
        _folder.Write("W3SVC1", "u_ex261209.log", TestLog.Line(0, uri: "/api/Items", query: "session=12345&token=SECRET", agent: "-"), TestLog.Line(3600, uri: "/API/items", query: "session=9&token=OTHER", agent: "-"),
            TestLog.Line(5, ip: "203.0.113.8", uri: "/else"));
        _folder.Write("W3SVC6", "u_ex261209.log", TestLog.Line(7201, uri: "/a\u202Eb/user@example.com", method: "POST", status: 500, agent: "-"));
        LogBouncer.Core.Net.IpKey.TryParse("203.0.113.7", out var ip);
        var report = new CallerScanner(ip, new ScanOptions()).Scan([_folder.Dir]);
        Assert.Equal((3L, 3), (report.Requests, report.ActiveHours));
        Assert.Equal(["W3SVC1", "W3SVC6"], report.Sites.Select(s => s.Text));
        Assert.Equal(new CallerCount("/api/Items?session=*&token=*", 2), report.Paths[0]);
        Assert.Equal((1L, 1L, 1L), (report.ByHour[10], report.ByHour[11], report.ByHour[12]));
        Assert.DoesNotContain("SECRET", report.ToJson());
        Assert.DoesNotContain('\u202E', report.Paths[1].Text);
        var masked = new CallerScanner(ip, new ScanOptions { Mask = true, SinceUtc = TestLog.Start.AddSeconds(10) }).Scan([_folder.Dir]);
        Assert.Equal(2, masked.Requests);
        Assert.DoesNotContain("203.0.113.7", masked.ToJson());
        Assert.DoesNotContain("user@example", masked.ToJson());
    }

    [Fact]
    public void A_steady_caller_is_marked_when_a_rule_would_ban_it()
    {
        _folder.Write("W3SVC1", "u_ex261209.log", [.. Enumerable.Range(0, 600).Select(i => TestLog.Line(i * 60)), TestLog.Line(36001, uri: "/.../.../.../x.aspx"),
            TestLog.Line(36002, ip: "203.0.113.8", uri: "/.../.../.../x.aspx")]);
        var report = new LogScanner(LogBouncer.Core.Rules.RuleLoader.LoadDefaults().Rules, new ScanOptions()).Scan(_folder.Dir);
        Assert.Equal([("203.0.113.7", true), ("203.0.113.8", false)], report.WouldBan.Select(b => (b.Ip, b.Steady)).Order());
        Assert.DoesNotContain(report.BusyCallers, c => c.Ip == "203.0.113.7");
    }
}
