using LogBouncer.Core.Detection;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;

namespace LogBouncer.Core.Tests;

/// <summary>What the built-in rules find, and what they must leave alone.</summary>
public sealed class DefaultRulesTests
{
    private static readonly IReadOnlyList<Rule> Rules = RuleLoader.LoadDefaults().Rules;

    private static string[] Matching(IisLogEvent e) =>
        [.. Rules.Where(r => r.Group is not "flood" && r.Match.IsMatch(e)).Select(r => r.Id)];

    [Theory]
    [InlineData("/.../.../.../x.aspx", "-", "nemesiis-strong")]
    [InlineData("/%2e%2e%2e/%2e%2e%2e/%2e%2e%2e/x.aspx", "-", "nemesiis-strong")]
    [InlineData("/x.aspx", "a=Shared+Sub+New", "nemesiis-strong")]
    [InlineData("/x/WinSxS/default.aspx", "-", "nemesiis-strong")]
    [InlineData("/(S(abc))/%E2%80%9Cx.aspx", "-", "nemesiis-weak")]
    [InlineData("/app/(X(A))/admin/x.ashx/..", "a=1", "iis-path-bypass")]
    [InlineData("/app/(X(A))/admin/", "\\..\\x.axd", "iis-path-bypass")]
    [InlineData("/app/%28x%28a%29%29/admin/", "%5c..%5cx.axd", "iis-path-bypass")]
    [InlineData("/WEB~1.CON", "-", "iis2bleed")]
    [InlineData("/app/web~2.con", "-", "iis2bleed")]
    [InlineData("/GLOBAL~1.ASA", "-", "iis2bleed")]
    [InlineData("/_layouts/15/spinstall0.aspx", "-", "toolshell")]
    [InlineData("/_layouts/16/debug_dev.js", "-", "toolshell")]
    [InlineData("/.env", "-", "scan-secrets")]
    [InlineData("/app/.git/config", "-", "scan-secrets")]
    [InlineData("/web.config.bak", "-", "scan-secrets")]
    [InlineData("/Trace.axd", "-", "scan-secrets")]
    [InlineData("/wp-login.php", "-", "scan-php")]
    [InlineData("/cgi-bin/luci", "-", "scan-devices")]
    [InlineData("/upload/cmd.aspx", "-", "scan-webshells")]
    [InlineData("/p.aspx", "id=1+UNION+ALL+SELECT+1,2", "inject-sql")]
    [InlineData("/p.aspx", "id=1/**/union/**/select/**/1", "inject-sql")]
    [InlineData("/p.aspx", "id=1%2527%2520or%25201%253D1", "inject-sql")]
    [InlineData("/p.aspx", "id=1';WAITFOR+DELAY+'0:0:5'", "inject-sql")]
    [InlineData("/p.aspx", "f=..%2f..%2f..%2fwindows%2fwin.ini", "inject-traversal")]
    [InlineData("/p.aspx", "f=..%255c..%255c", "inject-traversal")]
    [InlineData("/p.aspx", "x=${jndi:ldap://e}", "inject-command")]
    [InlineData("/p.aspx", "q=%3Cscript%3Ealert(1)", "inject-script")]
    [InlineData("/SetupWizard.aspx/abc", "-", "product-exploit")]
    [InlineData("/human2.aspx", "-", "product-exploit")]
    [InlineData("/storage/t.dn", "s=..%5c..%5cx", "product-exploit")]
    [InlineData("/.cursor/mcp.json", "-", "scan-secrets-tools")]
    [InlineData("/app/.kube/config", "-", "scan-secrets-tools")]
    [InlineData("/service-account.json", "-", "scan-secrets-tools")]
    [InlineData("/terraform.tfstate.backup", "-", "scan-secrets-tools")]
    [InlineData("/docker-compose.prod.yml", "-", "scan-secrets-tools")]
    [InlineData("/p.aspx", "url=http://169.254.169.254/latest/", "inject-metadata")]
    [InlineData("/p.aspx", "url=169.254.169.254/latest/", "inject-metadata")]
    [InlineData("/p.aspx", "url=http%253A%252F%252F169.254.169.254%252Flatest", "inject-metadata")]
    [InlineData("/p.aspx", "url=http://[fd00:ec2::254]/latest/", "inject-metadata")]
    [InlineData("/p.aspx", "url=http://[::ffff:a9fe:a9fe]:80/latest/", "inject-metadata")]
    [InlineData("/proxy/metadata.google.internal/computeMetadata/v1/", "-", "inject-metadata")]
    [InlineData("/p.aspx", "x=${${::-j}ndi:ldap://e}", "inject-hidden")]
    [InlineData("/p.aspx", "x=%24%7B%24%7Blower:j%7Dndi:x%7D", "inject-hidden")]
    [InlineData("/p.aspx", "c=ls${IFS}-la", "inject-hidden")]
    [InlineData("/p.aspx", "x=T(java.lang.Runtime)", "inject-hidden")]
    [InlineData("/p.aspx", "x=$(curl+a.example)", "inject-hidden")]
    [InlineData("/$(pwd)/a.txt", "-", "inject-hidden")]
    [InlineData("/@fs/etc/x", "-", "inject-hidden")]
    [InlineData("/p.aspx", "q=%3Cimg+src=x+onerror=alert(1)%3E", "inject-script")]
    [InlineData("/b%E2%80%9Cx%E2%80%A8y.aspx", "-", "nemesiis-variants")]
    [InlineData("/b\u201Dx\u2029y.aspx", "-", "nemesiis-variants")]
    [InlineData("/b%EF%BC%82x%C2%85y.aspx", "-", "nemesiis-variants")]
    [InlineData("/__nm_0a1b2c3d_4E5F6A7B.aspz", "-", "nemesiis-probe")]
    [InlineData("/app/__nm_00000000_ffffffff.aspz", "-", "nemesiis-probe")]
    [InlineData("/w0a1b2c3d.aspx", "-", "scan-webshells-new")]
    [InlineData("/aspnet_client/_vti_0A1B2C.aspx", "-", "scan-webshells-new")]
    [InlineData("/shop/win_upd.aspx", "-", "scan-webshells-new")]
    [InlineData("/vnrr0x.aspx", "-", "scan-webshells-new")]
    [InlineData("/a/inject_memshell.aspx", "-", "scan-webshells-new")]
    [InlineData("/default_jsbg.ashx", "a=1", "scan-webshells-new")]
    [InlineData("/images/a.q7x", "-", "scan-webshells-new")]
    [InlineData("/abcdefgh.aspx", "c=whoami", "scan-webshells-new")]
    [InlineData("/a/b.ashx", "x=1&cmd=whoami+/all", "scan-webshells-new")]
    [InlineData("/a/b.aspx", "CMD=%77hoami&x=1", "scan-webshells-new")]
    public void Finds_attacks(string uri, string query, string rule) => Assert.Contains(rule, Matching(TestLog.Event(uri: uri, query: query)));

    [Theory]
    [InlineData("/", "-")]
    [InlineData("/Orders/SelectItems.aspx", "storecode=0001&txtSessionId=12345&lang=1")]
    [InlineData("/shop/search", "q=Sleep+(2013)")]
    [InlineData("/shop/search", "q=Romeo+and+Juliet")]
    [InlineData("/shop/search", "q=The+Union")]
    [InlineData("/shop/search", "q=Ocean's+Eleven+or+Heat")]
    [InlineData("/shop/search", "q=And+Justice+for+All...")]
    [InlineData("/shop/search", "q=%E2%80%9CThe+Script%E2%80%9D")]
    [InlineData("/(S(lit3py55t21z5v55vlm25s55))/orderform.aspx", "-")]
    [InlineData("/(S(lit3py55t21z5v55vlm25s55))/orderform.aspx", "ReturnUrl=%5caccount%5c..%5cx")]
    [InlineData("/(S(lit3py55t21z5v55vlm25s55)F(abc))/", "-")]
    [InlineData("/shop/search", "back=../list")]
    [InlineData("/~kiosk1/default.aspx", "-")]
    [InlineData("/img/BANNER~1.JPG", "-")]
    [InlineData("/WebResource.axd", "d=pynGkmcFUV13He1Qd6_TZA2&t=638000000000000000")]
    [InlineData("/.well-known/acme-challenge/abc", "-")]
    [InlineData("/account/login.aspx", "ReturnUrl=%2faccount%2f")]
    [InlineData("/", "utm_source=news&utm_medium=email&utm_content=__ctrl")] // up to 0.4.0-beta.9 a sign of NemesIIS
    [InlineData("/SetupWizard.aspx", "-")]
    [InlineData("/storage/t.dn", "s=report.pdf")]
    [InlineData("/management/CommitPage.aspx", "-")]
    [InlineData("/shop/search", "q=169.254.169.254")]
    [InlineData("/shop/search", "q=169.254.169.254/16")]
    [InlineData("/shop/search", "q=parseInt(java.lang.String)")] // a draft of inject-hidden banned this
    [InlineData("/shop/search", "q=fuzz+faster")]
    [InlineData("/pay.aspx", "amount=${total}")]
    [InlineData("/shop/list", "max=$(100)")]
    [InlineData("/$(id)", "-")] // a broken link of a script
    [InlineData("/.well-known/mcp.json", "-")]
    [InlineData("/blog/docker-compose", "-")]
    [InlineData("/swagger/index.html", "-")]
    [InlineData("/graphql", "-")]
    [InlineData("/v1/models", "-")]
    [InlineData("/api/v1/sessions", "$filter=StoreId+eq+'0001'+and+Created+gt+datetime'2026-12-09'")]
    [InlineData("/files/%E2%80%9Cmenu%E2%80%9D.html", "-")]
    [InlineData("/files/line%E2%80%A8break.html", "-")]
    [InlineData("/shop/search", "q=%E2%80%9CThe+Script%E2%80%9D%E2%80%A8live")]
    [InlineData("/shop/search", "q=whoami")]
    [InlineData("/shop/search", "c=whoami-shirts&cmd=list")]
    [InlineData("/news/list.aspx", "abc=whoami")]
    [InlineData("/shop/search", "q=CVE-2026-142748")]
    [InlineData("/news/CVE-2026-142748.html", "-")]
    [InlineData("/files/test.aspz", "-")]
    [InlineData("/__nm_menu.aspx", "-")]
    [InlineData("/welcome1.aspx", "-")]
    [InlineData("/w3c.aspx", "-")]
    [InlineData("/windows-update.aspx", "-")]
    [InlineData("/_vti_bin/lists.asmx", "-")]
    [InlineData("/default_js.ashx", "-")]
    [InlineData("/old/REPORT~1.ASP", "-")] // answered with 200
    public void Leaves_normal_requests_alone(string uri, string query) => Assert.Empty(Matching(TestLog.Event(uri: uri, query: query)));

    [Theory]
    [InlineData("/.well-known/passkey-endpoints")]
    [InlineData("/apple-touch-icon-120x120.png")]
    [InlineData("/favicon.ico")]
    [InlineData("/img/product_7.png")]
    public void Missing_files_that_browsers_ask_for_are_not_scanning(string uri) => Assert.Empty(Matching(TestLog.Event(uri: uri, status: 404)));

    /// <summary>nemesiis-variants leaves out only what nemesiis-strong finds. What nemesiis-weak finds counts here too: that rule may only observe.</summary>
    [Theory]
    [InlineData("/b%E2%80%9Cx%E2%80%A8y.aspx", "-", "nemesiis-variants")]
    [InlineData("/a/.../b%E2%80%9Cx%E2%80%A8y.aspx", "-", "nemesiis-weak,nemesiis-variants")]
    [InlineData("/a/%E2%80%A6/b%E2%80%9Cx%E2%80%A8y.aspx", "-", "nemesiis-weak,nemesiis-variants")]
    [InlineData("/(X(A))/b%E2%80%9Cx%E2%80%A8y.aspx", "-", "nemesiis-weak,nemesiis-variants")]
    [InlineData("/.../.../.../b%E2%80%9Cx%E2%80%A8y.aspx", "-", "nemesiis-strong,nemesiis-weak")]
    [InlineData("/WinSxS/b%E2%80%9Cx%E2%80%A8y.aspx", "-", "nemesiis-strong")]
    [InlineData("/b%E2%80%9Cx%E2%80%A8y.aspx", "a=Shared+Sub+New", "nemesiis-strong")]
    [InlineData("/(X(A))/b%E2%80%9Cx%E2%80%A8y/..", "-", "nemesiis-weak,nemesiis-variants,iis-path-bypass")]
    public void A_NemesIIS_attack_is_found_by_nemesiis_strong_or_by_nemesiis_variants(string uri, string query, string rules) =>
        Assert.Equal(rules.Split(','), Matching(TestLog.Event(uri: uri, query: query)));

    [Fact]
    public void The_number_as_the_browser_counts_only_without_a_strong_sign()
    {
        string[] Of(string uri, string query = "-") => Matching(TestLog.Event(uri: uri, query: query, agent: "x-cve-2026-142748"));
        Assert.Equal(["nemesiis-variants"], Of("/"));
        Assert.Equal(["nemesiis-variants"], Of("/(X(A))/a.aspx")); // a marker alone is no sign for the old rules
        Assert.Equal(["nemesiis-strong"], Of("/x.aspx", "a=Shared+Sub+New"));
        Assert.Equal(["nemesiis-strong"], Of("/.../.../.../x.aspx"));
    }

    /// <summary>nemesiis-variants once left long ones to nemesiis-weak. Where that one only observes, more text was enough to get past the ban.</summary>
    [Theory]
    [InlineData(0, "nemesiis-variants")]
    [InlineData(200, "nemesiis-variants")]
    [InlineData(260, "nemesiis-weak,nemesiis-variants")]
    [InlineData(5000, "nemesiis-weak,nemesiis-variants")]
    public void A_NemesIIS_attack_is_found_at_any_length(int more, string rules)
    {
        Assert.Equal(rules.Split(','), Matching(TestLog.Event(uri: "/b%E2%80%9Cx%E2%80%A8" + new string('y', more))));
        Assert.Equal(rules.Split(','), Matching(TestLog.Event(uri: "/b\u201Dx\u2028#If+N=0\u2028" + new string('y', more), status: 500)));
    }

    /// <summary>Titles of pages have such quotation marks, and a copied title can hold a line separator. Only both together are a sign.</summary>
    [Theory]
    [InlineData("/news/%E2%80%9Ctitle%E2%80%9D-")]
    [InlineData("/news/title%E2%80%A8-")]
    public void A_long_address_with_only_one_of_the_signs_is_no_variant(string uri) =>
        Assert.DoesNotContain("nemesiis-variants", Matching(TestLog.Event(uri: uri + new string('y', 400))));

    /// <summary>Players, PDF readers and downloads that go on after a break get 206 all day.</summary>
    [Theory]
    [InlineData(206, 998, true)]
    [InlineData(206, 0, false)]
    [InlineData(206, 64, false)] // the visitor closed the connection
    [InlineData(206, 995, false)]
    [InlineData(200, 998, false)]
    [InlineData(500, 998, false)]
    public void Reading_memory_is_told_from_a_normal_part_of_a_file(int status, long win32, bool found) =>
        Assert.Equal(found ? ["iis2bleed-read"] : [], Matching(TestLog.Event(uri: "/video/intro.mp4", status: status, win32: win32)));

    [Theory]
    [InlineData("/WEBCON~1.BAK", 404, "iis2bleed-files")]
    [InlineData("/app/default~2.asp", 404, "iis2bleed-files")]
    [InlineData("/app/default~2.asp", 200, null)]
    [InlineData("/WEB~1.CON", 404, "iis2bleed")]
    [InlineData("/img/BANNER~1.JPG", 404, null)]
    [InlineData("/~kiosk1/old.asp", 404, null)]
    [InlineData("/old/page.asp", 404, null)]
    [InlineData("/a-long-name-of-a-page~1.asp", 404, null)] // short names have up to 8 characters
    public void Backups_and_pages_by_their_short_name_are_known(string uri, int status, string? rule) =>
        Assert.Equal(rule is null ? [] : [rule], Matching(TestLog.Event(uri: uri, status: status)).Where(r => !r.StartsWith("scan-404", StringComparison.Ordinal)));

    /// <summary>Nobody else sends this page a request that claims to come from a page on the visitor's own computer.</summary>
    [Theory]
    [InlineData("/management/CommitPage.aspx", "http://localhost/management/AdminAccount.aspx", true)]
    [InlineData("/management/CommitPage.aspx", "https://www.example.com/management/", false)]
    [InlineData("/shop/", "http://localhost/", false)] // apps on phones and developers do
    public void An_attack_on_Triofox_is_told_by_its_referer(string uri, string referer, bool found) =>
        Assert.Equal(found, Matching(TestLog.Event(uri: uri, referer: referer)).Contains("product-exploit"));

    [Theory]
    [InlineData("Fuzz+Faster+U+Fool+v2.1.0-dev", "scan-tools-new")]
    [InlineData("libredtail-http", "scan-tools-new")]
    [InlineData("sqlmap/1.8", "scan-tools")]
    [InlineData("${${lower:j}ndi:x}", "inject-hidden")]
    [InlineData("scanner-cve-2026-142748", "nemesiis-variants")]
    [InlineData("CVE_2026_142748-check", "nemesiis-variants")]
    [InlineData("nemesiis-cve-2026-142748-poc", "nemesiis-strong")]
    [InlineData("curl/8.9.1", null)]
    [InlineData("python-requests/2.32", null)]
    [InlineData("Mozilla/5.0+(compatible;+Googlebot/2.1)", null)]
    public void Tools_are_known_by_their_names(string agent, string? rule) => Assert.Equal(rule is null ? [] : [rule], Matching(TestLog.Event(agent: agent)));

    [Fact]
    public void Looking_for_API_documents_takes_six_different_missing_ones()
    {
        string[] uris = ["/swagger/index.html", "/swagger.json", "/openapi.json", "/api-docs", "/graphql", "/v1/models"];
        Assert.Equal(0, LimitReached(5, i => TestLog.Event(i, uri: uris[i], status: 404)));
        Assert.Equal(1, LimitReached(6, i => TestLog.Event(i, uri: uris[i], status: 404)));
        Assert.Equal(0, LimitReached(12, i => TestLog.Event(i, uri: uris[i % 6]))); // they exist
        Assert.Equal(0, LimitReached(25, i => TestLog.Event(i, uri: "/api/version", status: 404))); // an app that tries again
    }

    [Fact]
    public void One_request_for_a_key_is_no_ban_yet()
    {
        Assert.Equal(0, LimitReached(1, i => TestLog.Event(i, uri: "/.docker/config.json")));
        Assert.Equal(1, LimitReached(2, i => TestLog.Event(i, uri: "/.docker/config.json")));
    }

    /// <summary>A new name every hour is too slow for the rules of one hour. A program with an old password uses the same name.</summary>
    [Theory]
    [InlineData(EventSources.WindowsLogon, "logon-names-slow")]
    [InlineData(EventSources.Sql, "sql-names-slow")]
    [InlineData(EventSources.Ssh, "ssh-names-slow")]
    public void Slow_guessing_of_names_is_found_within_a_day(string source, string rule)
    {
        string[] Reached(int count, double hoursApart, Func<int, string> name)
        {
            var (engine, hits, reached) = (new RuleEngine(Rules), new List<RuleHit>(), new List<string>());
            for (var i = 0; i < count; i++)
            {
                var e = TestEvents.Read(source, TestEvents.Failure(source, user: name(i)), TestLog.Start.AddHours(i * hoursApart));
                engine.Process(e, IpKey.From(e.ClientIp), hits);
                reached.AddRange(hits.Where(h => h.Triggered).Select(h => h.Rule.Id));
            }
            return [.. reached];
        }
        Assert.Equal([rule], Reached(20, 1, i => $"name{i}"));
        Assert.Empty(Reached(19, 1, i => $"name{i}"));
        Assert.Empty(Reached(60, 1.3, i => $"name{i}")); // never 20 within a day
        Assert.Empty(Reached(200, 0.5, _ => "scanner"));
    }

    /// <summary>
    /// The name can exist, so only the number of failures tells. A device with an old password that tries every 15 minutes is left
    /// alone, and so is what Windows does by itself: services, tasks, and accounts that are switched off or whose password is over.
    /// </summary>
    [Theory]
    [InlineData(100, 14, 3, "0xc000006a", true)]
    [InlineData(100, 14, 10, "0xc000006a", true)]
    [InlineData(100, 14, 3, "0xc0000064", true)]
    [InlineData(100, 14, 3, "0xc0000234", true)]
    [InlineData(99, 14, 3, "0xc000006a", false)]
    [InlineData(500, 15, 3, "0xc000006a", false)] // never 100 within a day
    [InlineData(500, 5, 5, "0xc000006a", false)] // a service
    [InlineData(500, 5, 4, "0xc000006a", false)] // a scheduled task
    [InlineData(500, 5, 2, "0xc000006a", false)] // at the console
    [InlineData(500, 5, 3, "0xc0000072", false)] // disabled
    [InlineData(500, 5, 3, "0xc0000071", false)] // expired
    public void Slow_guessing_of_one_name_is_found_within_a_day(int count, int minutesApart, int type, string sub, bool found)
    {
        var (engine, hits, reached) = (new RuleEngine(Rules), new List<RuleHit>(), new List<string>());
        for (var i = 0; i < count; i++)
        {
            var e = TestEvents.Read(EventSources.WindowsLogon, TestEvents.Logon(type: type, sub: sub), TestLog.Start.AddMinutes(i * minutesApart));
            engine.Process(e, IpKey.From(e.ClientIp), hits);
            reached.AddRange(hits.Where(h => h.Triggered).Select(h => h.Rule.Id));
        }
        Assert.Equal(found ? ["logon-guess-slow"] : [], reached);
    }

    /// <summary>One request can take over the server, so whoever sent it stays out for a day at least.</summary>
    [Theory]
    [InlineData("nemesiis-strong")]
    [InlineData("nemesiis-weak")]
    [InlineData("nemesiis-variants")]
    [InlineData("nemesiis-probe")]
    [InlineData("iis-path-bypass")]
    [InlineData("iis2bleed")]
    [InlineData("iis2bleed-read")]
    [InlineData("iis2bleed-files")]
    [InlineData("toolshell")]
    [InlineData("product-exploit")]
    [InlineData("inject-command")]
    [InlineData("inject-hidden")]
    [InlineData("inject-metadata")]
    [InlineData("scan-webshells")]
    [InlineData("scan-webshells-new")]
    public void The_first_ban_for_a_dangerous_attack_is_a_day(string id) => Assert.True(Rules.Single(r => r.Id == id).StartAt >= TimeSpan.FromHours(24));

    /// <summary>IIS takes the marker out of the logged path, so a refused request looks like any other. Only its status tells.</summary>
    [Theory]
    [InlineData("/", "-")]
    [InlineData("/ok.aspx", "a=1")]
    [InlineData("/nothing.txt", "-")]
    [InlineData("/ok.aspx/y", "-")]
    public void A_refused_session_marker_is_found_by_its_status_and_by_one_rule_only(string uri, string query) =>
        Assert.Equal(["session-marker"], Matching(TestLog.Event(uri: uri, query: query, status: 431)));

    [Theory]
    [InlineData(200)]
    [InlineData(400)]
    [InlineData(403)]
    [InlineData(404)]
    [InlineData(413)]
    [InlineData(414)]
    public void Other_answers_are_not_a_refused_session_marker(int status) =>
        Assert.DoesNotContain("session-marker", Matching(TestLog.Event(uri: "/ok.aspx", status: status)));

    /// <summary>A visitor chooses all of these, or the application does.</summary>
    [Fact]
    public void The_number_431_elsewhere_is_not_a_refused_session_marker()
    {
        Assert.Empty(Matching(TestLog.Event(uri: "/431", query: "status=431", agent: "431", referer: "431")));
        Assert.DoesNotContain("session-marker", Matching(TestLog.Event(uri: "/ok.aspx", status: 404, substatus: 431, win32: 431)));
    }

    [Fact]
    public void One_refused_session_marker_is_enough() => Assert.Equal(1, LimitReached(1, i => TestLog.Event(i, uri: "/ok.aspx", status: 431)));

    /// <summary>How often so many requests of one address reach the limit of any rule.</summary>
    private static int LimitReached(int requests, Func<int, IisLogEvent> request)
    {
        var (engine, hits) = (new RuleEngine(Rules), new List<RuleHit>());
        return Enumerable.Range(0, requests).Count(i =>
        {
            var e = request(i);
            engine.Process(e, IpKey.From(e.ClientIp), hits);
            return hits.Any(h => h.Triggered);
        });
    }

    /// <summary>Old links and bookmarks make normal visitors ask for a few of these.</summary>
    [Fact]
    public void A_few_requests_for_PHP_are_not_scanning()
    {
        static Func<int, IisLogEvent> Php(double apart) => i => TestLog.Event(i * apart, uri: i % 2 == 0 ? $"/old{i}.php" : "/wp-content/old", status: 404, referer: "https://shop.example/");
        Assert.Equal(0, LimitReached(4, Php(1)));
        Assert.Equal(1, LimitReached(5, Php(1)));
        Assert.Equal(0, LimitReached(20, Php(160))); // slowly: never 5 within 10 minutes
    }

    /// <summary>An app that tries again by itself, or several customers behind one address, send 30 and more.</summary>
    [Fact]
    public void Many_sign_ins_on_a_web_page_are_not_guessing_yet()
    {
        static Func<int, IisLogEvent> SignIn(double apart) => i => TestLog.Event(i * apart, uri: "/Shop/Login.ashx", method: "POST");
        Assert.Equal(0, LimitReached(99, SignIn(1)));
        Assert.Equal(1, LimitReached(100, SignIn(1)));
        Assert.Equal(0, LimitReached(300, SignIn(7))); // slowly: never 100 within 10 minutes
    }

    [Theory]
    [InlineData("/Shop/Login.ashx", "login-post")]
    [InlineData("/webLogin.aspx", "login-post")]
    [InlineData("/Identity/Account/Login/en", "login-post")]
    [InlineData("/Shop/ForgotPasswordRequest.ashx", "login-reset")]
    [InlineData("/Identity/Account/ForgotPassword/de", "login-reset")]
    public void Common_login_pages_are_known(string uri, string rule)
    {
        Assert.Equal([rule], Matching(TestLog.Event(uri: uri, method: "POST")));
        Assert.Empty(Matching(TestLog.Event(uri: uri)));
    }

    /// <summary>People who edit pages in SharePoint use the same address as the attack.</summary>
    [Theory]
    [InlineData("POST", "DisplayMode=Edit&a=/ToolPane.aspx", "-", true)]
    [InlineData("POST", "DisplayMode=Edit", "https://example.com/_layouts/SignOut.aspx", true)]
    [InlineData("POST", "DisplayMode=Edit", "https://example.com/_layouts/15/ToolPane.aspx", false)]
    [InlineData("GET", "DisplayMode=Edit&a=/ToolPane.aspx", "-", false)]
    public void ToolShell_is_told_from_editing_a_page(string method, string query, string referer, bool found) =>
        Assert.Equal(found, Matching(TestLog.Event(uri: "/_layouts/15/ToolPane.aspx", query: query, method: method, referer: referer)).Contains("toolshell"));

    [Fact]
    public void Windows_sign_in_steps_are_not_failed_logins()
    {
        Assert.Empty(Matching(TestLog.Event(status: 401, substatus: 2, win32: 5)));
        Assert.Empty(Matching(TestLog.Event(status: 401, substatus: 1, win32: 2148074254)));
        Assert.Equal(["login-401"], Matching(TestLog.Event(status: 401, substatus: 1, win32: 1326)));
        Assert.Empty(Matching(TestLog.Event(status: 403, substatus: 14)));
    }
}
