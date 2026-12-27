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
    [InlineData("/p.aspx", "q=%3Cimg+src=x+onerror=alert(1)%3E", "inject-script")]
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
    [InlineData("/api/v1/sessions", "$filter=StoreId+eq+'0001'+and+Created+gt+datetime'2026-12-09'")]
    public void Leaves_normal_requests_alone(string uri, string query) => Assert.Empty(Matching(TestLog.Event(uri: uri, query: query)));

    [Theory]
    [InlineData("/.well-known/passkey-endpoints")]
    [InlineData("/apple-touch-icon-120x120.png")]
    [InlineData("/favicon.ico")]
    [InlineData("/img/product_7.png")]
    public void Missing_files_that_browsers_ask_for_are_not_scanning(string uri) => Assert.Empty(Matching(TestLog.Event(uri: uri, status: 404)));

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
