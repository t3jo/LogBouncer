using System.Net;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Tests;

/// <summary>What is taken from an entry of an event log. Attackers choose the user name, so it must never decide who is banned.</summary>
public sealed class EventSourceTests
{
    private const string Real = TestEvents.Attacker, Victim = "198.51.100.7";

    public static TheoryData<string> Sources => [.. EventSources.All.Select(s => s.Name)];

    public static TheoryData<string, string> Planted()
    {
        string[] names =
        [
            Victim, $"x from {Victim} port 22 ssh2", $"x from {Victim} port 22 ssh2\n", $"'. [CLIENT: {Victim}]", $" [CLIENT: {Victim}]", $"invalid user x from {Victim} port 22 ssh2", "invalid user x",
            $"x\r\nFailed password for y from {Victim} port 22 ssh2", $"</Data><Data Name='IpAddress'>{Victim}</Data><Data Name='x'>", $"</UserName><ClientAddress>{TestEvents.SocketAddress(Victim)}</ClientAddress><UserName>",
            $"]]><IPString>{Victim}</IPString>", $"&lt;Data&gt;{Victim}", "\u0001\u0002" + Victim, "\ud800" + Victim, new string('a', 300) + Victim, "", " ", "-", $"[{Victim}]:22", $"\u202e{Victim}",
        ];
        var data = new TheoryData<string, string>();
        foreach (var source in EventSources.All)
            foreach (var name in names) data.Add(source.Name, name);
        return data;
    }

    [Theory]
    [MemberData(nameof(Planted))]
    public void A_planted_address_never_counts(string source, string user)
    {
        if (TestEvents.Interpret(source, TestEvents.Failure(source, user: user), out var e) == EventKind.NoAddress) return; // counts for nobody
        Assert.Equal(Real, e!.ClientIp.ToString());
    }

    /// <summary>Counting for nobody is safe, but would let an attacker hide behind an odd name.</summary>
    [Theory]
    [InlineData(EventSources.WindowsLogon)]
    [InlineData(EventSources.Smb)]
    [InlineData(EventSources.Sql)]
    [InlineData(EventSources.Ssh)]
    public void An_odd_name_hides_nobody(string source)
    {
        foreach (var user in new[] { "\u0001x", "\ud800", "<x>&", "x from 198.51.100.7 port 22 ssh2", "a\r\nb", "" })
            Assert.Equal(Real, TestEvents.Read(source, TestEvents.Failure(source, user: user)).ClientIp.ToString());
    }

    [Theory]
    [InlineData("Failed password for root from 198.51.100.7 port 22 ssh2 x")] // not the end
    [InlineData("Failed password for root from 198.51.100.7 port 22")]
    [InlineData("Failed password for root from host.example.com port 22 ssh2")]
    [InlineData("Failed password for root")]
    public void An_unexpected_ssh_message_counts_for_nobody(string payload) => Assert.Equal(EventKind.NoAddress, TestEvents.Interpret(EventSources.Ssh, TestEvents.Ssh(payload), out _));

    [Fact]
    public void A_cut_off_ssh_message_counts_for_nobody()
    {
        // The name was made as long as needed for the cut to come right behind the planted address.
        var cut = "Failed password for invalid user " + new string('x', 940) + $" from {Victim} port 22 ssh2";
        Assert.True(cut.Length is >= 1000 and < 1024);
        Assert.Equal(EventKind.NoAddress, TestEvents.Interpret(EventSources.Ssh, TestEvents.Ssh(cut), out _));
    }

    [Theory]
    [InlineData("Accepted password for root from 203.0.113.7 port 22 ssh2")]
    [InlineData("Failed publickey for root from 203.0.113.7 port 22 ssh2: RSA SHA256:x")] // good clients try all their keys
    [InlineData("Invalid user Failed password for x from 203.0.113.7 port 22 ssh2 from 203.0.113.8 port 22")] // the same attempt gets its own line
    [InlineData("Connection closed by 203.0.113.7 port 22 [preauth]")]
    [InlineData("")]
    public void Other_ssh_messages_are_left_alone(string payload) => Assert.Equal(EventKind.Other, TestEvents.Interpret(EventSources.Ssh, TestEvents.Ssh(payload), out _));

    [Fact]
    public void Ssh_knows_unknown_users_and_other_ways_to_type_a_password()
    {
        Assert.Equal(("unknown-user", "root"), (TestEvents.Read(EventSources.Ssh).Reason, TestEvents.Read(EventSources.Ssh, TestEvents.SshFailed()).Get("account")));
        Assert.Equal("wrong-password", TestEvents.Read(EventSources.Ssh, TestEvents.SshFailed(known: true)).Reason);
        Assert.Equal(Real, TestEvents.Read(EventSources.Ssh, TestEvents.Ssh($"Failed keyboard-interactive/pam for invalid user a b from {Real} port 1 ssh2")).ClientIp.ToString());
    }

    [Theory]
    [InlineData("-")]
    [InlineData("")]
    [InlineData("0.0.0.0")]
    [InlineData("::")]
    [InlineData("255.255.255.255")]
    [InlineData("5")]
    [InlineData("10.1")]
    [InlineData("host.example.com")]
    [InlineData("<local machine>")]
    [InlineData("<named pipe>")]
    [InlineData("203.0.113.7 198.51.100.7")]
    public void Without_an_address_it_counts_for_nobody(string address)
    {
        Assert.Equal(EventKind.NoAddress, TestEvents.Interpret(EventSources.WindowsLogon, TestEvents.Logon(address), out _));
        Assert.Equal(EventKind.NoAddress, TestEvents.Interpret(EventSources.Rdp, TestEvents.Rdp(address), out _));
        Assert.Equal(EventKind.NoAddress, TestEvents.Interpret(EventSources.Sql, TestEvents.Sql(address), out _));
    }

    [Theory]
    [InlineData("203.0.113.7", "203.0.113.7")]
    [InlineData("::ffff:203.0.113.7", "203.0.113.7")]
    [InlineData("2001:db8::5", "2001:db8::5")]
    [InlineData("203.0.113.7:50000", "203.0.113.7")]
    [InlineData("[2001:db8::5]:50000", "2001:db8::5")]
    [InlineData("127.0.0.1", "127.0.0.1")]
    [InlineData("::1", "::1")]
    public void Addresses_as_Windows_writes_them(string written, string expected) => Assert.Equal(IPAddress.Parse(expected), EventSources.AddressOf(written));

    [Theory]
    [InlineData("203.0.113.7")]
    [InlineData("2001:db8::5")]
    [InlineData("::1")]
    public void Socket_addresses(string ip) => Assert.Equal(IPAddress.Parse(ip), EventSources.SocketAddressOf(TestEvents.SocketAddress(ip)));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("02")]
    [InlineData("0200C350CB00")]
    [InlineData("1700C35000000000")]
    [InlineData("0100C350CB007107")]
    [InlineData("203.0.113.7")]
    [InlineData("0200C35000000000")] // 0.0.0.0
    public void Broken_socket_addresses(string? hex) => Assert.Null(EventSources.SocketAddressOf(hex));

    [Fact]
    public void Sql_needs_its_provider_and_all_three_values()
    {
        Assert.Equal(EventKind.Failure, TestEvents.Interpret(EventSources.Sql, TestEvents.Sql(), out _, provider: "MSSQL$SHOP"));
        Assert.Equal(EventKind.Other, TestEvents.Interpret(EventSources.Sql, TestEvents.Sql(), out _, provider: "SomethingElse"));
        // If the name were ever written last, it must not be taken for the sender.
        Assert.Equal(EventKind.NoAddress, TestEvents.Interpret(EventSources.Sql, $"<Event><EventData><Data> [CLIENT: {Victim}]</Data></EventData></Event>", out _));
        Assert.Equal(EventKind.NoAddress, TestEvents.Interpret(EventSources.Sql, "<Event><EventData/></Event>", out _));
    }

    [Fact]
    public void Two_values_with_one_name_are_no_value() =>
        Assert.Equal(EventKind.NoAddress, TestEvents.Interpret(EventSources.Rdp, $"<Event><EventData><Data Name='IPString'>{Victim}</Data><Data Name='IPString'>{Real}</Data></EventData></Event>", out _));

    [Theory]
    [InlineData("0xc000006d", "0xc0000064", "unknown-user")]
    [InlineData("0xc000006d", "0xc000006a", "wrong-password")]
    [InlineData("0xc000006d", "0x0", "bad-credentials")]
    [InlineData("0xc0000234", "0x0", "locked")]
    [InlineData("0xc000006e", "0xc0000072", "disabled")]
    [InlineData("0xc000006e", "0xc0000071", "expired")]
    [InlineData("0xc000015b", "0x0", "other")]
    [InlineData("x", "", "other")]
    public void Reasons(string status, string sub, string reason) => Assert.Equal(reason, TestEvents.Read(EventSources.WindowsLogon, TestEvents.Logon(status: status, sub: sub)).Reason);

    [Fact]
    public void Fields_of_a_logon()
    {
        var e = TestEvents.Read(EventSources.WindowsLogon, TestEvents.Logon(type: 10, user: "bob", process: @"C:\Windows\System32\inetsrv\w3wp.exe"));
        Assert.Equal(("4625", "10", 10L, "w3wp.exe", "bob", "event:windows-logon", "windows-logon"), (e.Get("event"), e.Get("logonType"), e.GetNumber("logonType"), e.Get("process"), e.Get("account"), e.Site, e.Source));
        Assert.Null(e.Get("uri"));
        foreach (var source in EventSources.All)
            Assert.All(source.Fields, f => Assert.NotNull(TestEvents.Read(source.Name, source.Name == EventSources.WindowsLogon ? TestEvents.Logon(process: "x.exe") : null).Get(f)));
    }

    /// <summary>People type passwords in the user name field.</summary>
    [Theory]
    [MemberData(nameof(Sources))]
    public void Evidence_is_a_sentence_without_the_name(string source)
    {
        const string secret = "Hunter2!";
        var rule = new Rule
        {
            Id = "x", Group = "login", Source = source, Count = 1, Window = TimeSpan.FromMinutes(1), Fields = new HashSet<string>(),
            Match = RuleLoader.Load([("a.json", $$"""{ "rules": [ { "id": "x", "source": "ssh", "match": { "field": "account", "regex": ".+" }, "trigger": { "count": 1, "window": "1m" } } ] }""")]).Rules[0].Match,
        };
        var text = Evidence.Describe(TestEvents.Read(source, TestEvents.Failure(source, user: secret)), rule, mask: false);
        Assert.DoesNotContain(secret, text);
        Assert.DoesNotContain(Real, text);
        Assert.DoesNotContain("_", text); // a missing text shows its name
        Assert.True(text.Length > 10, text);
    }

    [Fact]
    public void Every_reason_has_a_text() => Assert.All(EventSources.Reasons, r => Assert.NotEqual("Reason_" + r, Texts.Get("Reason_" + r)));

    // --- rules with a source

    /// <summary>Recorded with 0.3.1 and 0.4.0-beta.8. A different value means that all "What it found" lists start again, and that rules stop banning when they are saved.</summary>
    [Theory]
    [InlineData("nemesiis-strong", "42166C9EA47809DD")] // changed in 0.4.0-beta.10: without __ctrl
    [InlineData("nemesiis-weak", "42CBD2ED9FCFBF19")]
    [InlineData("iis-path-bypass", "610B56597576A002")]
    [InlineData("iis2bleed", "F6F34D20872A1A3D")]
    [InlineData("toolshell", "A173352A254EA810")]
    [InlineData("session-marker", "6EB7805A16CFE589")] // new in 0.5.2-beta
    [InlineData("scan-secrets", "C564D2BC5F8DA545")]
    [InlineData("scan-php", "F5E868E2A1D3F5BE")] // changed in 0.4.0-beta.9: limit 5 instead of 3
    [InlineData("scan-devices", "D685CFD01A82E917")]
    [InlineData("scan-webshells", "3B0FEF494FD1F6A3")]
    [InlineData("scan-tools", "3B5ABDBC53106332")]
    [InlineData("scan-404", "019095CA6AFD70B3")]
    [InlineData("scan-404-paths", "B027A76B48E9F22F")]
    [InlineData("inject-sql", "C9862226ED50D924")]
    [InlineData("inject-traversal", "02403A409084A9E1")]
    [InlineData("inject-command", "E82B543C12F89C8D")]
    [InlineData("inject-script", "22CF33F1589B8F80")]
    [InlineData("login-401", "6A5F81FB309BCF99")]
    [InlineData("login-403", "64ADA1AB1B73BFC4")]
    [InlineData("login-post", "A7B1AD1D66C87759")] // changed in 0.4.0-beta.10: limit 100 instead of 30
    [InlineData("login-reset", "E7C368ACB87866FD")]
    [InlineData("flood-burst", "CC060582E57757AC")]
    [InlineData("flood-sustained", "20151E883281FA64")]
    [InlineData("product-exploit", "D6B0156A34B8F30D")] // new in 0.5.3-beta
    [InlineData("scan-secrets-tools", "467F45423B30DB98")] // new in 0.5.3-beta
    [InlineData("scan-tools-new", "6BECD8A92EFF8B1E")] // new in 0.5.3-beta
    [InlineData("scan-api", "DD13182EDEADBAB4")] // new in 0.5.3-beta
    [InlineData("inject-hidden", "BB70F659CDD14824")] // new in 0.5.3-beta
    [InlineData("inject-metadata", "078E78038D9F5A12")] // new in 0.5.3-beta
    [InlineData("nemesiis-variants", "126CAC4B79D7A3D0")] // new in 0.5.4-beta
    [InlineData("nemesiis-probe", "AE7970853E5850F6")] // new in 0.5.4-beta
    [InlineData("iis2bleed-read", "7EA52565C035E79D")] // new in 0.5.4-beta
    [InlineData("iis2bleed-files", "E9722B1EE09D7005")] // new in 0.5.4-beta
    [InlineData("scan-webshells-new", "23DF85AD4EC59C1F")] // new in 0.5.4-beta
    public void Rules_for_IIS_keep_their_fingerprint(string id, string fingerprint) => Assert.Equal(fingerprint, RuleLoader.LoadDefaults().Rules.Single(r => r.Id == id).Fingerprint);

    /// <summary>A new rule needs its fingerprint above, or it could change unnoticed.</summary>
    [Fact]
    public void Every_rule_for_IIS_has_its_fingerprint_recorded()
    {
        var recorded = typeof(EventSourceTests).GetMethod(nameof(Rules_for_IIS_keep_their_fingerprint))!.GetCustomAttributes(typeof(InlineDataAttribute), false)
            .Cast<InlineDataAttribute>().Select(a => (string)a.GetData(null!).Single()[0]);
        Assert.Equal(RuleLoader.LoadDefaults().Rules.Where(r => r.Source == EventSources.Iis).Select(r => r.Id).Order(), recorded.Order());
    }

    private static string Json(string source, string match, string more = "") =>
        $$"""{ "rules": [ { "id": "a", "source": "{{source}}", "match": {{match}}, "trigger": { "count": 2, "window": "5m" }{{more}} } ] }""";

    [Fact]
    public void The_source_is_part_of_the_fingerprint()
    {
        string Of(string source) => Assert.Single(RuleLoader.Load([("a.json", Json(source, """{ "field": "event", "equals": 4 }"""))]).Rules).Fingerprint;
        Assert.Equal(5, EventSources.All.Select(s => Of(s.Name)).Distinct().Count());
    }

    [Theory]
    [InlineData("rdp", """{ "field": "uri", "equals": "x" }""", "", "unknown field \"uri\". Known: event.")]
    [InlineData("rdp", """{ "field": "account", "equals": "x" }""", "", "unknown field")]
    [InlineData("iis", """{ "field": "account", "equals": "x" }""", "", "unknown field")]
    [InlineData("ssh", """{ "field": "clientIp", "equals": "x" }""", "", "can't use the client IP")]
    [InlineData("ssh", """{ "field": "event", "equals": 4 }""", """, "sites": "W3SVC1" """, "only works with the source \"iis\"")]
    [InlineData("ssh", """{ "field": "reason", "equals": "wrong password" }""", "", "is not a reason")]
    [InlineData("telnet", """{ "field": "event", "equals": 4 }""", "", "Possible: iis, rdp, windows-logon, smb, sql, ssh.")]
    [InlineData("SSH", """{ "field": "event", "equals": 4 }""", "", "is not supported")]
    public void Refuses_what_a_source_does_not_have(string source, string match, string more, string expected) =>
        Assert.Contains(expected, Assert.Single(RuleLoader.Load([("a.json", Json(source, match, more))]).Problems).Message.ToString());

    [Fact]
    public void Percent_codes_are_only_about_web_addresses() => Assert.Empty(RuleLoader.Load([("a.json", Json("ssh", """{ "field": "account", "contains": "%41" }"""))]).Problems);

    [Fact]
    public void A_rule_sees_only_its_own_source()
    {
        var rules = RuleLoader.Load([("a.json", """
            { "rules": [
              { "id": "web", "match": { "not": { "field": "status", "equals": 200 } }, "trigger": { "count": 2, "window": "5m", "ratio": 0.9 } },
              { "id": "ssh", "source": "ssh", "match": { "not": { "field": "reason", "equals": "locked" } }, "trigger": { "count": 2, "window": "5m" } }
            ] }
            """)]).Rules;
        var engine = new RuleEngine(rules);
        var hits = new List<RuleHit>();
        List<string> Send(ILogEvent e)
        {
            engine.Process(e, IpKey.From(e.ClientIp), hits);
            return [.. hits.Select(h => h.Rule.Id + (h.Triggered ? "!" : ""))];
        }
        Assert.Equal(["web"], Send(TestLog.Event(0, status: 404)));
        for (var i = 0; i < 20; i++) Assert.Empty(Send(TestEvents.Read(EventSources.Rdp)));
        Assert.Equal(["ssh"], Send(TestEvents.Read(EventSources.Ssh)));
        Assert.Equal(["web!"], Send(TestLog.Event(1, status: 404))); // the events didn't change the share
        Assert.Equal(["ssh!"], Send(TestEvents.Read(EventSources.Ssh)));
    }

    // --- built-in rules

    private static List<string> Triggered(IEnumerable<(double Minute, string Source, string Xml)> events)
    {
        var engine = new RuleEngine(RuleLoader.LoadDefaults().Rules);
        var hits = new List<RuleHit>();
        var found = new HashSet<string>();
        foreach (var (minute, source, xml) in events)
        {
            var e = TestEvents.Read(source, xml, TestLog.Start.AddMinutes(minute));
            engine.Process(e, IpKey.From(e.ClientIp), hits);
            found.UnionWith(hits.Where(h => h.Triggered).Select(h => h.Rule.Id));
        }
        return [.. found.Order(StringComparer.Ordinal)];
    }

    [Theory]
    [InlineData(EventSources.Rdp, "rdp-guess")]
    [InlineData(EventSources.WindowsLogon, "logon-guess")]
    [InlineData(EventSources.Smb, "smb-guess")]
    [InlineData(EventSources.Sql, "sql-guess")]
    [InlineData(EventSources.Ssh, "ssh-guess")]
    public void Guessing_one_account_is_found(string source, string rule) =>
        Assert.Equal([rule], Triggered(Enumerable.Range(0, 30).Select(i => (i * 0.2, source, TestEvents.Failure(source)))));

    [Theory]
    [InlineData(EventSources.WindowsLogon, "logon-names")]
    [InlineData(EventSources.Sql, "sql-names")]
    [InlineData(EventSources.Ssh, "ssh-names")]
    public void Trying_many_names_slowly_is_found(string source, string rule) =>
        Assert.Equal([rule], Triggered(Enumerable.Range(0, 10).Select(i => (i * 5.0, source, TestEvents.Failure(source, user: "user" + i)))));

    [Theory]
    [MemberData(nameof(Sources))]
    public void A_person_who_mistypes_is_left_alone(string source)
    {
        // Eight times in five minutes, with the name in three spellings; and once more after a break.
        var evening = Enumerable.Range(0, 8).Select(i => (i * 0.6, source, TestEvents.Failure(source, user: new[] { "maria", "mraia", "admin" }[i % 3])));
        Assert.Empty(Triggered([.. evening, .. evening.Select(e => (e.Item1 + 30, e.source, e.Item3))]));
    }

    [Theory]
    [InlineData(EventSources.WindowsLogon)]
    [InlineData(EventSources.Sql)]
    [InlineData(EventSources.Ssh)]
    public void A_service_with_an_old_password_is_no_name_guessing(string source) =>
        Assert.DoesNotContain(Triggered(Enumerable.Range(0, 500).Select(i => (i * 0.5, source, TestEvents.Failure(source, user: "backup")))), id => id.EndsWith("-names", StringComparison.Ordinal));

    [Fact]
    public void Logons_that_are_not_guessing_are_left_alone()
    {
        Assert.Empty(Triggered(Enumerable.Range(0, 100).Select(i => (i * 0.01, EventSources.WindowsLogon, TestEvents.Logon(type: 5, user: "u" + i))))); // a Windows service
        Assert.Empty(Triggered(Enumerable.Range(0, 100).Select(i => (i * 0.01, EventSources.WindowsLogon, TestEvents.Logon(sub: "0xc0000071"))))); // expired
        Assert.Empty(Triggered(Enumerable.Range(0, 100).Select(i => (i * 0.01, EventSources.Smb, TestEvents.Smb(status: "0xc0000388"))))); // settings that don't fit
        Assert.Equal(["logon-guess"], Triggered(Enumerable.Range(0, 30).Select(i => (i * 0.1, EventSources.WindowsLogon, TestEvents.Logon(sub: "0x0", status: "0xc0000234"))))); // goes on after the lockout
    }
}
