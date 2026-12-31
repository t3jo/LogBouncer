using LogBouncer.Core.Control;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;
using LogBouncer.Core.Storage;
using LogBouncer.Core.Watching;

namespace LogBouncer.Core.Tests;

public sealed class WatcherTests
{
    private const string Enforce = """{ "enforce": [ "nemesiis-strong" ] }""";
    private const string Attacker = "203.0.113.7";

    private static string Attack(double seconds = 0, string ip = Attacker) => TestLog.Line(seconds, ip: ip, uri: "/.../.../.../x.aspx", status: 404);

    /// <summary>One request each from many IPs that a scanner rule bans.</summary>
    private static IEnumerable<string> Scanners(int count, string net = "198.51.100") => Enumerable.Range(1, count).Select(i => TestLog.Line(1, ip: $"{net}.{i}", uri: "/x", agent: "sqlmap/1.8"));

    [Fact]
    public void An_observing_rule_records_and_blocks_nobody()
    {
        using var h = new WatcherHarness();
        h.Append(Attack());
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Assert.Empty(h.Bans());
        var ban = Assert.Single(h.Bans(observed: true));
        Assert.Equal((Attacker, "nemesiis-strong", TestLog.Start, TestLog.Start.AddHours(24)), (ban.Ip, ban.Rule, ban.FromUtc, ban.UntilUtc));
        Assert.Contains("/.../.../.../x.aspx -> 404", ban.Evidence);
    }

    [Fact]
    public void An_enforced_rule_bans_from_now_and_the_ban_ends()
    {
        using var h = new WatcherHarness(Enforce);
        h.Append(Attack());
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
        Assert.Equal("LogBouncer ban 001", Assert.Single(h.Firewall.Rules).Key);
        Assert.Equal(h.Time.GetUtcNow().UtcDateTime.AddHours(24), Assert.Single(h.Bans()).UntilUtc);
        h.Run(TimeSpan.FromHours(23.9));
        Assert.Single(h.Firewall.Rules);
        h.Run(TimeSpan.FromHours(0.2));
        Assert.Empty(h.Firewall.Rules); // the empty rule is removed: without addresses it would block everyone
        Assert.Empty(h.Bans());
    }

    [Fact]
    public void Bans_and_the_ladder_survive_a_restart()
    {
        using var h = new WatcherHarness(Enforce);
        h.Append(Attack());
        h.Run();
        h.Restart();
        h.Firewall.Rules.Clear(); // someone reset the firewall meanwhile
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
        h.Run(TimeSpan.FromHours(25));
        h.Restart();
        h.AppendTo("W3SVC1", "u_ex261210.log", Attack(25.02 * 3600));
        h.Run();
        var second = h.Bans()[0];
        Assert.Equal(TimeSpan.FromDays(7), second.UntilUtc - second.FromUtc);
    }

    [Fact]
    public void Observed_bans_dont_lengthen_the_first_real_one()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "scan-php" ] }""");
        h.Append(Attack());
        h.Append([.. Enumerable.Range(1, 5).Select(i => TestLog.Line(i, uri: $"/{i}.php"))]);
        h.Run();
        var ban = Assert.Single(h.Bans());
        Assert.Equal(TimeSpan.FromHours(1), ban.UntilUtc - ban.FromUtc);
    }

    [Theory]
    [InlineData("10.0.0.5", Skip.OwnAddress)]
    [InlineData("192.168.1.9", Skip.NeverBan)]
    [InlineData("198.51.100.77", Skip.NeverBan)]
    [InlineData("198.51.100.99", Skip.ActiveAdmin)]
    [InlineData("198.51.100.53", Skip.NeverBan)] // DNS server
    public void Protected_addresses_are_never_banned(string ip, Skip reason)
    {
        using var h = new WatcherHarness("""{ "enforce": [ "nemesiis-strong" ], "neverBan": [ "198.51.100.64/27" ] }""");
        h.Machine.Admins = ["198.51.100.99"];
        h.Machine.Infrastructure = ["198.51.100.53"];
        h.Append(Attack(ip: ip), Attack(1, ip));
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        var skipped = Assert.Single(h.Status().Skipped);
        Assert.Equal((ip, reason, 2L), (skipped.Ip, skipped.Reason, skipped.Count));
    }

    [Fact]
    public void An_address_the_server_answers_on_is_its_own()
    {
        using var h = new WatcherHarness(Enforce);
        h.Append(TestLog.Line(0).Replace(" 10.0.0.5 ", " 198.51.100.80 "), Attack(1, "198.51.100.80"));
        h.Run();
        Assert.Empty(h.Firewall.Rules);
    }

    [Fact]
    public void IPv6_is_banned_per_64_and_a_protected_neighbour_prevents_it()
    {
        using var h = new WatcherHarness(Enforce);
        h.Machine.Own.Add("2001:db8:0:2::1");
        h.Append(Attack(0, "2001:db8:0:1::7"), Attack(1, "2001:db8:0:2::7"));
        h.Run();
        Assert.Equal(["2001:db8:0:1::/64"], h.Firewall.Blocked);
    }

    [Fact]
    public void Nothing_is_banned_while_a_safeguard_cant_be_checked()
    {
        using var h = new WatcherHarness(Enforce);
        h.Machine.AdminsFail = true;
        h.Append(Attack());
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Assert.Equal(1, h.Status().WaitingBans);
        Assert.Contains(h.Status().Problems, p => p.ToString().Contains("no admins"));
        h.Machine.AdminsFail = false;
        h.Run(TimeSpan.FromMinutes(1));
        Assert.Equal([Attacker], h.Firewall.Blocked);

        h.Machine.AddressesFail = true;
        h.Run(TimeSpan.FromMinutes(2));
        h.Append(Attack(120, "203.0.113.8"));
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
        Assert.Contains(h.Status().Problems, p => p.ToString().Contains("no addresses"));
    }

    [Fact]
    public void Requests_older_than_an_hour_ban_nobody()
    {
        using var h = new WatcherHarness(Enforce);
        h.Append(Attack());
        h.Run(TimeSpan.FromHours(2));
        Assert.Empty(h.Firewall.Rules);
        Assert.Equal(Skip.TooOld, Assert.Single(h.Status().Skipped).Reason);
    }

    [Fact]
    public void Pause_stops_new_bans_and_survives_a_restart()
    {
        using var h = new WatcherHarness(Enforce);
        h.Append(Attack());
        h.Run();
        h.Ask(ControlCommand.Pause);
        h.Restart();
        h.Append(Attack(1, "203.0.113.8"));
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
        Assert.NotNull(h.Status().PausedSinceUtc);
        h.Ask(ControlCommand.Resume);
        h.Append(Attack(2, "203.0.113.9"));
        h.Run();
        Assert.Equal([Attacker, "203.0.113.9"], h.Firewall.Blocked);
    }

    [Fact]
    public void The_brake_stops_a_mass_ban_but_not_exploit_rules()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "scan-tools", "nemesiis-strong" ], "brake": { "bans": 5, "exploitBans": 7, "minutes": 10 } }""");
        h.Append(Scanners(20));
        h.Run();
        Assert.Equal(5, h.Firewall.Blocked.Count());
        Assert.Equal("KeepExploits", h.Status().Brake);
        h.Append(Enumerable.Range(1, 9).Select(i => Attack(2, $"203.0.113.{i}")));
        h.Run();
        Assert.Equal(7, h.Firewall.Blocked.Count());
        Assert.Equal("Full", h.Status().Brake);

        // It stays on, also after a restart, until someone looked at it.
        h.Restart();
        h.Run(TimeSpan.FromMinutes(20));
        h.Append(Scanners(3, "192.0.2"));
        h.Run();
        Assert.Equal(7, h.Firewall.Blocked.Count());
        h.Ask(ControlCommand.Resume);
        h.Append(TestLog.Line(1300, ip: "192.0.2.50", uri: "/x", agent: "sqlmap/1.8"));
        h.Run();
        Assert.Equal(8, h.Firewall.Blocked.Count());
        Assert.Equal("Off", h.Status().Brake);
    }

    [Fact]
    public void Unban_resets_counters_and_ignores_older_requests()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "scan-php" ] }""");
        h.Append([.. Enumerable.Range(1, 5).Select(i => TestLog.Line(i, uri: $"/{i}.php"))]);
        h.Run();
        Assert.Single(h.Firewall.Rules);
        Assert.Contains("no longer banned", h.Ask(ControlCommand.Unban, Attacker).Message!.ToString());
        Assert.Empty(h.Firewall.Rules);
        h.Append(TestLog.Line(6, uri: "/late.php")); // sent before the unban, logged after it
        h.Restart(); // the counters fill again from the log, without the old requests
        h.Run();
        var now = (h.Time.GetUtcNow().UtcDateTime - TestLog.Start).TotalSeconds;
        h.Append([.. Enumerable.Range(1, 4).Select(i => TestLog.Line(now + i, uri: $"/new{i}.php"))]);
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        h.Append(TestLog.Line(now + 5, uri: "/new5.php"));
        h.Run();
        Assert.Equal(TimeSpan.FromHours(1), h.Bans()[0].UntilUtc - h.Bans()[0].FromUtc); // from the bottom of the ladder
    }

    [Fact]
    public void Unban_answers_wrong_input_and_ips_that_arent_banned()
    {
        using var h = new WatcherHarness();
        Assert.NotNull(h.Ask(ControlCommand.Unban, "nonsense").Error);
        Assert.Contains("was not banned", h.Ask(ControlCommand.Unban, "203.0.113.200").Message!.ToString());
        Assert.NotNull(h.Watcher.Answer(new ControlRequest { Version = 99 }).Error);
    }

    [Fact]
    public void The_emergency_marker_lifts_everything_and_pauses()
    {
        using var h = new WatcherHarness(Enforce);
        h.Append(Attack());
        h.Run();
        h.Restart();
        h.Firewall.Rules.Clear(); // the script removed them while the service was off
        var marker = Path.Combine(h.Data, Watcher.EmergencyMarker);
        File.WriteAllText(marker, "");
        h.Append(Attack(1, "203.0.113.8"));
        h.Run();
        Assert.Empty(h.Firewall.Writes.Skip(1));
        Assert.Empty(h.Firewall.Rules);
        Assert.False(File.Exists(marker));
        Assert.Contains("Remove-AllBans", h.Status().PauseReason!.ToString());
    }

    [Fact]
    public void Settings_are_picked_up_and_lift_bans()
    {
        using var h = new WatcherHarness();
        h.Append(Attack());
        h.Run();
        h.Settings(Enforce);
        h.Append(Attack(1), Attack(2, "203.0.113.8"));
        h.Run();
        Assert.Equal([Attacker, "203.0.113.8"], h.Firewall.Blocked);
        h.Settings("""{ "enforce": [ "nemesiis-strong" ], "neverBan": [ "203.0.113.7" ] }""");
        h.Run();
        Assert.Equal(["203.0.113.8"], h.Firewall.Blocked);
    }

    [Theory]
    [InlineData("""{ "neverBan": [ "198.51.100" ] }""")]
    [InlineData("""{ "neverBan": [ "203.0.113.256" ] }""")]
    [InlineData("""{ "neverBan": [ "office" ] }""")]
    [InlineData("""{ "neverBan": [ "*.example.com" ] }""")]
    [InlineData("""{ "neverBan": [ "https://office.example.com" ] }""")]
    [InlineData("""{ "neverban": [] }""")]
    [InlineData("""{ "brake": { "bans": 0 } }""")]
    [InlineData("""{ "logFolders": [ "logs" ] }""")]
    [InlineData("""{ "neverBan": [ """)]
    [InlineData(null)] // the file is gone
    public void Settings_with_errors_are_refused_also_after_a_restart(string? bad)
    {
        using var h = new WatcherHarness("""{ "enforce": [ "nemesiis-strong" ], "neverBan": [ "203.0.113.7" ] }""");
        h.Run();
        if (bad is null) File.Delete(Path.Combine(h.Data, SettingsSource.FileName));
        else h.Settings(bad);
        h.Append(Attack(), Attack(1, "203.0.113.8"));
        h.Run();
        Assert.Equal(["203.0.113.8"], h.Firewall.Blocked);
        h.Restart();
        h.Append(Attack(2), Attack(3, "203.0.113.9"));
        h.Run();
        Assert.Equal(["203.0.113.8", "203.0.113.9"], h.Firewall.Blocked);
        Assert.Contains(h.Status().Problems, p => p.ToString().Contains("last good settings"));
    }

    [Fact]
    public void Bad_settings_on_the_first_start_enforce_nothing()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "nemesiis-strong" ], "neverBan": [ "oops" ] }""");
        h.Append(Attack());
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Assert.Single(h.Bans(observed: true));
    }

    [Fact]
    public void Own_rules_add_to_the_built_in_ones_and_replace_them()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "my-rule", "gone" ] }""");
        Directory.CreateDirectory(Path.Combine(h.Data, "rules"));
        File.WriteAllText(Path.Combine(h.Data, "rules", "mine.json"), """
            { "version": 1, "rules": [
              { "id": "my-rule", "match": { "field": "uri", "equals": "/trap" }, "trigger": { "count": 1, "window": "5m" } },
              { "id": "nemesiis-strong", "enabled": false, "match": { "field": "uri", "equals": "/x" }, "trigger": { "count": 1, "window": "5m" } } ] }
            """);
        h.Append(TestLog.Line(0, ip: "203.0.113.8", uri: "/trap"), Attack());
        h.Run();
        Assert.Equal(["203.0.113.8"], h.Firewall.Blocked);
        Assert.DoesNotContain(h.Bans(observed: true), b => b.Rule == "nemesiis-strong");
        Assert.Contains(h.Status().Problems, p => p.ToString().Contains("\"gone\""));
    }

    [Fact]
    public void An_ip_planted_in_a_request_is_never_banned()
    {
        using var h = new WatcherHarness(Enforce);
        h.Append(TestLog.Line(1, uri: "/198.51.100.1/.../.../.../x.aspx", query: "ip=198.51.100.2", user: "198.51.100.3", referer: "http://198.51.100.4/", agent: "198.51.100.5+Chrome/143.0.0.0"));
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
    }

    [Fact]
    public void Evidence_holds_no_query_values()
    {
        using var h = new WatcherHarness();
        h.Append(TestLog.Line(uri: "/pay.aspx", query: "token=SECRET1&x=WinSxS&SECRET2"));
        h.Run();
        var bans = new BanList(1, h.Bans(observed: true));
        Assert.Contains("token=*", bans.Bans[0].Evidence);
        Assert.DoesNotContain("SECRET", bans.ToJson());
        Assert.DoesNotContain("203.0.113", bans.Masked().ToJson());
        h.Restart();
        foreach (var file in Directory.GetFiles(h.Data)) Assert.DoesNotContain("SECRET", System.Text.Encoding.Latin1.GetString(File.ReadAllBytes(file)));
    }

    [Fact]
    public void Requests_from_a_banned_ip_raise_a_warning()
    {
        using var h = new WatcherHarness(Enforce);
        h.Append(Attack());
        h.Run();
        h.Append(TestLog.Line(80), TestLog.Line(81), TestLog.Line(82)); // just before the firewall took over
        h.Run();
        Assert.DoesNotContain(h.Status().Problems, p => p.ToString().Contains("still get requests"));
        h.Run(TimeSpan.FromMinutes(10));
        h.Append(TestLog.Line(400), TestLog.Line(401), TestLog.Line(402));
        h.Run();
        Assert.Contains(h.Status().Problems, p => p.ToString().Contains("still get requests"));
    }

    [Fact]
    public void A_firewall_failure_is_shown_and_repaired()
    {
        using var h = new WatcherHarness(Enforce);
        h.Firewall.Fails = "access denied";
        h.Firewall.State = [ServiceMessage.Plain("The firewall is off for the profile Public.")];
        h.Append(Attack());
        h.Run();
        Assert.Contains(h.Status().Problems, p => p.ToString().Contains("access denied"));
        Assert.Contains(h.Status().Problems, p => p.ToString().Contains("off for the profile"));
        h.Firewall.Fails = null;
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
    }

    private const string Named = """{ "enforce": [ "nemesiis-strong" ], "neverBan": [ "office.example.com" ] }""";

    [Fact]
    public async Task A_dns_name_protects_the_addresses_behind_it()
    {
        using var h = new WatcherHarness(Named);
        h.Names.Dns["office.example.com"] = [Attacker, "2001:db8:0:1::5"];
        h.Append(Attack(), Attack(1, "2001:db8:0:1::7"), Attack(2, "203.0.113.8"));
        h.Run();
        Assert.Empty(h.Firewall.Rules); // nobody is banned before the first answer
        await h.Watcher.NamesLookup;
        h.Run();
        Assert.Equal(["203.0.113.8"], h.Firewall.Blocked);
        Assert.Equal([Attacker, "2001:db8:0:1::5"], Assert.Single(h.Status().ProtectedNames).Addresses);
        Assert.DoesNotContain(h.Status().Problems, p => p.ToString().Contains("office"));

        // The address changes: the new one is released, the old one isn't special any more.
        h.Names.Dns["office.example.com"] = ["203.0.113.8"];
        h.Run(TimeSpan.FromMinutes(6));
        await h.Watcher.NamesLookup;
        h.Append(Attack(400));
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
    }

    private static readonly ControlRequest LookUp = new() { Command = ControlCommand.LookUpNames };

    [Fact]
    public async Task A_name_that_moved_is_found_at_once_when_somebody_asks()
    {
        using var h = new WatcherHarness(Named);
        h.Names.Dns["office.example.com"] = ["203.0.113.8"];
        h.Names.Cache["office.example.com"] = [Attacker];
        h.Run();
        await h.Watcher.NamesLookup;
        h.Append(Attack());
        h.Run(TimeSpan.FromMinutes(6)); // looking up again isn't enough while Windows remembers the old address
        await h.Watcher.NamesLookup;
        h.Run();
        Assert.Equal([Attacker], Assert.Single(h.Status().ProtectedNames).Addresses);
        Assert.Empty(h.Firewall.Rules);

        Assert.Equal("Done_LookingUp", h.Watcher.Answer(LookUp).Message!.Code);
        await h.Watcher.NamesLookup;
        h.Append(Attack(400), Attack(401, "203.0.113.8"));
        h.Run();
        Assert.Equal(["203.0.113.8"], Assert.Single(h.Status().ProtectedNames).Addresses);
        Assert.Equal([Attacker], h.Firewall.Blocked);
    }

    [Fact]
    public async Task Asking_during_a_lookup_starts_another_one_after_it()
    {
        using var h = new WatcherHarness(Named);
        h.Names.Dns["office.example.com"] = ["203.0.113.8"];
        h.Names.Cache["office.example.com"] = [Attacker];
        h.Names.Blocks = new TaskCompletionSource();
        h.Run();
        h.Watcher.Answer(LookUp);
        h.Names.Blocks.SetResult();
        await h.Watcher.NamesLookup; // may have the old address
        h.Run();
        await h.Watcher.NamesLookup;
        h.Run();
        Assert.Equal(["203.0.113.8"], Assert.Single(h.Status().ProtectedNames).Addresses);
    }

    [Fact]
    public async Task A_dns_cache_that_cant_be_cleared_is_said_and_the_names_are_looked_up()
    {
        using var h = new WatcherHarness(Named);
        h.Names.Dns["office.example.com"] = [Attacker];
        h.Names.ForgetFails = new InvalidOperationException("no");
        h.Run();
        await h.Watcher.NamesLookup;
        h.Run();
        h.Names.Dns["office.example.com"] = ["203.0.113.8"];
        h.Watcher.Answer(LookUp);
        await h.Watcher.NamesLookup;
        h.Run();
        Assert.Equal(["203.0.113.8"], Assert.Single(h.Status().ProtectedNames).Addresses);
        Assert.Contains(h.Status().Problems, p => p.Code == "Problem_DnsCache");
        h.Names.ForgetFails = null;
        h.Watcher.Answer(LookUp);
        await h.Watcher.NamesLookup;
        h.Run();
        Assert.DoesNotContain(h.Status().Problems, p => p.Code == "Problem_DnsCache");
    }

    [Fact]
    public void Without_names_there_is_nothing_to_look_up()
    {
        using var h = new WatcherHarness();
        h.Run();
        Assert.Equal("Done_NothingChanged", h.Watcher.Answer(LookUp).Message!.Code);
    }

    [Fact]
    public async Task Last_known_addresses_stay_when_dns_fails_also_after_a_restart()
    {
        using var h = new WatcherHarness(Named);
        h.Names.Dns["office.example.com"] = [Attacker];
        h.Run();
        await h.Watcher.NamesLookup;
        h.Run();
        h.Names.Dns.Clear();
        h.Restart();
        h.Append(Attack(70));
        h.Run();
        await h.Watcher.NamesLookup;
        h.Append(Attack(80));
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Assert.Contains(h.Status().Problems, p => p.ToString().Contains("last known addresses"));
    }

    [Fact]
    public async Task A_name_that_doesnt_exist_warns_and_the_rest_works()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "nemesiis-strong" ], "neverBan": [ "typo.example.com", "203.0.113.9" ] }""");
        h.Append(Attack(), Attack(1, "203.0.113.9"));
        h.Run();
        await h.Watcher.NamesLookup;
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
        Assert.Contains(h.Status().Problems, p => p.ToString().Contains("typo.example.com can't be found"));
        h.Names.Dns["typo.example.com"] = [Attacker]; // it exists now
        h.Run(TimeSpan.FromMinutes(2));
        await h.Watcher.NamesLookup;
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Assert.DoesNotContain(h.Status().Problems, p => p.ToString().Contains("typo"));
    }

    [Fact]
    public async Task A_slow_dns_server_doesnt_hold_up_the_service()
    {
        using var h = new WatcherHarness(Named);
        h.Names.Dns["office.example.com"] = ["198.51.100.9"];
        h.Names.Blocks = new TaskCompletionSource();
        h.Append(Attack());
        h.Run();
        h.Run();
        Assert.Equal((1L, 1), (h.Status().Requests, h.Status().WaitingBans));
        h.Names.Blocks.SetResult();
        await h.Watcher.NamesLookup;
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
    }

    [Fact]
    public void Open_connections_of_banned_ips_are_closed_and_no_others()
    {
        using var h = new WatcherHarness(Enforce);
        h.Connections.Open.AddRange([Attacker, "198.51.100.1"]);
        h.Append(TestLog.Line(0, ip: "198.51.100.1"), Attack());
        h.Firewall.Fails = "busy";
        h.Run();
        Assert.Contains(Attacker, h.Connections.Open); // without the rule it would only connect again
        h.Firewall.Fails = null;
        h.Run();
        Assert.Equal(["198.51.100.1"], h.Connections.Open);
        h.Connections.Open.Add(Attacker); // came in before another firewall knew the rule
        h.Run();
        Assert.Equal(["198.51.100.1"], h.Connections.Open);

        h.Connections.Fails = "access denied";
        h.Connections.Open.Add(Attacker);
        h.Run();
        Assert.Contains(h.Status().Problems, p => p.ToString().Contains("access denied"));
        Assert.Equal([Attacker], h.Firewall.Blocked);
        h.Connections.Fails = null;
        h.Run();
        Assert.DoesNotContain(h.Status().Problems, p => p.ToString().Contains("access denied"));
    }

    [Fact]
    public void An_observing_rule_closes_no_connection()
    {
        using var h = new WatcherHarness();
        h.Connections.Open.Add(Attacker);
        h.Append(Attack());
        h.Run();
        Assert.Equal([Attacker], h.Connections.Open);
    }

    [Fact]
    public void Another_firewall_can_apply_the_rules()
    {
        using var h = new WatcherHarness();
        h.Firewall.State = [ServiceMessage.Plain("The firewall is off for the profile Public.")];
        h.Run();
        Assert.Contains(h.Status().Problems, p => p.ToString().Contains("off for the profile"));
        h.Settings("""{ "otherFirewall": true }""");
        h.Run();
        Assert.DoesNotContain(h.Status().Problems, p => p.ToString().Contains("off for the profile"));
    }

    [Fact]
    public void A_burst_between_two_polls_is_counted_in_full()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "flood-burst" ] }""");
        h.BatchSize = 37; // also when it is read in pieces
        h.Append(Enumerable.Range(0, 399).Select(i => TestLog.Line(i / 10.0, uri: "/api")));
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        h.Append(TestLog.Line(40, uri: "/api"));
        h.Run();
        Assert.Equal([Attacker], h.Firewall.Blocked);
    }

    [Fact]
    public async Task Commands_are_answered_while_it_runs()
    {
        using var h = new WatcherHarness();
        using var stop = new CancellationTokenSource();
        var run = h.Watcher.RunAsync(stop.Token);
        var answer = await h.Watcher.AskAsync(new ControlRequest { Command = ControlCommand.Status }, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(30));
        Assert.NotNull(answer.Status);
        await stop.CancelAsync();
        await run.WaitAsync(TimeSpan.FromSeconds(30));
    }

    /// <summary>The same logs give the same bans, whether they are scanned at once or followed in pieces with restarts.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Live_equals_scan(int seed)
    {
        var random = new Random(seed);
        string[] uris = ["/", "/api/sessions", "/a.php", "/.env", "/.../.../.../x.aspx", "/missing/", "/webLogin.aspx"];
        var requests = Enumerable.Range(0, 6000).Select(_ => random.NextDouble() * 36000).Order().Select((second, i) =>
        {
            var uri = uris[random.Next(300) switch { 0 => 4, < 6 => 3, < 30 => 2, < 120 => 5, < 200 => 6, var n => n % 2 }];
            return (Site: random.Next(3) == 0 ? "W3SVC2" : "W3SVC1", Line: TestLog.Line(second, ip: $"203.0.113.{(uri == "/a.php" ? 1 + (int)(second / 1500) : random.Next(1, 25))}", // one after the other looks for PHP
                uri: uri == "/missing/" ? uri + i : uri, status: uri is "/missing/" or "/.env" ? 404 : 200, method: uri == "/webLogin.aspx" ? "POST" : "GET"));
        }).ToArray();

        using var h = new WatcherHarness(null, "W3SVC1", "W3SVC2");
        h.BatchSize = 97;
        for (var i = 0; i < requests.Length;)
        {
            var part = requests.Skip(i).Take(random.Next(1, 700)).ToArray();
            foreach (var site in part.GroupBy(r => r.Site)) h.AppendTo(site.Key, "u_ex261209.log", site.Select(r => r.Line));
            i += part.Length;
            h.Run();
            if (random.Next(3) == 0) h.Restart();
        }

        var rules = RuleLoader.LoadDefaults().Rules;
        var scan = new LogScanner(rules, new ScanOptions { NeverBan = new NeverBanList(NeverBanList.Defaults), Top = 1000 });
        foreach (var site in new[] { "W3SVC1", "W3SVC2" })
        {
            Directory.CreateDirectory(h.Folder.Path("copy/" + site));
            File.Copy(h.LogPath(site), Path.Combine(h.Folder.Path("copy/" + site), "u_ex261209.log"));
        }
        var expected = scan.Scan(h.Folder.Path("copy")).WouldBan.Select(b => (b.Ip, b.Bans, b.FirstUtc, b.LastUtc, b.Evidence)).OrderBy(b => b.Ip, StringComparer.Ordinal).ToArray();
        var live = h.Bans(observed: true, all: true).GroupBy(b => b.Ip).Select(g => (g.Key, g.Count(), g.Min(b => b.FromUtc), g.Max(b => b.FromUtc), g.MinBy(b => b.FromUtc)!.Evidence))
            .OrderBy(b => b.Key, StringComparer.Ordinal).ToArray();
        Assert.True(expected.Sum(e => e.Bans) > 20);
        Assert.Equal(expected, live);
    }

    /// <summary>Real answers, sent the way the pipe sends them. Empty fields once made a normal status unreadable.</summary>
    [Fact]
    public async Task Every_answer_survives_the_pipe_format()
    {
        using var h = new WatcherHarness(Enforce);
        async Task<ControlResponse> Send(ControlRequest request)
        {
            using var stream = new MemoryStream();
            await ControlProtocol.WriteAsync(stream, h.Watcher.Answer(request), default);
            stream.Position = 0;
            return await ControlProtocol.ReadResponseAsync(stream, default);
        }

        Assert.Null((await Send(new ControlRequest { Command = ControlCommand.Status })).Status!.PausedSinceUtc);
        h.Append(Attack(), Attack(1, "10.0.0.5"));
        h.Run();
        var status = (await Send(new ControlRequest { Command = ControlCommand.Status })).Status!;
        Assert.Equal((1L, "W3SVC1", TestLog.Start.AddSeconds(1)), (status.ActiveBans, status.Sites[0].Site, status.Sites[0].LastRequestUtc));
        Assert.Equal("10.0.0.5", Assert.Single(status.Skipped).Ip);
        Assert.Null(Assert.Single((await Send(new ControlRequest { Command = ControlCommand.Bans })).Bans!.Bans).EndedUtc);
        Assert.NotNull((await Send(new ControlRequest { Command = ControlCommand.Pause })).Message);
        Assert.NotNull((await Send(new ControlRequest { Command = ControlCommand.Status })).Status!.PausedSinceUtc);
        Assert.NotNull((await Send(new ControlRequest { Command = ControlCommand.Unban, Ip = "x" })).Error);
    }

    [Fact, Trait("Category", "Perf")]
    public void First_start_reads_a_whole_day()
    {
        if (Environment.GetEnvironmentVariable("LOGBOUNCER_PERF") != "1") return;
        const int total = 5_000_000;
        var random = new Random(1);
        string[] uris = ["/", "/api/sessions", "/products/list.aspx", "/img/a.png", "/Orders/SelectItems.aspx", "/.env", "/missing"];
        using var h = new WatcherHarness();
        Directory.CreateDirectory(h.Folder.Path("W3SVC1"));
        using (var writer = new StreamWriter(h.LogPath()))
        {
            writer.WriteLine(TestLog.Fields);
            for (var i = 0; i < total; i++)
            {
                var uri = uris[random.Next(200) switch { 0 => 5, < 4 => 6, var n => n % 5 }];
                writer.WriteLine(TestLog.Line(i * 50000.0 / total, ip: $"198.{random.Next(18, 20)}.{random.Next(256)}.{random.Next(256)}", uri: uri, status: uri is "/.env" or "/missing" ? 404 : 200));
            }
        }
        h.Time.SetUtcNow(new DateTimeOffset(TestLog.Start.AddSeconds(50000)));
        var watch = System.Diagnostics.Stopwatch.StartNew();
        h.Run();
        var first = watch.Elapsed;
        Assert.Equal(total, h.Status().Requests);
        watch.Restart();
        h.Restart();
        h.Run();
        var peak = System.Diagnostics.Process.GetCurrentProcess().PeakWorkingSet64 / 1024 / 1024;
        var text = $"First start {first.TotalSeconds:0} s, restart {watch.Elapsed.TotalSeconds:0.0} s, peak {peak} MB, {h.Bans(observed: true).Count} observed bans";
        if (Environment.GetEnvironmentVariable("LOGBOUNCER_RESULTS") is { Length: > 0 } results) File.AppendAllText(results, text + Environment.NewLine);
        Assert.True(peak < 1000, text);
    }
}
