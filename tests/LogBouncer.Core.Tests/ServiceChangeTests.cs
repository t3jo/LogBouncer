using System.Text;
using LogBouncer.Core.Control;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Storage;

namespace LogBouncer.Core.Tests;

/// <summary>What the app and logbouncer change: bans by hand, settings and rules.</summary>
public sealed class ServiceChangeTests
{
    private const string Someone = "203.0.113.7";
    private const string Commented = "{\r\n  // our office\r\n  \"neverBan\": [ \"198.51.100.0/24\" ],\r\n  \"enforce\": [ \"nemesiis-strong\" ] // since December\r\n}\r\n";

    private static string Attack(double seconds = 0, string ip = Someone) => TestLog.Line(seconds, ip: ip, uri: "/.../.../.../x.aspx", status: 404);
    private static string Php(double seconds, int i, string ip = Someone) => TestLog.Line(seconds, ip: ip, uri: $"/{i}.php");

    /// <summary>Reaches the limit of scan-php.</summary>
    private static string[] PhpScan(double from, string ip = Someone) => [.. Enumerable.Range(0, 5).Select(i => Php(from + i, i, ip))];
    private static double Now(WatcherHarness h) => (h.Time.GetUtcNow().UtcDateTime - TestLog.Start).TotalSeconds;

    private static ControlResponse Ban(WatcherHarness h, string ip, TimeSpan? length = null, string? note = null) =>
        h.Watcher.Answer(new ControlRequest { Command = ControlCommand.Ban, Ip = ip, Seconds = (long)(length ?? TimeSpan.FromHours(24)).TotalSeconds, Note = note });

    private static SettingsView View(WatcherHarness h) => h.Ask(ControlCommand.GetSettings).Settings!;

    private static ControlResponse Save(WatcherHarness h, Action<EditableSettings> change, string? revision = null)
    {
        var view = View(h);
        change(view.Settings);
        return h.Watcher.Answer(new ControlRequest { Command = ControlCommand.SaveSettings, Settings = view.Settings, Revision = revision ?? view.Revision });
    }

    private static ControlResponse Enforce(WatcherHarness h, string rule, bool on) => h.Watcher.Answer(new ControlRequest { Command = ControlCommand.SetEnforced, Rule = rule, Enforce = on });
    private static ControlResponse SaveRules(WatcherHarness h, string name, string text, string? revision = null) =>
        h.Watcher.Answer(new ControlRequest { Command = ControlCommand.SaveRuleFile, FileName = name, FileText = text, Revision = revision });
    private static RuleImpact Impact(WatcherHarness h, string rule) => h.Watcher.Answer(new ControlRequest { Command = ControlCommand.RuleImpact, Rule = rule }).Impact!;
    private static RuleView Rule(WatcherHarness h, string id) => Assert.Single(h.Ask(ControlCommand.GetRules).Rules!.Rules, r => r.Id == id);
    private static string SettingsText(WatcherHarness h) => File.ReadAllText(Path.Combine(h.Data, SettingsSource.FileName));

    // --- bans by hand

    [Fact]
    public void A_ban_by_hand_blocks_and_ends()
    {
        using var h = new WatcherHarness();
        h.Run();
        Assert.Equal("Done_Banned", Ban(h, Someone, TimeSpan.FromHours(2), "calls\u202E all day").Message!.Code);
        Assert.Equal([Someone], h.Firewall.Blocked);
        var ban = Assert.Single(h.Bans());
        Assert.Equal(("by hand", "calls? all day", TimeSpan.FromHours(2)), (ban.Rule, ban.Evidence, ban.UntilUtc - ban.FromUtc));
        h.Restart();
        h.Run(TimeSpan.FromHours(1));
        Assert.Equal([Someone], h.Firewall.Blocked);
        h.Run(TimeSpan.FromHours(1.1));
        Assert.Empty(h.Firewall.Rules);
    }

    [Theory]
    [InlineData("10.0.0.5", "Error_BanOwnAddress")]
    [InlineData("192.168.1.9", "Error_BanNeverBan")]
    [InlineData("198.51.100.77", "Error_BanNeverBan")]
    [InlineData("10.0.0.1", "Error_BanNeverBan")] // gateway
    [InlineData("192.0.2.9", "Error_BanActiveAdmin")]
    [InlineData("2001:db8:0:2::9", "Error_BanNeverBan")] // a neighbour in the same /64 is on the list
    [InlineData("nonsense", "Error_NotAnIp")]
    public void A_ban_by_hand_respects_every_safeguard(string ip, string error)
    {
        using var h = new WatcherHarness("""{ "neverBan": [ "198.51.100.64/27", "2001:db8:0:2::1" ] }""");
        h.Machine.Admins = ["192.0.2.9"];
        h.Run();
        Assert.Equal(error, Ban(h, ip).Error!.Code);
        Assert.Empty(h.Firewall.Rules);
        Assert.Empty(h.Bans(all: true));
    }

    [Fact]
    public void A_ban_by_hand_is_refused_while_a_safeguard_cant_be_checked()
    {
        using var h = new WatcherHarness();
        h.Run();
        h.Machine.AdminsFail = true;
        Assert.Equal("Error_BanCantCheck", Ban(h, Someone).Error!.Code);
        h.Machine.AdminsFail = false;
        h.Machine.AddressesFail = true;
        Assert.Equal("Error_BanCantCheck", Ban(h, Someone).Error!.Code);
        h.Machine.AddressesFail = false;
        Assert.Empty(h.Firewall.Rules);
        Assert.Equal(0, h.Status().WaitingBans);
        Assert.Null(Ban(h, Someone).Error);
    }

    [Theory]
    [InlineData(59)]
    [InlineData(366L * 86400)]
    [InlineData(long.MaxValue)]
    [InlineData(-1)]
    public void A_ban_by_hand_has_limits(long seconds)
    {
        using var h = new WatcherHarness();
        Assert.Equal("Error_BanLength", h.Watcher.Answer(new ControlRequest { Command = ControlCommand.Ban, Ip = Someone, Seconds = seconds }).Error!.Code);
    }

    [Fact]
    public void Pause_and_brake_dont_stop_a_ban_by_hand_and_it_doesnt_count_for_the_brake()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "nemesiis-strong" ], "brake": { "bans": 2, "exploitBans": 2, "minutes": 10 } }""");
        h.Run();
        for (var i = 1; i <= 5; i++) Assert.Null(Ban(h, $"192.0.2.{i}").Error);
        h.Restart(); // counted again from the database
        h.Append(Attack(1), Attack(1, "203.0.113.8"));
        h.Run();
        Assert.Equal(7, h.Firewall.Blocked.Count());
        h.Append(Attack(2, "203.0.113.9"));
        h.Run();
        Assert.Equal("Full", h.Status().Brake);
        h.Ask(ControlCommand.Pause);
        Assert.Null(Ban(h, "203.0.113.9").Error);
        Assert.Contains("203.0.113.9", h.Firewall.Blocked);
    }

    [Fact]
    public void A_ban_by_hand_replaces_a_running_one_and_leaves_the_ladder_alone()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "scan-php" ] }""");
        h.Append(PhpScan(1));
        h.Run();
        Assert.Equal(TimeSpan.FromHours(1), h.Bans()[0].UntilUtc - h.Bans()[0].FromUtc);
        Assert.Null(Ban(h, Someone, TimeSpan.FromMinutes(5)).Error);
        Assert.Equal("by hand", Assert.Single(h.Bans()).Rule);
        h.Run(TimeSpan.FromMinutes(6));
        Assert.Empty(h.Firewall.Rules);
        h.Restart();
        var now = Now(h);
        h.Append(PhpScan(now + 1));
        h.Run();
        Assert.Equal(TimeSpan.FromHours(24), h.Bans()[0].UntilUtc - h.Bans()[0].FromUtc); // the second step, as without the ban by hand

        // For someone new it doesn't count at all.
        Ban(h, "203.0.113.8", TimeSpan.FromMinutes(1));
        h.Run(TimeSpan.FromMinutes(2));
        now = Now(h);
        h.Append(PhpScan(now + 1, "203.0.113.8"));
        h.Run();
        Assert.Equal(TimeSpan.FromHours(1), h.Bans()[0].UntilUtc - h.Bans()[0].FromUtc);
    }

    // --- settings

    [Fact]
    public void Saved_settings_work_at_once_and_keep_comments()
    {
        using var h = new WatcherHarness(Commented);
        h.Append(Attack());
        h.Run();
        Assert.Equal([Someone], h.Firewall.Blocked);
        Assert.Equal("Done_Saved", Save(h, s => { s.NeverBan.Add(Someone); s.Brake.Bans = 80; s.OtherFirewall = true; }).Message!.Code);
        Assert.Empty(h.Firewall.Rules);
        var text = SettingsText(h);
        Assert.Contains("// our office\r\n  \"neverBan\": [ \"198.51.100.0/24\", \"203.0.113.7\" ],", text);
        Assert.Contains("// since December", text);
        var view = View(h);
        Assert.Equal((80, 500, true, 2), (view.Settings.Brake.Bans, view.Settings.Brake.ExploitBans, view.Settings.OtherFirewall, view.Settings.NeverBan.Count));
        Assert.DoesNotContain(Directory.GetFiles(h.Data), f => f.EndsWith(".tmp"));
    }

    [Fact]
    public void A_change_by_someone_else_is_never_overwritten()
    {
        using var h = new WatcherHarness(Commented);
        h.Run();
        var old = View(h).Revision;
        h.Settings(Commented.Replace("198.51.100.0/24", "192.0.2.1"));
        Assert.Equal("Error_Changed", Save(h, s => s.NeverBan.Add(Someone), old).Error!.Code);
        Assert.Contains("192.0.2.1", SettingsText(h));
        Assert.DoesNotContain(Someone, SettingsText(h));
    }

    [Fact]
    public void Wrong_values_and_a_broken_file_are_refused()
    {
        using var h = new WatcherHarness(Commented);
        h.Run();
        Assert.Equal("Error_SettingsValue", Save(h, s => s.NeverBan.Add("203.0.113")).Error!.Code);
        Assert.Equal("Error_SettingsValue", Save(h, s => s.EvidenceDays = 0).Error!.Code);
        Assert.Equal(Commented, SettingsText(h));

        const string broken = "{ \"neverBan\": [ \"oops\" ], \"enforce\": [ ] }";
        h.Settings(broken);
        var view = View(h);
        Assert.False(view.CanSave);
        Assert.Equal("Settings_NeverBan", Assert.Single(view.Problems).Code);
        Assert.Equal("Error_SettingsInvalid", Save(h, s => s.EvidenceDays = 30).Error!.Code);
        Assert.Equal(broken, SettingsText(h));
        File.Delete(Path.Combine(h.Data, SettingsSource.FileName));
        Assert.False(View(h).CanSave);
        Assert.Equal("Error_SettingsInvalid", Save(h, s => s.EvidenceDays = 30).Error!.Code);
    }

    [Fact]
    public void The_first_settings_file_can_be_written_and_a_bom_is_kept()
    {
        using var h = new WatcherHarness();
        h.Run();
        Assert.Null(Save(h, s => s.NeverBan.Add("office.example.com")).Error);
        Assert.Equal(["office.example.com"], View(h).Settings.NeverBan);
        File.WriteAllText(Path.Combine(h.Data, SettingsSource.FileName), Commented, new UTF8Encoding(true));
        Assert.Null(Save(h, s => s.EvidenceDays = 30).Error);
        Assert.Equal(new byte[] { 0xEF, 0xBB, 0xBF, (byte)'{' }, File.ReadAllBytes(Path.Combine(h.Data, SettingsSource.FileName))[..4]);
    }

    [Fact]
    public void A_new_never_ban_entry_doesnt_read_the_logs_again()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "scan-php" ] }""");
        h.Append(Php(1, 1), Php(2, 2), Php(3, 3), Php(4, 4));
        h.Run();
        File.Delete(h.LogPath()); // whoever reads it again finds nothing, and the counters would be empty
        Assert.Null(Save(h, s => s.NeverBan.Add("192.0.2.1")).Error);
        h.AppendTo("W3SVC1", "u_ex261210.log", Php(5, 5));
        h.Run();
        Assert.Equal([Someone], h.Firewall.Blocked);
    }

    [Fact]
    public void A_waiting_ban_is_dropped_when_its_rule_only_observes_again()
    {
        using var h = new WatcherHarness(Commented);
        h.Machine.AdminsFail = true;
        h.Append(Attack());
        h.Run();
        Assert.Equal(1, h.Status().WaitingBans);
        Assert.Equal("Done_Observed", Enforce(h, "nemesiis-strong", false).Message!.Code);
        h.Machine.AdminsFail = false;
        h.Run(TimeSpan.FromMinutes(1));
        Assert.Empty(h.Firewall.Rules);
    }

    // --- rules

    private const string OwnRule = """
        {
          // tuned for our shop
          "version": 1,
          "rules": [
            { "id": "trap", "mode": "enforce", "match": { "field": "uri", "equals": "/trap" }, "trigger": { "count": 1, "window": "5m" } },
            { "id": "scan-php", "match": { "field": "extension", "equals": ".php" }, "trigger": { "count": 9, "window": "5m" } }
          ]
        }
        """;

    /// <summary>Somebody edits the file on the server. Then it counts as it is.</summary>
    private static void ByHand(WatcherHarness h, string name, string text)
    {
        Directory.CreateDirectory(Path.Combine(h.Data, "rules"));
        File.WriteAllText(Path.Combine(h.Data, "rules", name), text);
        h.Run(TimeSpan.FromSeconds(11));
    }

    private static string RulesText(WatcherHarness h, string name) => File.ReadAllText(Path.Combine(h.Data, "rules", name));

    private static ControlResponse Delete(WatcherHarness h, string name) => h.Watcher.Answer(new ControlRequest
        { Command = ControlCommand.DeleteRuleFile, FileName = name, Revision = h.Ask(ControlCommand.GetRules).Rules!.Files.Single(f => f.Name == name).Revision });

    private static ControlResponse Resave(WatcherHarness h, string name, string text) => SaveRules(h, name, text, h.Ask(ControlCommand.GetRules).Rules!.Files.Single(f => f.Name == name).Revision);

    private static string PhpRule(string value, string more = "") =>
        $$"""{ "rules": [ { "id": "scan-php", /* ours */ "match": { "field": "extension", "equals": "{{value}}" }, "trigger": { "count": 1, "window": "5m" }{{more}} } ] }""";

    [Fact]
    public void Saving_never_makes_a_rule_ban()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "scan-php", "nemesiis-strong" ] /* since December */ }""");
        // New, and it wants to ban.
        var answer = SaveRules(h, "shop.json", OwnRule.Replace("scan-php", "other")).Message!;
        Assert.Equal(("Done_RuleFileSavedObserving", "trap"), (answer.Code, answer.Args[1]));
        Assert.Equal(OwnRule.Replace("scan-php", "other").Replace("\"enforce\"", "\"observe\""), RulesText(h, "shop.json"));
        // It takes the place of a built-in rule that bans.
        answer = SaveRules(h, "php.json", PhpRule(".php")).Message!;
        Assert.Equal(("Done_RuleFileSavedObserving", "scan-php"), (answer.Code, answer.Args[1]));
        Assert.Equal("""{ "enforce": [ "nemesiis-strong" ] /* since December */ }""", SettingsText(h));
        h.Append(Php(1, 1), TestLog.Line(2, ip: "203.0.113.8", uri: "/trap"));
        h.Run();
        Assert.Empty(h.Firewall.Rules);
        Assert.Equal(2, h.Bans(observed: true).Count);

        // Switched on, it goes on banning as long as it finds the same.
        Enforce(h, "scan-php", true);
        Assert.Equal("Done_RuleFileSaved", Resave(h, "php.json", PhpRule(".php", """, "description": "better" """)).Message!.Code);
        Assert.True(Rule(h, "scan-php").Enforced);
        // Other conditions, by its own mode or by the list: it observes.
        Assert.Equal("scan-php", Resave(h, "php.json", PhpRule(".php7")).Message!.Args[1]);
        Assert.False(Rule(h, "scan-php").Enforced);
        // "mode" alone doesn't make it ban either.
        Assert.Equal("scan-php", Resave(h, "php.json", PhpRule(".php7", ", \"mode\": \"enforce\"")).Message!.Args[1]);
        Assert.Contains("/* ours */", RulesText(h, "php.json"));
        Assert.False(Rule(h, "scan-php").Enforced);
        Assert.True(Rule(h, "nemesiis-strong").Enforced);
    }

    [Fact]
    public void A_rule_that_was_off_or_comes_back_only_observes()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "scan-php" ] }""");
        // Switched off: it leaves the list, so nothing bans when it is switched on again.
        Assert.Equal("Done_RuleFileSaved", SaveRules(h, "php.json", PhpRule(".php", ", \"enabled\": false")).Message!.Code);
        Assert.Empty(View(h).Settings.Enforce);
        Assert.DoesNotContain(h.Status().Problems, p => p.Code == "Settings_EnforceUnknown");
        // Put on the list by hand while it is off: deleting the file brings the built-in rule back.
        File.WriteAllText(Path.Combine(h.Data, SettingsSource.FileName), """{ "enforce": [ "scan-php" ] }""");
        h.Run(TimeSpan.FromSeconds(11));
        Assert.Equal(("Done_RuleFileDeletedObserving", "scan-php"), (Delete(h, "php.json").Message is { } m ? (m.Code, m.Args[1]) : default));
        Assert.Equal((RuleOrigin.BuiltIn, false), (Rule(h, "scan-php").Origin, Rule(h, "scan-php").Enforced));

        // An own rule that bans is deleted: its name leaves the list.
        SaveRules(h, "shop.json", OwnRule);
        Enforce(h, "trap", true);
        Assert.Equal("Done_RuleFileDeleted", Delete(h, "shop.json").Message!.Code);
        Assert.Empty(View(h).Settings.Enforce);
    }

    [Fact]
    public void A_customized_rule_goes_on_banning_until_it_is_changed()
    {
        using var h = new WatcherHarness(Commented);
        Assert.Equal("Done_RuleFileSaved", SaveRules(h, "nemesiis-strong.json", RuleText.Customize("nemesiis-strong")!).Message!.Code);
        Assert.Equal((RuleOrigin.Replaced, true), (Rule(h, "nemesiis-strong").Origin, Rule(h, "nemesiis-strong").Enforced));
        Assert.Equal("Done_RuleFileDeleted", Delete(h, "nemesiis-strong.json").Message!.Code);
        Assert.True(Rule(h, "nemesiis-strong").Enforced);
        Assert.Equal(Commented, SettingsText(h));
    }

    [Fact]
    public void Broken_settings_stop_a_save_that_could_ban()
    {
        using var h = new WatcherHarness(Commented);
        SaveRules(h, "shop.json", OwnRule);
        File.WriteAllText(Path.Combine(h.Data, SettingsSource.FileName), "{ \"enforce\": [ \"scan-php\" ], oops");
        var error = Resave(h, "shop.json", OwnRule.Replace("9", "8")).Error!;
        Assert.Equal(("Error_SettingsInvalid", "Settings_JsonLine"), (error.Code, error.Inner!.Code));
        Assert.Contains(error.Inner.ToString(), error.ToString());
        Assert.Contains("\"count\": 9", RulesText(h, "shop.json"));
        File.Delete(Path.Combine(h.Data, SettingsSource.FileName));
        Assert.Equal("Settings_Missing", SaveRules(h, "new.json", PhpRule(".x").Replace("scan-php", "x")).Error!.Inner!.Code);
        Assert.False(File.Exists(Path.Combine(h.Data, "rules", "new.json")));
    }

    [Fact]
    public void When_the_rule_file_cant_be_written_the_settings_are_as_before()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "scan-php" ] } // mine""");
        ByHand(h, "php.json", PhpRule(".php"));
        using (new FileStream(Path.Combine(h.Data, "rules", "php.json"), FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.Equal("Error_CantSave", Resave(h, "php.json", PhpRule(".php7")).Error!.Code);
            Assert.Equal("Error_CantDelete", Delete(h, "php.json").Error!.Code);
        }
        Assert.Equal("""{ "enforce": [ "scan-php" ] } // mine""", SettingsText(h));
        Assert.True(Rule(h, "scan-php").Enforced);
    }

    [Fact]
    public void Another_broken_file_doesnt_take_rules_off_the_list()
    {
        using var h = new WatcherHarness("""{ "enforce": [ "scan-php" ] }""");
        ByHand(h, "php.json", PhpRule(".php"));
        ByHand(h, "php.json", "{ oops");
        Assert.Equal("Done_RuleFileSavedObserving", SaveRules(h, "a.json", OwnRule.Replace("scan-php", "other")).Message!.Code);
        Assert.Equal(["scan-php"], View(h).Settings.Enforce);
        Assert.Equal("Done_RuleFileSaved", Resave(h, "php.json", PhpRule(".php")).Message!.Code);
        Assert.True(Rule(h, "scan-php").Enforced);
    }

    [Fact]
    public void Both_ways_a_rule_enforces_can_be_switched()
    {
        using var h = new WatcherHarness(Commented);
        ByHand(h, "shop.json", OwnRule);
        Assert.Equal((RuleOrigin.Own, "shop.json", true, true), (Rule(h, "trap").Origin, Rule(h, "trap").File, Rule(h, "trap").Enforced, Rule(h, "trap").EnforcedByFile));
        Assert.Equal((RuleOrigin.Replaced, 9, false), (Rule(h, "scan-php").Origin, Rule(h, "scan-php").Count, Rule(h, "scan-php").Enforced));
        Assert.Equal((RuleOrigin.BuiltIn, true, false), (Rule(h, "nemesiis-strong").Origin, Rule(h, "nemesiis-strong").Enforced, Rule(h, "nemesiis-strong").EnforcedByFile));

        Assert.Null(Enforce(h, "trap", false).Error);
        Assert.False(Rule(h, "trap").Enforced);
        Assert.Equal(OwnRule.Replace("\"enforce\"", "\"observe\""), File.ReadAllText(Path.Combine(h.Data, "rules", "shop.json")));
        Assert.Null(Enforce(h, "trap", true).Error);
        Assert.Equal((true, false), (Rule(h, "trap").Enforced, Rule(h, "trap").EnforcedByFile));
        Assert.Contains("\"nemesiis-strong\", \"trap\" ] // since December", SettingsText(h));
        Assert.Null(Enforce(h, "trap", false).Error);
        Assert.False(Rule(h, "trap").Enforced);
        Assert.Equal("Error_NoSuchRule", Enforce(h, "gone", true).Error!.Code);
    }

    [Fact]
    public void Deleting_an_own_file_brings_the_built_in_rule_back()
    {
        using var h = new WatcherHarness(Commented);
        SaveRules(h, "shop.json", OwnRule);
        var file = Assert.Single(h.Ask(ControlCommand.GetRules).Rules!.Files);
        ControlResponse Delete(string revision) => h.Watcher.Answer(new ControlRequest { Command = ControlCommand.DeleteRuleFile, FileName = file.Name, Revision = revision });
        Assert.Equal("Error_Changed", Delete("old").Error!.Code);
        Assert.Null(Delete(file.Revision).Error);
        Assert.Equal((RuleOrigin.BuiltIn, 5), (Rule(h, "scan-php").Origin, Rule(h, "scan-php").Count));
        Assert.Equal("Error_NoSuchFile", Delete(file.Revision).Error!.Code);
    }

    [Theory]
    [InlineData("..\\settings.json")]
    [InlineData("../x.json")]
    [InlineData("C:x.json")]
    [InlineData("x.txt")]
    [InlineData("x.json.")]
    [InlineData("con.json")]
    [InlineData("a:b.json")]
    [InlineData("")]
    public void Rule_file_names_cant_lead_elsewhere(string name)
    {
        using var h = new WatcherHarness(Commented);
        Assert.Equal("Error_RuleFileName", SaveRules(h, name, OwnRule).Error!.Code);
        Assert.Equal(Commented, SettingsText(h));
        Assert.False(Directory.Exists(Path.Combine(h.Data, "rules")));
    }

    [Fact]
    public void Broken_rules_are_refused_and_can_be_repaired_one_by_one()
    {
        using var h = new WatcherHarness(Commented);
        Assert.Equal("Error_RuleFileInvalid", SaveRules(h, "a.json", "{ \"rules\": [ ] }").Error!.Code);
        Directory.CreateDirectory(Path.Combine(h.Data, "rules"));
        foreach (var name in new[] { "a.json", "b.json" }) File.WriteAllText(Path.Combine(h.Data, "rules", name), "{ oops");
        h.Run();
        var view = h.Ask(ControlCommand.GetRules).Rules!;
        Assert.True(view.Refused);
        Assert.Equal(2, view.Files.Count);
        Assert.Null(SaveRules(h, "a.json", OwnRule, view.Files[0].Revision).Error);
        Assert.Null(SaveRules(h, "b.json", OwnRule.Replace("trap", "trap2").Replace("scan-php", "scan-tools"), view.Files[1].Revision).Error);
        Assert.False(h.Ask(ControlCommand.GetRules).Rules!.Refused);
        // The same id in two files is an error of both together.
        Assert.Equal("Error_RuleFileInvalid", SaveRules(h, "0.json", OwnRule).Error!.Code);
        Assert.Equal("Error_Changed", SaveRules(h, "a.json", OwnRule, view.Files[0].Revision).Error!.Code);
    }

    [Fact]
    public void A_switched_off_rule_is_still_listed()
    {
        using var h = new WatcherHarness(Commented);
        SaveRules(h, "off.json", """{ "rules": [ { "id": "nemesiis-strong", "enabled": false, "match": { "field": "uri", "equals": "/x" }, "trigger": { "count": 1, "window": "5m" } } ] }""");
        Assert.Equal((false, false, RuleOrigin.Replaced), (Rule(h, "nemesiis-strong").Enabled, Rule(h, "nemesiis-strong").Enforced, Rule(h, "nemesiis-strong").Origin));
    }

    // --- what a rule would do

    [Fact]
    public void A_rule_shows_whom_it_finds_also_when_another_rule_was_first()
    {
        using var h = new WatcherHarness();
        // Both rules find the first IP. Only the first one is an observed ban, because the IP would have been banned by then.
        h.Append([Attack(), .. PhpScan(1), .. PhpScan(6, "203.0.113.8"), .. PhpScan(11, "10.0.0.5")]);
        h.Run();
        Assert.Equal("nemesiis-strong", Assert.Single(h.Bans(observed: true), b => b.Ip == Someone).Rule);
        var impact = Impact(h, "scan-php");
        Assert.Equal((3L, 1L), (impact.Ips, impact.ProtectedIps));
        Assert.Equal(["10.0.0.5", Someone, "203.0.113.8"], impact.Entries.Select(e => e.Ip).Order(StringComparer.Ordinal));
        Assert.True(Assert.Single(impact.Entries, e => e.Ip == "10.0.0.5").Protected);
        Assert.Contains(".php", Assert.Single(impact.Entries, e => e.Ip == Someone).Evidence);
        Assert.DoesNotContain(h.Status().Skipped, s => s.Reason == Skip.AlreadyObserved);
        Assert.Empty(Impact(h, "login-post").Entries);
    }

    [Fact]
    public void Records_of_an_earlier_version_of_a_rule_dont_count()
    {
        using var h = new WatcherHarness();
        var start = h.Status().StartedUtc;
        h.Append(PhpScan(1));
        h.Run();
        Assert.Equal((1L, start), (Impact(h, "scan-php").Ips, Impact(h, "scan-php").CompleteSinceUtc));
        h.Run(TimeSpan.FromMinutes(5));
        SaveRules(h, "shop.json", OwnRule);
        Assert.Equal((0L, h.Time.GetUtcNow().UtcDateTime), (Impact(h, "scan-php").Ips, Impact(h, "scan-php").CompleteSinceUtc));
        h.Restart();
        Assert.Equal(0, Impact(h, "scan-php").Ips);
        // Only the mode or the text changed: it still finds the same.
        var since = Impact(h, "trap").CompleteSinceUtc;
        h.Run(TimeSpan.FromMinutes(5));
        Enforce(h, "trap", false);
        Assert.Equal(since, Impact(h, "trap").CompleteSinceUtc);
    }

    [Fact]
    public async Task New_answers_survive_the_pipe_format()
    {
        using var h = new WatcherHarness(Commented);
        async Task<ControlResponse> Send(ControlRequest request)
        {
            using var there = new MemoryStream();
            await ControlProtocol.WriteAsync(there, request, default);
            there.Position = 0;
            using var back = new MemoryStream();
            await ControlProtocol.WriteAsync(back, h.Watcher.Answer(await ControlProtocol.ReadRequestAsync(there, default)), default);
            back.Position = 0;
            return await ControlProtocol.ReadResponseAsync(back, default);
        }

        h.Machine.Sites = h.Machine.Sites with { Folders = [h.Machine.Sites.Folders[0] with { Bindings = [new("https", "www.example.com", 443), new("http", null, 8080)] }] };
        h.Append(PhpScan(1));
        h.Run();
        Assert.Equal([new("https", "www.example.com", 443), new("http", null, 8080)], (await Send(new ControlRequest { Command = ControlCommand.Status })).Status!.Sites[0].Bindings);
        Assert.Equal(["203.0.113.8", "24h"], (await Send(new ControlRequest { Command = ControlCommand.Ban, Ip = "203.0.113.8", Seconds = 86400 })).Message!.Args);
        var view = (await Send(new ControlRequest { Command = ControlCommand.GetSettings })).Settings!;
        Assert.Contains("10.0.0.5", view.AlwaysProtected);
        view.Settings.EvidenceDays = 30;
        Assert.Equal("Done_NothingChanged", (await Send(new ControlRequest { Command = ControlCommand.LookUpNames })).Message!.Code);
        Assert.Null((await Send(new ControlRequest { Command = ControlCommand.SaveSettings, Settings = view.Settings, Revision = view.Revision })).Error);
        Assert.Null((await Send(new ControlRequest { Command = ControlCommand.SaveRuleFile, FileName = "shop.json", FileText = OwnRule })).Error);
        var rules = (await Send(new ControlRequest { Command = ControlCommand.GetRules })).Rules!;
        Assert.Equal(("iis", "rdp"), (rules.Rules.Single(r => r.Id == "scan-php").Source, rules.Rules.Single(r => r.Id == "rdp-guess").Source));
        h.Events.Add("rdp", h.Time.GetUtcNow().UtcDateTime);
        h.Events.States[FakeEventLogs.SshLog] = Following.EventLogState.Missing;
        h.Run();
        var events = (await Send(new ControlRequest { Command = ControlCommand.Status })).Status!.EventSources;
        Assert.Equal(("rdp", FakeEventLogs.RdpLog, Following.EventLogState.Ready, 1L, 0L), (events[0].Source, events[0].Log, events[0].State, events[0].Events, events[0].NoAddress));
        Assert.Equal(("ssh", Following.EventLogState.Missing, null), (events[4].Source, events[4].State, events[4].LastEventUtc));
        Assert.Equal((OwnRule.Replace("\"enforce\"", "\"observe\""), 47), (rules.Files[0].Text, rules.Rules.Count));
        var inner = (await Send(new ControlRequest { Command = ControlCommand.SaveRuleFile, FileName = "bad.json", FileText = "{ }" })).Error!;
        Assert.Equal(("Error_RuleFileInvalid", "RuleFile_ProblemLine", "RuleFile_NoRules"), (inner.Code, inner.Inner!.Code, inner.Inner.Inner!.Code));
        Assert.Null((await Send(new ControlRequest { Command = ControlCommand.SetEnforced, Rule = "trap", Enforce = false })).Error);
        Assert.NotNull((await Send(new ControlRequest { Command = ControlCommand.RuleImpact, Rule = "nemesiis-weak" })).Impact);
        h.Append(Enumerable.Range(0, 40).Select(i => TestLog.Line(600 + i * 300, ip: "203.0.113.90", agent: $"Mozilla/5.0+(Phone+{i % 6})")).Concat(Enumerable.Range(0, 2).Select(i => TestLog.Line(12700 + i, ip: "203.0.113.90", uri: "/.env", status: 404))));
        h.Run(TimeSpan.FromHours(4));
        var impact = (await Send(new ControlRequest { Command = ControlCommand.RuleImpact, Rule = "scan-secrets" })).Impact!;
        Assert.Equal((1L, TestLog.Start, "203.0.113.90", true), (impact.SharedIps, impact.SharedSinceUtc!.Value.Date.AddHours(10), impact.Entries[0].Ip, impact.Entries[0].Shared));
        Assert.NotNull(impact.SharedCountsSinceUtc);
        Assert.Null((await Send(new ControlRequest { Command = ControlCommand.DeleteRuleFile, FileName = "shop.json", Revision = (await Send(new ControlRequest { Command = ControlCommand.GetRules })).Rules!.Files[0].Revision })).Error);
        Assert.NotNull((await Send(new ControlRequest { Command = ControlCommand.SaveSettings })).Error);
    }
}
