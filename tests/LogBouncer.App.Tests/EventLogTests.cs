using LogBouncer.App.Services;
using LogBouncer.App.ViewModels;
using LogBouncer.Core.Control;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Tests;
using LogBouncer.Windows;

namespace LogBouncer.App.Tests;

/// <summary>Event rules on the pages. All events are made up.</summary>
public sealed class EventLogTests
{
    private const string Secret = "Hunter2!", Attacker = "203.0.113.7", Office = "203.0.113.60";

    private static Task Run(Func<Harness, Task> test) => SingleThreadContext.RunAsync(() => test(new Harness()));

    private static EventSourceStatus Log(string source, EventLogState state = EventLogState.Ready, long events = 0, long noAddress = 0, string? error = null) =>
        new(source, EventSources.Find(source)!.Log, state, events > 0 ? FakeService.Start : null, events, noAddress, error);

    private static RuleView Rule(string id, string source, int count = 30, string? distinct = null, double? ratio = null, bool enabled = true) =>
        FakeService.Rule(id, "login") with { Source = source, Count = count, Distinct = distinct, Ratio = ratio, Enabled = enabled };

    private static void Fail(Harness h, string source, int count, string ip = Attacker, double hoursAgo = 1)
    {
        for (var i = 0; i < count; i++) h.Events.Add(source, DateTime.UtcNow.AddHours(-hoursAgo).AddSeconds(i), TestEvents.Failure(source, ip, Secret));
    }

    private static async Task<TestViewModel> OpenTesterAsync(Harness h, SubjectKind kind = SubjectKind.All, string name = "")
    {
        h.Service.Rules.AddRange([Rule("ssh-guess", "ssh"), Rule("logon-guess", "windows-logon"), Rule("sql-guess", "sql")]);
        var test = (await h.OpenAsync<TesterViewModel>(PageId.Tester)).Test;
        test.Subject = test.Subjects.Single(s => s.Kind == kind && s.Name == name);
        return test;
    }

    /// <summary>What the Tester shows, all of it.</summary>
    private static string Everything(TestViewModel test) => string.Join("\n",
        [test.Summary, test.Tested, test.SteadyText, .. test.Warnings, .. test.Rules.Select(r => $"{r.Id} {r.Hits} {r.Answers}"), .. test.Items.Select(i => $"{i.Ip} {i.Note} {i.Rules} {i.SiteText} {i.Evidence}")]);

    // --- Tester

    [Fact]
    public Task All_rules_read_the_event_logs_of_this_server_too() => Run(async h =>
    {
        for (var hour = 23; hour > 0; hour -= 2) Fail(h, "windows-logon", 35, Office, hour);
        Fail(h, "windows-logon", 40);
        Fail(h, "sql", 40);
        Fail(h, "sql", 40, "198.51.100.9"); // on the never-ban list
        h.Events.Add("windows-logon", DateTime.UtcNow, TestEvents.Logon("-", Secret));
        h.Events.States[FakeEventLogs.SshLog] = EventLogState.Missing;
        h.Events.States[FakeEventLogs.RdpLog] = EventLogState.Off;
        h.Events.Fails[FakeEventLogs.SmbLog] = "denied";
        var test = await OpenTesterAsync(h);
        Assert.Contains("event logs", test.FolderText);
        await test.ScanCommand.ExecuteAsync(null);

        // Who fails all day comes first; an attacker in two logs is there twice, as the service lists it.
        Assert.Equal((Office, T.Get("Test_Failing")), (test.Items[0].Ip, test.Items[0].Note));
        // No IIS log was read, and only those show whether an address is shared.
        Assert.Equal(T.Get("Test_SharedUnknown") + Environment.NewLine + T.Get("Test_FailingFound_One"), test.SteadyText);
        Assert.Equal(["SQL Server", "Windows logons"], test.Items.Where(i => i.Ip == Attacker).Select(i => i.SiteText).Order());
        Assert.Equal("SQL Server", Assert.Single(test.Items, i => i.Ip == "198.51.100.9" && i.Protection.Length > 0).SiteText);
        Assert.StartsWith(T.Get("Test_Result", "2"), test.Summary);
        Assert.Contains("Windows logons: 461", test.Summary);
        Assert.Contains("SQL Server: 80", test.Summary);
        Assert.Contains(T.Get("Test_NoRequests"), test.Summary);

        // Zeros only where something was read.
        Assert.Contains(test.Rules, r => r is { Id: "logon-guess", Hits: 460 } && r.Answers.StartsWith("unknown user", StringComparison.Ordinal));
        foreach (var id in new[] { "ssh-guess", "rdp-guess", "smb-guess", "scan-php" }) Assert.Equal((null, T.Get("Test_NotRead")), (test.Rules.Single(r => r.Id == id).Hits, test.Rules.Single(r => r.Id == id).Answers));
        var notes = Assert.Single(test.Warnings);
        foreach (var note in new[] { T.Get("Test_EventsMissing", "OpenSSH"), T.Get("Test_EventsOff", "Remote Desktop"), T.Get("Test_EventsError", "File sharing (SMB)", "denied"), T.Get("Test_EventsNoAddress", "Windows logons: 1") })
            Assert.Contains(note, notes);
        Assert.DoesNotContain("event:", Everything(test));
        Assert.DoesNotContain(Secret, Everything(test));

        test.Selected = test.Items.First(i => i.Ip == Attacker);
        await test.NeverBanCommand.ExecuteAsync(null);
        Assert.All(test.Items.Where(i => i.Ip == Attacker), i => Assert.Equal(T.Get("Callers_Protected"), i.Note));
    });

    [Fact]
    public Task One_event_rule_reads_only_its_log_and_no_folder() => Run(async h =>
    {
        Fail(h, "sql", 40);
        Fail(h, "windows-logon", 40);
        var test = await OpenTesterAsync(h, SubjectKind.Rule, "sql-guess");
        h.Desktop.Folder = Path.GetTempPath();
        test.ChooseFolderCommand.Execute(null);
        await test.ScanCommand.ExecuteAsync(null);
        Assert.Equal((StatusKind.Error, "", 0), (h.Services.Status.Kind, test.Tested, h.Events.HandedOver));
        Assert.Contains("Rule sql-guess reads the event logs of this server", h.Services.Status.Text);

        test.UseServerCommand.Execute(null);
        await test.ScanCommand.ExecuteAsync(null);
        Assert.Equal(("sql-guess", 40L), (Assert.Single(test.Rules).Id, test.Rules[0].Hits));
        Assert.Equal((Attacker, "SQL Server"), (Assert.Single(test.Items).Ip, test.Items[0].SiteText));
        Assert.Equal(40, h.Events.HandedOver);
        Assert.DoesNotContain("requests", test.Summary);
    });

    /// <summary>One run over the logs for all of them, instead of one for each.</summary>
    [Fact]
    public Task Several_rules_are_tested_in_one_run() => Run(async h =>
    {
        Fail(h, "sql", 40);
        Fail(h, "windows-logon", 40, Office);
        h.Service.Rules.Add(Rule("off", "ssh", enabled: false));
        var test = await OpenTesterAsync(h, SubjectKind.Chosen);
        Assert.Equal((true, true, T.Get("Test_ChosenHeader", 0)), (test.ShowsChoices, test.IsChoosing, test.ChosenText));
        test.IsChoosing = false;
        await test.ScanCommand.ExecuteAsync(null);
        Assert.Equal((T.Get("Test_ChooseOne"), "", 0), (h.Services.Status.Text, test.Tested, h.Events.HandedOver));
        Assert.True(test.IsChoosing);

        // A group is chosen as a whole, and shows when only some of it is.
        var logins = test.Choices.Single(g => g.Rules.Any(r => r.Id == "sql-guess"));
        Assert.Equal(["logon-guess", "off", "sql-guess", "ssh-guess"], logins.Rules.Select(r => r.Id));
        logins.IsChosen = true;
        Assert.All(logins.Rules, r => Assert.True(r.IsChosen));
        var told = 0;
        logins.PropertyChanged += (_, _) => told++;
        logins.Rules.Single(r => r.Id == "ssh-guess").IsChosen = logins.Rules.Single(r => r.Id == "off").IsChosen = false;
        Assert.Equal((null, 2), (logins.IsChosen, told));

        await test.ScanCommand.ExecuteAsync(null);
        Assert.Equal(["logon-guess", "sql-guess"], test.Rules.Select(r => r.Id).Order());
        Assert.Equal([(Office, "logon-guess"), (Attacker, "sql-guess")], test.Items.Select(i => (i.Ip, i.Rules)).OrderBy(i => i.Rules));
        Assert.Equal(80, h.Events.HandedOver);
        Assert.StartsWith("logon-guess, sql-guess,", test.Tested);
        Assert.Equal((false, T.Get("Test_ChosenHeader", 2)), (test.IsChoosing, test.ChosenText)); // the result needs the room

        // The choice stays when the page is opened again, also when there is a new rule.
        h.Service.Rules.Add(Rule("another", "ssh"));
        h.Main.Current = h.Page<RulesViewModel>(PageId.Rules);
        await h.Main.Current.LoadTask;
        await h.OpenAsync<TesterViewModel>(PageId.Tester);
        Assert.Equal((SubjectKind.Chosen, "logon-guess, sql-guess"), (test.Subject!.Kind, string.Join(", ", test.Choices.SelectMany(g => g.Rules).Where(r => r.IsChosen).Select(r => r.Id))));
        foreach (var group in test.Choices) group.IsChosen = true;
        await test.ScanCommand.ExecuteAsync(null);
        Assert.StartsWith(T.Get("Test_ChosenCount", "7") + ",", test.Tested);
    });

    [Fact]
    public Task A_draft_with_an_event_rule_is_tried() => Run(async h =>
    {
        Fail(h, "windows-logon", 12);
        h.Service.Files["mine.json"] = RuleText.FileOf(RuleText.Examples.Single(e => e.Id == "my-logons"), []);
        await h.Monitor.RefreshAsync();
        h.Main.Current = h.Page<RulesViewModel>(PageId.Rules);
        await h.Main.Current.LoadTask;
        h.Editor.Selected!.Text = h.Editor.Selected.Text.Replace("\"count\": 10, \"window\": \"1h\", \"distinct\": \"account\"", "\"count\": 12, \"window\": \"1h\"");
        await h.Editor.Checking;
        h.Editor.TryCommand.Execute(null);
        var page = h.Page<TesterViewModel>(PageId.Tester);
        await page.LoadTask;
        await page.Test.ScanCommand.ExecuteAsync(null);
        Assert.Equal(("my-logons", 12L, 1L), (Assert.Single(page.Test.Rules).Id, page.Test.Rules[0].Hits, page.Test.Rules[0].Triggers));
        Assert.Equal(Attacker, Assert.Single(page.Test.Items).Ip);
    });

    [Theory]
    [InlineData(EventLogState.Missing, null)]
    [InlineData(EventLogState.Off, null)]
    [InlineData(EventLogState.Ready, "denied")]
    public Task Nobody_is_never_said_about_a_log_that_was_not_read(EventLogState state, string? error) => Run(async h =>
    {
        Fail(h, "ssh", 40);
        h.Events.States[FakeEventLogs.SshLog] = state;
        if (error is not null) h.Events.Fails[FakeEventLogs.SshLog] = error;
        var test = await OpenTesterAsync(h, SubjectKind.Rule, "ssh-guess");
        await test.ScanCommand.ExecuteAsync(null);
        Assert.Equal(T.Get("Test_NoEvents"), test.Summary);
        Assert.Contains("OpenSSH", Assert.Single(test.Warnings));
        Assert.Null(Assert.Single(test.Rules).Hits);
        Assert.Empty(test.Items);
    });

    [Fact]
    public Task Says_how_far_back_a_log_goes_and_when_it_is_empty() => Run(async h =>
    {
        Fail(h, "ssh", 3, hoursAgo: 5);
        var test = await OpenTesterAsync(h, SubjectKind.Rule, "ssh-guess");
        test.Period = test.Periods[1];
        await test.ScanCommand.ExecuteAsync(null);
        Assert.StartsWith(T.Get("Test_Nobody"), test.Summary);
        Assert.Equal(T.Get("Test_EventsShort", T.Get("Test_EventsSince", "OpenSSH", T.Time(h.Events.Logs[FakeEventLogs.SshLog][0].TimeUtc))), Assert.Single(test.Warnings));
        test.Period = test.Periods[2]; // all there is
        await test.ScanCommand.ExecuteAsync(null);
        Assert.Equal(T.Get("Test_EventsReach", T.Get("Test_EventsSince", "OpenSSH", T.Time(h.Events.Logs[FakeEventLogs.SshLog][0].TimeUtc))), Assert.Single(test.Warnings));

        h.Events.Clear(FakeEventLogs.SshLog);
        await test.ScanCommand.ExecuteAsync(null);
        Assert.Equal(T.Get("Test_EventsEmpty", "OpenSSH"), Assert.Single(test.Warnings));
        Assert.Equal(T.Get("Test_ReadEvents", "OpenSSH: 0"), test.Summary); // no "nobody": there was nothing to judge
    });

    // --- Rules and Overview

    [Fact]
    public Task Event_rules_say_what_they_read_and_count() => Run(async h =>
    {
        h.Service.Rules = [Rule("a", "rdp"), Rule("b", "windows-logon", 10, "account"), Rule("c", "sql", 1), Rule("d", "ssh", ratio: 0.5), Rule("e", "smb", 5, "reason"), Rule("f", "smb", enabled: false), FakeService.Rule("web")];
        h.Service.Status = h.Service.Status with { EventSources = [Log("rdp"), Log("windows-logon", error: "denied"), Log("sql", EventLogState.Off), Log("ssh", EventLogState.Missing), Log("smb")] };
        var page = await h.OpenAsync<RulesViewModel>(PageId.Rules);
        var rules = page.Groups.SelectMany(g => g.Rules).ToDictionary(r => r.Id);
        Assert.StartsWith("Limit: 30 failed sign-ins in 10 minutes. First ban: 1 hour", rules["a"].LimitText);
        Assert.StartsWith("Limit: 10 different user names in 10 minutes.", rules["b"].LimitText);
        Assert.StartsWith("Limit: one failed sign-in.", rules["c"].LimitText);
        Assert.Contains("of all failed sign-ins of the address", rules["d"].LimitText);
        Assert.Contains("5 different values of reason", rules["e"].LimitText);
        Assert.StartsWith("Limit: 3 requests in 10 minutes.", rules["web"].LimitText);
        Assert.Equal((T.Get("Rules_Reads", "Windows logons"), ""), (rules["b"].SourceText, rules["web"].SourceText));
        Assert.Equal(["", T.Get("Rules_LogError"), T.Get("Rules_LogOff"), T.Get("Rules_LogMissing"), "", "", ""], new[] { "a", "b", "c", "d", "e", "f", "web" }.Select(id => rules[id].LogText));

        // It follows the service, and says nothing while that is gone.
        var changed = 0;
        rules["d"].PropertyChanged += (_, e) => changed += e.PropertyName == nameof(RuleItem.LogText) ? 1 : 0;
        h.Service.Status = h.Service.Status with { EventSources = [Log("ssh")] };
        await h.Monitor.RefreshAsync();
        Assert.True(changed > 0);
        Assert.Equal("", rules["d"].LogText);
        h.Service.Status = h.Service.Status with { EventSources = [Log("ssh", EventLogState.Missing)] };
        await h.Monitor.RefreshAsync();
        Assert.NotEqual("", rules["d"].LogText);
        h.Service.Down = Unavailable.NotRunning;
        await h.Monitor.RefreshAsync();
        Assert.Equal("", rules["d"].LogText);
    });

    [Fact]
    public Task Overview_lists_the_event_logs() => Run(async h =>
    {
        h.Service.Down = Unavailable.NotRunning;
        var page = await h.OpenAsync<OverviewViewModel>(PageId.Overview);
        Assert.Empty(page.EventLogs);
        h.Service.Down = null;
        await h.Monitor.RefreshAsync();
        Assert.Empty(page.EventLogs); // no event rule is active

        h.Service.Status = h.Service.Status with
        {
            EventSources = [Log("windows-logon", events: 45, noAddress: 2), Log("ssh", EventLogState.Missing), Log("sql", events: 5, error: "denied")],
            Problems = [ServiceMessage.Of("Problem_EventLogMissing", "OpenSSH/Operational", "ssh-guess"), ServiceMessage.Of("Problem_EventLogOff", "OpenSSH/Operational", "ssh-guess"), ServiceMessage.Of("Problem_EventLog", "Application", "denied")],
        };
        await h.Monitor.RefreshAsync();
        Assert.Equal([("Windows logons", 45L, 2L, T.Get("EventLog_Ready")), ("OpenSSH", null, null, T.Get("EventLog_Missing")), ("SQL Server", null, null, T.Get("EventLog_Error", "denied"))],
            page.EventLogs.Select(l => (l.Name, l.Failures, l.NoAddress, l.State)));
        Assert.Equal([true, true, false], page.Problems.Select(p => p.Command is not null));
        page.Problems[0].Command!.Execute(null);
        Assert.Equal(PageId.Rules, h.Main.Current.Id);
    });

    [Theory]
    [InlineData(PageId.Bans)]
    [InlineData(PageId.Observed)]
    public Task Lists_and_copies_name_the_log(PageId id) => Run(async h =>
    {
        h.Service.Bans = [FakeService.Ban(Attacker, "rdp-guess") with { Site = "event:rdp" }, FakeService.Ban("203.0.113.8")];
        var page = await h.OpenAsync<BansViewModel>(id);
        Assert.Equal(["Remote Desktop", "W3SVC1"], page.Items.Select(i => i.Site));
        page.Selected = page.Items[0];
        page.CopyCommand.Execute(null);
        Assert.Contains("Site or log: Remote Desktop", h.Desktop.Copied);
        page.CopyMaskedCommand.Execute(null);
        Assert.Contains("\tRemote Desktop\t", h.Desktop.Copied);
        Assert.DoesNotContain("event:", h.Desktop.Copied);
        Assert.Equal("Remote Desktop", new ImpactRow(new ImpactEntry(Attacker, FakeService.Start, FakeService.Start, 1, "event:rdp", "", false)).Site);
    });
}
