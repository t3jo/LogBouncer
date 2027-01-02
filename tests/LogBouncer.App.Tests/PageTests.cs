using LogBouncer.App.Services;
using LogBouncer.App.ViewModels;
using LogBouncer.Core.Control;
using LogBouncer.Core.Following;
using LogBouncer.Core.Storage;
using LogBouncer.Windows;

namespace LogBouncer.App.Tests;

public sealed class PageTests
{
    private static Task Run(Func<Harness, Task> test) => SingleThreadContext.RunAsync(() => test(new Harness()));

    // --- the service's state

    [Theory]
    [InlineData(Unavailable.NotRunning, "NotRunning")]
    [InlineData(Unavailable.NoRights, "NoRights")]
    [InlineData(Unavailable.OtherVersion, "OtherVersion")]
    [InlineData(Unavailable.Impostor, "Unreachable")]
    public Task Says_why_the_service_cant_be_reached_and_recovers(Unavailable reason, string state) => Run(async h =>
    {
        h.Service.Down = reason;
        await h.Monitor.RefreshAsync();
        Assert.Equal((state, StatusKind.Error), (h.Monitor.State.ToString(), h.Main.StateKind));
        Assert.NotEmpty(h.Main.ConnectionTitle);
        Assert.NotEmpty(h.Main.ConnectionHint);
        var overview = h.Page<OverviewViewModel>(PageId.Overview);
        Assert.Null(overview.Status); // so nothing is claimed about bans
        Assert.False(overview.PauseCommand.CanExecute(null));

        h.Service.Down = null;
        h.Service.Bans = [FakeService.Ban("203.0.113.7")];
        await h.Monitor.RefreshAsync();
        await overview.LoadTask;
        Assert.Equal(("", StatusKind.Success), (h.Main.ConnectionTitle, h.Main.StateKind));
        Assert.Single(overview.LatestBans);
        Assert.True(overview.PauseCommand.CanExecute(null));
    });

    [Fact]
    public Task Without_the_service_no_page_claims_anything() => Run(async h =>
    {
        h.Service.Down = Unavailable.NotRunning;
        h.Service.Settings.NeverBan.Clear();
        foreach (var page in h.Main.Pages)
        {
            h.Main.Current = page;
            await page.LoadTask;
            Assert.False(page.HasData);
        }
        var (list, bans) = (h.Page<NeverBanViewModel>(PageId.NeverBan), h.Page<BansViewModel>(PageId.Bans));
        Assert.Equal(("", "", ""), (list.EmptyText, bans.EmptyText, bans.CountText));
        h.Service.Down = null;
        h.Main.Current = list;
        await h.Monitor.RefreshAsync();
        await list.LoadTask;
        Assert.Equal((true, T.Get("NeverBan_Empty")), (list.HasData, list.EmptyText));
    });

    [Fact]
    public Task An_old_answer_isnt_shown_as_all_is_well() => Run(async h =>
    {
        var overview = await h.OpenAsync<OverviewViewModel>(PageId.Overview);
        Assert.Equal((T.Get("State_Well"), StatusKind.Success), (overview.Heading, overview.Kind));
        h.Service.Down = Unavailable.NotRunning;
        await h.Monitor.RefreshAsync();
        Assert.Equal((T.Get("State_NotRunning"), StatusKind.Error), (overview.Heading, overview.Kind));
        Assert.NotNull(overview.Status);
    });

    [Fact]
    public Task Another_protocol_version_is_recognised() => Run(async h =>
    {
        var answer = new ServiceMonitor(new Fixed(new ControlResponse { Error = ServiceMessage.Of("Error_Version") }));
        await answer.RefreshAsync();
        Assert.Equal(ServiceState.OtherVersion, answer.State);
    });

    private sealed class Fixed(ControlResponse answer) : IServiceClient
    {
        public Task<ControlResponse> AskAsync(ControlRequest request, CancellationToken cancellationToken) => Task.FromResult(answer);
    }

    [Fact]
    public Task A_late_service_is_busy_and_its_last_answer_stays() => Run(async h =>
    {
        await h.Monitor.RefreshAsync();
        var late = new TaskCompletionSource();
        h.Service.Waits[ControlCommand.Status] = late.Task;
        var refresh = h.Monitor.RefreshAsync();
        while (h.Monitor.State != ServiceState.Busy) await Task.Delay(10);
        Assert.NotNull(h.Monitor.Status);
        Assert.True(h.Monitor.IsConnected);
        Assert.NotEmpty(h.Main.ConnectionTitle);
        late.SetResult();
        await refresh;
        Assert.Equal(ServiceState.Well, h.Monitor.State);
    });

    [Fact]
    public Task Problems_come_with_a_way_to_solve_them() => Run(async h =>
    {
        h.Service.Status = h.Service.Status with
        {
            Problems = [ServiceMessage.Of("Problem_BrakeFull"), ServiceMessage.Of("Problem_FirewallOff", "Public"), ServiceMessage.Of("Problem_Behind")], Brake = "Full",
        };
        var page = await h.OpenAsync<OverviewViewModel>(PageId.Overview);
        Assert.Equal(StatusKind.Warning, page.Kind);
        Assert.DoesNotContain(page.Problems, p => p.Text.Contains("logbouncer"));
        Assert.Equal([true, true, false], page.Problems.Select(p => p.Command is not null));
        h.Dialogs.Answer = false;
        await page.ResumeCommand.ExecuteAsync(null); // releasing the brake asks first
        Assert.Empty(h.Service.Of(ControlCommand.Resume));
        h.Dialogs.Answer = true;
        await page.ResumeCommand.ExecuteAsync(null);
        Assert.Single(h.Service.Of(ControlCommand.Resume));
        page.Problems[1].Command!.Execute(null);
        Assert.Equal(PageId.Settings, h.Main.Current.Id);
    });

    [Fact]
    public Task Sites_are_shown_with_their_names() => Run(async h =>
    {
        static SiteStatus Site(params SiteBinding[] bindings) => new("W3SVC1", @"C:\none\W3SVC1", FakeService.Start, bindings);
        h.Service.Status = h.Service.Status with
        {
            Sites = [Site(new("http", "www.example.com", 80), new("https", "WWW.example.com", 443), new("https", "shop.example.com", 8443)), Site(new("http", null, 80), new("http", null, 8080)), Site(),
                Site([.. Enumerable.Range(0, 30).Select(i => new SiteBinding("http", $"s{i}.example.com", 80))])],
        };
        var page = await h.OpenAsync<OverviewViewModel>(PageId.Overview);
        Assert.Equal(["www.example.com, shop.example.com:8443", "Any name, Any name on port 8080", ""], page.Sites.Take(3).Select(s => s.Bindings));
        Assert.Equal("http://www.example.com:80|https://WWW.example.com:443|https://shop.example.com:8443".Replace("|", Environment.NewLine), page.Sites[0].AllBindings);
        Assert.Null(page.Sites[2].AllBindings);
        Assert.EndsWith("and 5 more", page.Sites[3].AllBindings);

        // The same answer again must not fill the list again: it would lose its selection and its place.
        var changes = 0;
        page.Sites.CollectionChanged += (_, _) => changes++;
        h.Service.Status = h.Service.Status with { Sites = [.. h.Service.Status.Sites.Select(s => s with { Bindings = [.. s.Bindings] })] };
        await h.Monitor.RefreshAsync();
        Assert.Equal(0, changes);
    });

    // --- bans

    [Fact]
    public Task Bans_are_filtered_by_every_word_and_keep_the_selection() => Run(async h =>
    {
        h.Service.Bans = [FakeService.Ban("203.0.113.7"), FakeService.Ban("203.0.113.8", "scan-secrets"), FakeService.Ban("198.51.100.9")];
        var page = await h.OpenAsync<BansViewModel>(PageId.Bans);
        Assert.Equal(3, page.Items.Count);
        page.Selected = page.Items[1];
        page.Filter = "203 SECRETS";
        Assert.Equal("203.0.113.8", Assert.Single(page.Items).Ip);
        Assert.Equal("203.0.113.8", page.Selected?.Ip);
        page.Filter = "nothing like it";
        Assert.Empty(page.Items);
        Assert.Equal(T.Get("Bans_NoMatch"), page.EmptyText);
        Assert.False(page.CopyMaskedCommand.CanExecute(null));
    });

    [Fact]
    public Task An_answer_that_comes_too_late_isnt_shown() => Run(async h =>
    {
        h.Service.Bans = [FakeService.Ban("203.0.113.7")];
        await h.Monitor.RefreshAsync();
        var late = new TaskCompletionSource();
        h.Service.Waits[ControlCommand.Bans] = late.Task;
        var page = h.Page<BansViewModel>(PageId.Bans);
        h.Main.Current = page;
        var first = page.LoadTask;
        await Task.Delay(20);
        h.Service.Waits.Remove(ControlCommand.Bans);
        h.Service.Bans = [FakeService.Ban("203.0.113.8"), FakeService.Ban("203.0.113.9")];
        page.Period = page.Periods[1];
        await page.LoadTask;
        late.SetResult();
        await first;
        Assert.Equal(2, page.Items.Count);
        Assert.False(page.IsLoading);
    });

    [Fact]
    public Task The_list_is_read_again_only_when_there_is_something_new() => Run(async h =>
    {
        var page = await h.OpenAsync<BansViewModel>(PageId.Bans);
        var before = h.Service.Of(ControlCommand.Bans).Count();
        await h.Monitor.RefreshAsync();
        await page.LoadTask;
        Assert.Equal(before, h.Service.Of(ControlCommand.Bans).Count());
        h.Service.Bans = [FakeService.Ban("203.0.113.7")];
        h.Service.Status = h.Service.Status with { ActiveBans = 1, BansToday = 1 };
        await h.Monitor.RefreshAsync();
        await page.LoadTask;
        Assert.Single(page.Items);
    });

    [Fact]
    public Task Lifting_all_bans_asks_first_and_copying_masks() => Run(async h =>
    {
        h.Service.Bans = [FakeService.Ban("203.0.113.7")];
        h.Service.Status = h.Service.Status with { ActiveBans = 1 };
        var page = await h.OpenAsync<BansViewModel>(PageId.Bans);
        h.Dialogs.Answer = false;
        await page.UnbanAllCommand.ExecuteAsync(null);
        Assert.Empty(h.Service.Of(ControlCommand.UnbanAll));
        h.Dialogs.Answer = true;
        await page.UnbanAllCommand.ExecuteAsync(null);
        Assert.Single(h.Service.Of(ControlCommand.UnbanAll));
        await page.LoadTask;
        page.CopyMaskedCommand.Execute(null);
        Assert.Contains("scan-php", h.Desktop.Copied);
        Assert.DoesNotContain("203.0.113.7", h.Desktop.Copied);
        Assert.False(h.Page<BansViewModel>(PageId.Observed).UnbanAllCommand.CanExecute(null));
    });

    [Fact]
    public Task A_ban_by_hand_shows_a_refusal_and_stays_open() => Run(async h =>
    {
        await h.Monitor.RefreshAsync();
        var dialog = new BanDialogViewModel(h.Services, "");
        var done = 0;
        dialog.Done += (_, _) => done++;
        Assert.False(dialog.BanCommand.CanExecute(null));
        dialog.Ip = "203.0.113";
        Assert.False(dialog.BanCommand.CanExecute(null));
        Assert.NotEmpty(dialog.Hint);
        dialog.Ip = " 203.0.113.7 ";
        h.Service.Refuses = ServiceMessage.Of("Error_BanNeverBan", "203.0.113.7");
        await dialog.BanCommand.ExecuteAsync(null);
        Assert.Equal((0, true), (done, dialog.Error.Contains("never-ban list")));
        h.Service.Refuses = null;
        dialog.Length = dialog.Lengths[^1];
        (dialog.Amount, dialog.Unit) = (366, dialog.Units[2]);
        Assert.False(dialog.BanCommand.CanExecute(null));
        dialog.Amount = 90;
        await dialog.BanCommand.ExecuteAsync(null);
        Assert.Equal((1, "", "203.0.113.7", 90L * 86400), (done, dialog.Error, h.Service.Asked.Last(a => a.Command == ControlCommand.Ban).Ip, h.Service.Asked.Last(a => a.Command == ControlCommand.Ban).Seconds));
    });

    // --- rules

    [Fact]
    public Task Switching_a_rule_on_shows_first_what_it_found() => Run(async h =>
    {
        h.Service.Impact = new RuleImpact("scan-php", FakeService.Start, 2, 1, [new ImpactEntry("203.0.113.7", FakeService.Start, FakeService.Start, 3, "W3SVC1", "GET /a.php -> 404", false),
            new ImpactEntry("198.51.100.7", FakeService.Start, FakeService.Start, 1, "W3SVC1", "GET /b.php -> 404", true)]);
        var page = await h.OpenAsync<RulesViewModel>(PageId.Rules);
        ImpactDialogViewModel? shown = null;
        h.Dialogs.OnImpact = vm => { shown = vm; return false; };
        var rule = page.Groups[0].Rules[0];
        rule.Enforced = true;
        await rule.Switching;
        Assert.Equal((true, 2, StatusKind.Warning), (shown!.AsksToEnforce, shown.Rows.Count, shown.Kind));
        Assert.Empty(h.Service.Of(ControlCommand.SetEnforced));
        Assert.False(rule.Enforced);

        h.Dialogs.OnImpact = _ => true;
        rule.Enforced = true;
        await rule.Switching;
        Assert.True(page.Groups[0].Rules[0].Enforced);

        shown = null;
        h.Dialogs.OnImpact = vm => { shown = vm; return true; };
        rule = page.Groups[0].Rules[0];
        rule.Enforced = false; // the safe direction doesn't ask
        await rule.Switching;
        Assert.Null(shown);
        Assert.False(page.Groups[0].Rules[0].Enforced);
    });

    [Fact]
    public Task What_a_rule_found_warns_of_shared_addresses() => Run(async h =>
    {
        await h.Monitor.RefreshAsync();
        var since = DateTime.UtcNow.AddDays(-9);
        ImpactEntry Entry(string ip, bool isProtected, bool isShared) => new(ip, since, since, 1, "W3SVC1", "GET /a.php -> 404", isProtected, isShared);
        ImpactDialogViewModel Show(int shared, DateTime? sharedSince, params ImpactEntry[] entries) =>
            new(h.Services, FakeService.Rule("a"), new RuleImpact("a", since, entries.Length, entries.Count(e => e.Protected), entries, shared, sharedSince), true);

        var found = Show(1, since, Entry("198.51.100.1", false, true), Entry("198.51.100.2", true, true), Entry("203.0.113.7", false, false));
        Assert.Equal(T.Get("Common_SharedFound_One"), found.SharedText);
        Assert.Equal([T.Get("Common_Shared"), T.Get("Impact_Protected"), ""], found.Rows.Select(r => r.Note));
        Assert.True(found.AsksToEnforce); // a hint, it stops nobody

        // Recognised later than the list begins: that is said, with and without one.
        var later = since.AddDays(3);
        Assert.Equal(T.Get("Impact_SharedSince", T.Time(later)), Show(0, later, Entry("203.0.113.7", false, false)).SharedText);
        Assert.Equal(T.Get("Common_SharedFound_Many", "2") + " " + T.Get("Impact_SharedSince", T.Time(later)), Show(2, later, Entry("198.51.100.1", false, true), Entry("198.51.100.3", false, true)).SharedText);

        // Not known is said, and nothing at all about a list without addresses.
        Assert.Equal(T.Get("Impact_SharedUnknown"), Show(0, null, Entry("203.0.113.7", false, false)).SharedText);
        Assert.Equal("", Show(0, null).SharedText);
        Assert.Equal("", Show(0, since, Entry("203.0.113.7", false, false)).SharedText);
    });

    /// <summary>Without the note, an address without a mark looks like that of one visitor.</summary>
    [Fact]
    public Task What_a_rule_found_says_when_marks_can_be_missing() => Run(async h =>
    {
        await h.Monitor.RefreshAsync();
        var since = DateTime.UtcNow.AddDays(-9);
        string Show(double hoursAgo, params bool[] shared) => new ImpactDialogViewModel(h.Services, FakeService.Rule("a"), new RuleImpact("a", since, shared.Length, 0,
            [.. shared.Select((s, i) => new ImpactEntry($"203.0.113.{i}", since, since, 1, "W3SVC1", "GET /a.php -> 404", false, s))], shared.Count(s => s), since, DateTime.UtcNow.AddHours(-hoursAgo)), true).SharedText;

        var note = T.Get("Impact_SharedMissing", "|").Split('|')[1];
        Assert.EndsWith(note, Show(1, false));
        Assert.StartsWith(T.Get("Common_SharedFound_One"), Show(23, true, false));
        Assert.EndsWith(note, Show(23, true, false));
        Assert.Equal("", Show(25, false)); // a day is counted
        Assert.Equal(T.Get("Common_SharedFound_One"), Show(1, true)); // none lacks it
        Assert.Equal("", Show(1)); // no address
    });

    [Fact]
    public Task A_rule_that_found_nobody_isnt_called_safe() => Run(async h =>
    {
        await h.Monitor.RefreshAsync();
        var nothing = new ImpactDialogViewModel(h.Services, FakeService.Rule("a"), new RuleImpact("a", DateTime.UtcNow.AddDays(-9), 0, 0, []), true);
        Assert.Equal((StatusKind.Info, T.Get("Impact_Nothing")), (nothing.Kind, nothing.Summary));
        var fresh = new ImpactDialogViewModel(h.Services, FakeService.Rule("a"), new RuleImpact("a", DateTime.UtcNow.AddHours(-1), 0, 0, []), true);
        Assert.NotEqual(nothing.Since[..30], fresh.Since[..30]);
    });

    // --- never-ban list

    [Fact]
    public Task The_never_ban_list_is_changed_after_a_question() => Run(async h =>
    {
        h.Service.Status = h.Service.Status with { Skipped = [new SkippedBan("198.51.100.7", "scan-php", Skip.NeverBan, FakeService.Start, 4)] };
        var page = await h.OpenAsync<NeverBanViewModel>(PageId.NeverBan);
        Assert.Contains("198.51.100.7", Assert.Single(page.Items).Stopped);
        foreach (var bad in new[] { "", "203.0.113", "office", "*.example.com" })
        {
            page.NewEntry = bad;
            Assert.False(page.AddCommand.CanExecute(null));
        }
        page.NewEntry = "0.0.0.0/0";
        await page.AddCommand.ExecuteAsync(null);
        Assert.Contains(T.Get("NeverBan_AddWide"), h.Dialogs.Shown[^1]);
        page.NewEntry = "office.example.com";
        await page.AddCommand.ExecuteAsync(null);
        Assert.Equal(["198.51.100.0/24", "0.0.0.0/0", "office.example.com"], h.Service.Settings.NeverBan);
        Assert.Equal("", page.NewEntry);

        page.Selected = page.Items[0];
        h.Dialogs.Answer = false;
        await page.RemoveCommand.ExecuteAsync(null);
        Assert.Contains("198.51.100.7", h.Dialogs.Shown[^1]); // the entry is needed: the question says so
        Assert.Equal(3, h.Service.Settings.NeverBan.Count);
        h.Dialogs.Answer = true;
        await page.RemoveCommand.ExecuteAsync(null);
        Assert.Equal(["0.0.0.0/0", "office.example.com"], h.Service.Settings.NeverBan);
    });

    [Fact]
    public Task Names_can_be_looked_up_again_when_the_list_has_some() => Run(async h =>
    {
        var page = await h.OpenAsync<NeverBanViewModel>(PageId.NeverBan);
        Assert.False(page.LookUpCommand.CanExecute(null)); // only a range
        page.NewEntry = "office.example.com";
        await page.AddCommand.ExecuteAsync(null);
        Assert.True(page.LookUpCommand.CanExecute(null));
        h.Service.Status = h.Service.Status with { ProtectedNames = [new ProtectedName("office.example.com", ["203.0.113.8"])] };
        await page.LookUpCommand.ExecuteAsync(null);
        Assert.Single(h.Service.Of(ControlCommand.LookUpNames));
        Assert.Equal(T.Get("NeverBan_NameNow", "203.0.113.8"), page.Items.Single(i => i.Entry == "office.example.com").Detail);
        h.Service.Down = Unavailable.NotRunning;
        await h.Monitor.RefreshAsync();
        Assert.False(page.LookUpCommand.CanExecute(null));
    });

    [Fact]
    public Task The_license_can_be_read_without_the_service() => Run(async h =>
    {
        h.Service.Down = Unavailable.NotRunning;
        var page = await h.OpenAsync<SettingsViewModel>(PageId.Settings);
        Assert.Contains("one server", page.LicenseText);
        Assert.Contains("Apache License 2.0", page.NoticesText);
        Assert.Matches(@"^LogBouncer \d+\.\d+\.\d+\S*\. Copyright \S+ 2026 \w+", page.About);
        Assert.Contains(page.About[(page.About.LastIndexOf("2026", StringComparison.Ordinal))..], page.LicenseText); // the same name in both
    });

    [Fact]
    public Task Busy_callers_are_found_with_the_ones_a_rule_would_ban_first() => Run(async h =>
    {
        var folder = Directory.CreateTempSubdirectory("logbouncer-app-tests-");
        try
        {
            var site = Directory.CreateDirectory(Path.Combine(folder.FullName, "W3SVC6")).FullName;
            var start = DateTime.UtcNow.AddHours(-9);
            string Line(int minute, string ip, string uri) => $"{start.AddMinutes(minute):yyyy-MM-dd HH:mm:ss} GET {uri} key=SECRET {ip} - 200 0 0";
            File.WriteAllLines(Path.Combine(site, "u_ex.log"), ["#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status",
                .. Enumerable.Range(0, 500).SelectMany(i => new[] { Line(i, "203.0.113.50", "/api"), Line(i, "203.0.113.60", i is 100 ? "/our/trap" : "/feed"), Line(i, "198.51.100.5", "/pay") })]);
            // An own rule counts as well.
            h.Service.Files["shop.json"] = """{ "rules": [ { "id": "trap", "match": { "field": "uri", "equals": "/our/trap" }, "trigger": { "count": 1, "window": "5m" } } ] }""";
            var page = await h.OpenAsync<NeverBanViewModel>(PageId.NeverBan);
            h.Desktop.Folder = folder.FullName;
            page.Callers.ChooseFolderCommand.Execute(null);
            await page.Callers.ScanCommand.ExecuteAsync(null);
            Assert.Equal(["203.0.113.60", "198.51.100.5", "203.0.113.50"], page.Callers.Items.Select(i => i.Ip).Take(1).Concat(page.Callers.Items.Select(i => i.Ip).Skip(1).Order(StringComparer.Ordinal)));
            Assert.Equal("trap", page.Callers.Items[0].WouldBan);
            Assert.True(Assert.Single(page.Callers.Items, i => i.Ip == "198.51.100.5").IsProtected);

            page.Callers.Selected = page.Callers.Items[0];
            await page.Callers.ShowCallerCommand.ExecuteAsync(null);
            Assert.Contains(h.Dialogs.Caller!.Paths, p => p.Text == "/feed?key=*");
            await page.Callers.NeverBanCommand.ExecuteAsync(null);
            Assert.Contains("203.0.113.60", h.Service.Settings.NeverBan);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    });

    // --- settings

    [Fact]
    public Task Settings_are_a_draft_until_they_are_saved() => Run(async h =>
    {
        var page = await h.OpenAsync<SettingsViewModel>(PageId.Settings);
        Assert.Equal((50L, false, false), (page.BrakeBans, page.IsChanged, page.SaveCommand.CanExecute(null)));
        page.BrakeBans = 600;
        Assert.False(page.SaveCommand.CanExecute(null)); // more than the limit that stops everything
        page.BrakeExploitBans = 900;
        page.OtherFirewall = true;
        Assert.True(h.Main.RequiresCloseConfirmation());
        h.Main.Current = h.Main.Pages[0];
        h.Main.Current = page; // the draft is still there
        await page.LoadTask;
        Assert.Equal(600, page.BrakeBans);

        h.Service.Refuses = ServiceMessage.Of("Error_Changed", "settings.json");
        await page.SaveCommand.ExecuteAsync(null);
        Assert.True(page.IsChanged);
        Assert.Contains("changed meanwhile", h.Dialogs.Shown[^1]);
        h.Service.Refuses = null;
        await page.SaveCommand.ExecuteAsync(null);
        Assert.False(page.IsChanged);
        var saved = Assert.Single(h.Service.Of(ControlCommand.SaveSettings).Skip(1));
        Assert.Equal((600, 900, true, "r1"), (saved.Settings!.Brake.Bans, saved.Settings.Brake.ExploitBans, saved.Settings.OtherFirewall, saved.Revision));
        Assert.Equal(["198.51.100.0/24"], saved.Settings.NeverBan); // what this page doesn't show stays
    });

    [Fact]
    public Task Another_theme_is_remembered() => Run(h =>
    {
        var page = h.Main.SettingsPage;
        var changed = 0;
        page.ThemeChanged += (_, _) => changed++;
        page.Theme = page.Themes.First(t => t.Theme == AppTheme.Dark);
        Assert.Equal((1, AppTheme.Dark), (changed, h.Desktop.Saved!.Theme));
        return Task.CompletedTask;
    });

#if DEBUG
    /// <summary>The real watcher behind the real pipe: what the app shows is what the service really answers.</summary>
    [Fact]
    public Task Everything_works_over_the_real_pipe() => SingleThreadContext.RunAsync(async () =>
    {
        using var demo = await DemoService.StartAsync("running");
        using var stop = new CancellationTokenSource();
        var (name, me) = ("logbouncer-app-test-" + Guid.NewGuid().ToString("N"), System.Security.Principal.WindowsIdentity.GetCurrent().User!);
        var server = new ControlPipeServer(name, demo.AskAsync, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance) { AlsoAllow = me }.RunAsync(stop.Token);
        var (dialogs, desktop) = (new FakeDialogs(), new FakeDesktop());
        var services = new AppServices(new PipeServiceClient(new ControlPipeClient(name) { AlsoTrust = me }), dialogs, desktop, desktop, desktop, demo);
        var main = new MainViewModel(services);
        await services.Monitor.RefreshAsync();
        Assert.Equal(ServiceState.Attention, services.Monitor.State);

        var bans = (BansViewModel)main.Pages[1];
        main.Current = bans;
        await bans.LoadTask;
        var before = bans.Items.Count;
        Assert.True(before > 0);
        var ban = new BanDialogViewModel(services, "203.0.113.250");
        await ban.BanCommand.ExecuteAsync(null);
        Assert.Equal("", ban.Error);
        // The new status starts another load by itself, so there can be two.
        await services.Monitor.RefreshAsync();
        while (bans.IsLoading) await bans.LoadTask;
        Assert.Equal(before + 1, bans.Items.Count);

        var rules = (RulesViewModel)main.Pages[3];
        main.Current = rules;
        await rules.LoadTask;
        var trap = rules.Groups.SelectMany(g => g.Rules).Single(r => r.Id == "robot-trap");
        trap.Enforced = true;
        await trap.Switching;
        Assert.True(rules.Groups.SelectMany(g => g.Rules).Single(r => r.Id == "robot-trap").Enforced);
        Assert.Empty(dialogs.Shown);

        // Customize a rule that bans, change it, try it, save it: it observes. Delete the file: the built-in one is back.
        RuleItem Secrets() => rules.Groups.SelectMany(g => g.Rules).Single(r => r.Id == "scan-secrets");
        Assert.True(Secrets().Enforced);
        Secrets().EditCommand.Execute(null);
        var editor = rules.Editor;
        editor.Selected!.Text = editor.Selected.Text.Replace("\"count\": 2", "\"count\": 1");
        await editor.Checking;
        Assert.Contains("scan-secrets", editor.ObservingText);
        editor.TryCommand.Execute(null);
        var tester = (TesterViewModel)main.Current;
        await tester.LoadTask;
        await tester.Test.ScanCommand.ExecuteAsync(null);
        Assert.True(Assert.Single(tester.Test.Rules).Triggers > 0);
        Assert.Contains(tester.Test.Items, i => i.Evidence.Contains("/.env"));
        main.Current = rules;
        await rules.LoadTask;
        await editor.SaveCommand.ExecuteAsync(null);
        Assert.Contains("Try them in the Tester", services.Status.Text);
        Assert.Equal((RuleOrigin.Replaced, false, 1), (Secrets().Rule.Origin, Secrets().Enforced, Secrets().Rule.Count));
        Assert.Equal("scan-secrets.json", editor.Selected!.Name);
        await editor.DeleteCommand.ExecuteAsync(null);
        Assert.Contains("scan-secrets", Assert.Single(dialogs.Shown));
        Assert.Equal((RuleOrigin.BuiltIn, false), (Secrets().Rule.Origin, Secrets().Enforced));
        Assert.Contains("// payment provider", File.ReadAllText(Path.Combine(demo.Folder, "data", "settings.json")));
        await stop.CancelAsync();
        await server.WaitAsync(TimeSpan.FromSeconds(10));
    });
#endif
}
