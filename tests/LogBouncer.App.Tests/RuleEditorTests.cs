using LogBouncer.App.Services;
using LogBouncer.App.ViewModels;
using LogBouncer.Core.Control;
using LogBouncer.Core.Rules;

namespace LogBouncer.App.Tests;

public sealed class RuleEditorTests
{
    private const string Shop = """
        {
          "version": 1,
          // ours
          "rules": [
            { "id": "trap", "match": { "field": "uri", "equals": "/trap" }, "trigger": { "count": 1, "window": "5m" } }
          ]
        }
        """;

    private static Task Run(Func<Harness, Task> test) => SingleThreadContext.RunAsync(() => test(new Harness()));

    private static async Task<RuleEditorViewModel> OpenAsync(Harness h)
    {
        await h.OpenAsync<RulesViewModel>(PageId.Rules);
        await h.Editor.Checking;
        return h.Editor;
    }

    private static async Task TypeAsync(RuleEditorViewModel editor, string text)
    {
        editor.Selected!.Text = text;
        await editor.Checking;
    }

    [Fact]
    public Task Says_what_is_wrong_and_where_while_typing() => Run(async h =>
    {
        h.Service.Files["shop.json"] = Shop;
        var editor = await OpenAsync(h);
        Assert.Equal(("shop.json", false, StatusKind.Success, T.Get("Editor_Good_One")), (editor.Selected!.Title, editor.SaveCommand.CanExecute(null), editor.CheckKind, editor.CheckText));

        await TypeAsync(editor, Shop.Replace("equals", "equalz"));
        var problem = Assert.Single(editor.Problems);
        Assert.Equal((5, StatusKind.Error), (problem.Line, problem.Kind));
        Assert.Contains("equalz", problem.Text);
        Assert.False(editor.SaveCommand.CanExecute(null));
        Assert.False(editor.TryCommand.CanExecute(null));
        editor.SelectedProblem = problem;
        Assert.Equal(5, editor.GoToLine);

        await TypeAsync(editor, Shop.Replace("/trap", "%41"));
        Assert.Equal(StatusKind.Warning, Assert.Single(editor.Problems).Kind);
        Assert.True(editor.SaveCommand.CanExecute(null)); // a warning doesn't stop it
        await TypeAsync(editor, Shop);
        Assert.Empty(editor.Problems);
        Assert.False(editor.SaveCommand.CanExecute(null)); // as it was
    });

    [Fact]
    public Task Only_the_last_text_counts() => Run(async h =>
    {
        h.Service.Files["shop.json"] = Shop;
        var editor = await OpenAsync(h);
        editor.Selected!.Text = "{ oops";
        var first = editor.Checking;
        editor.Selected.Text = Shop + " ";
        await Task.WhenAll(first, editor.Checking);
        Assert.Empty(editor.Problems);
        Assert.False(editor.HasErrors);
    });

    [Fact]
    public Task A_draft_stays_until_it_is_saved() => Run(async h =>
    {
        h.Service.Files["shop.json"] = Shop;
        h.Service.Files["zoo.json"] = Shop.Replace("trap", "zoo");
        var editor = await OpenAsync(h);
        Assert.False(h.Main.RequiresCloseConfirmation());
        await TypeAsync(editor, Shop.Replace("/trap", "/trap2").Replace("\"id\"", "\"mode\": \"enforce\", \"id\""));
        Assert.Contains("trap", editor.ObservingText);
        Assert.True(h.Main.RequiresCloseConfirmation());
        h.Main.ConfirmClose();
        Assert.Contains("shop.json", h.Dialogs.Shown[^1]);

        editor.Selected = editor.Files[1];
        h.Main.Current = h.Main.Pages[0];
        await h.OpenAsync<RulesViewModel>(PageId.Rules);
        Assert.Equal("zoo.json", editor.Selected.Name);
        editor.Selected = editor.Files[0];
        await editor.Checking;
        Assert.Contains("/trap2", editor.Selected.Text);

        await editor.SaveCommand.ExecuteAsync(null);
        Assert.Contains("/trap2", h.Service.Files["shop.json"]);
        // The service changed the mode: that is the text now, and no draft.
        Assert.Contains("\"mode\": \"observe\"", editor.Selected!.Text);
        Assert.Equal((false, false, ""), (editor.Selected.IsChanged, h.Main.RequiresCloseConfirmation(), editor.ObservingText));
        Assert.Equal((StatusKind.Success, false), (h.Services.Status.Kind, editor.IsSaving));
        // It can be saved again right away.
        await TypeAsync(editor, editor.Selected.Text.Replace("/trap2", "/trap3"));
        await editor.SaveCommand.ExecuteAsync(null);
        Assert.Contains("/trap3", h.Service.Files["shop.json"]);
    });

    [Fact]
    public Task Another_administrators_change_isnt_overwritten() => Run(async h =>
    {
        h.Service.Files["shop.json"] = Shop;
        var editor = await OpenAsync(h);
        await TypeAsync(editor, Shop.Replace("/trap", "/mine"));
        h.Service.Files["shop.json"] = Shop.Replace("/trap", "/theirs");
        await editor.SaveCommand.ExecuteAsync(null);
        Assert.Contains("changed meanwhile", h.Dialogs.Shown[^1]);
        Assert.True(editor.Selected!.IsOutdated);
        Assert.Contains("/mine", editor.Selected.Text);
        Assert.Contains("/theirs", h.Service.Files["shop.json"]);

        h.Dialogs.Answer = false;
        editor.RevertCommand.Execute(null);
        Assert.Contains("/mine", editor.Selected.Text);
        h.Dialogs.Answer = true;
        editor.RevertCommand.Execute(null);
        Assert.Equal((h.Service.Files["shop.json"], false, false), (editor.Selected.Text, editor.Selected.IsOutdated, editor.Selected.IsChanged));

        // Deleted by somebody else: a draft stays, a file without one goes.
        await TypeAsync(editor, Shop.Replace("/trap", "/mine"));
        h.Service.Files.Clear();
        await h.OpenAsync<RulesViewModel>(PageId.Rules);
        h.Main.Current.Reload();
        await h.Main.Current.LoadTask;
        Assert.True(Assert.Single(editor.Files).IsOutdated);
        editor.RevertCommand.Execute(null);
        Assert.Empty(editor.Files);
        Assert.Equal(T.Get("Editor_Empty"), editor.EmptyText);
    });

    [Fact]
    public Task Customize_makes_a_file_and_edit_opens_it() => Run(async h =>
    {
        var editor = await OpenAsync(h);
        var page = h.Page<RulesViewModel>(PageId.Rules);
        Assert.Equal(T.Get("Editor_Empty"), editor.EmptyText);
        var rule = page.Groups.SelectMany(g => g.Rules).Single(r => r.Id == "scan-php");
        Assert.Equal(T.Get("Rules_Customize"), rule.EditText);
        rule.EditCommand.Execute(null);
        rule.EditCommand.Execute(null); // the same draft again
        await editor.Checking;
        Assert.True(page.ShowsEditor);
        var file = Assert.Single(editor.Files);
        Assert.Equal(("scan-php.json", true, false), (file.Name, file.IsNew, editor.HasErrors));
        Assert.Contains("\"id\": \"scan-php\"", file.Text);
        await editor.SaveCommand.ExecuteAsync(null);
        Assert.Equal(["scan-php.json"], h.Service.Files.Keys);
        Assert.False(editor.Selected!.IsNew);

        h.Service.Files["shop.json"] = Shop;
        h.Service.Rules.Add(FakeService.Rule("trap", "shop") with { Origin = RuleOrigin.Own, File = "shop.json" });
        await h.OpenAsync<RulesViewModel>(PageId.Rules);
        h.Main.Current.Reload();
        await h.Main.Current.LoadTask;
        rule = page.Groups.SelectMany(g => g.Rules).Single(r => r.Id == "trap");
        Assert.Equal(T.Get("Rules_Edit"), rule.EditText);
        rule.EditCommand.Execute(null);
        Assert.Equal(("shop.json", 5), (editor.Selected!.Name, editor.GoToLine));
    });

    [Fact]
    public Task New_files_need_a_good_name_and_examples_fit_in() => Run(async h =>
    {
        h.Service.Files["shop.json"] = Shop;
        var editor = await OpenAsync(h);
        editor.NewCommand.Execute(null);
        await editor.Checking;
        Assert.Equal(("my-rules.json", false), (editor.Selected!.Name, editor.HasErrors));
        foreach (var (name, hint) in new[] { ("..\\x.json", "Editor_NameInvalid"), ("SHOP.json", "Editor_NameTaken"), ("x", "Editor_NameInvalid") })
        {
            editor.Selected.Name = name;
            await editor.Checking;
            Assert.Equal(T.Get(hint), editor.NameHint);
            Assert.False(editor.SaveCommand.CanExecute(null));
        }
        editor.Selected.Name = "more.json";
        foreach (var example in editor.Examples)
        {
            editor.Example = example;
            editor.InsertCommand.Execute(null);
        }
        await editor.Checking;
        Assert.Equal(T.Get("Editor_Good_Many", 7), editor.CheckText);
        Assert.Contains("trap-page-2", editor.Selected.Text);
        await editor.SaveCommand.ExecuteAsync(null);
        Assert.Equal(["more.json", "shop.json"], h.Service.Files.Keys);

        await TypeAsync(editor, "{ oops");
        editor.InsertCommand.Execute(null);
        Assert.Equal(("{ oops", StatusKind.Error), (editor.Selected.Text, h.Services.Status.Kind));
    });

    [Fact]
    public Task Deleting_says_which_rules_go_and_come_back() => Run(async h =>
    {
        h.Service.Files["shop.json"] = Shop.Replace("]", ", { \"id\": \"scan-php\", \"match\": { \"field\": \"uri\", \"equals\": \"/x\" }, \"trigger\": { \"count\": 1, \"window\": \"5m\" } } ]");
        var editor = await OpenAsync(h);
        h.Dialogs.Answer = false;
        await editor.DeleteCommand.ExecuteAsync(null);
        Assert.Contains(T.Get("Editor_DeleteGone", "trap"), h.Dialogs.Shown[^1]);
        Assert.Contains(T.Get("Editor_DeleteBack", "scan-php"), h.Dialogs.Shown[^1]);
        Assert.Single(h.Service.Files);
        h.Dialogs.Answer = true;
        await editor.DeleteCommand.ExecuteAsync(null);
        Assert.Empty(h.Service.Files);
        Assert.Empty(editor.Files);
    });

    [Fact]
    public Task Line_ends_stay_as_they_are_in_the_file() => Run(async h =>
    {
        h.Service.Files["shop.json"] = Shop.Replace("\r\n", "\n");
        var editor = await OpenAsync(h);
        await TypeAsync(editor, editor.Selected!.Text.Replace("// ours", "// ours\r\n  // typed"));
        await editor.SaveCommand.ExecuteAsync(null);
        Assert.Contains("// ours\n  // typed\n", h.Service.Files["shop.json"]);
    });

    // --- Tester

    private static string Logs(Action<Action<int, string, string>> write)
    {
        var folder = Directory.CreateTempSubdirectory("logbouncer-app-tests-").FullName;
        var site = Directory.CreateDirectory(Path.Combine(folder, "W3SVC6")).FullName;
        var start = DateTime.UtcNow.AddHours(-9);
        var lines = new List<(int Minute, string Line)>();
        write((minute, ip, uri) => lines.Add((minute, $"{start.AddMinutes(minute):yyyy-MM-dd HH:mm:ss} GET {uri} key=SECRET {ip} - 200 0 0")));
        File.WriteAllLines(Path.Combine(site, "u_ex.log"), ["#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status", .. lines.OrderBy(l => l.Minute).Select(l => l.Line)]);
        return folder;
    }

    [Fact]
    public Task The_Tester_marks_shared_addresses() => Run(async h =>
    {
        // A provider with 7 phones for 5 hours, and one attacker. The first log holds the browser, the second doesn't.
        var folder = Directory.CreateTempSubdirectory("logbouncer-app-tests-").FullName;
        try
        {
            var start = DateTime.UtcNow.AddHours(-9);
            var lines = Enumerable.Range(0, 60).Select(i => (Minute: i * 5, Ip: "203.0.113.20", Uri: "/", Agent: $"Mozilla/5.0+(Phone+{i % 7})", Status: 200))
                .Concat(Enumerable.Range(0, 5).Select(i => (Minute: 299, Ip: "203.0.113.20", Uri: $"/{i}.php", Agent: "Mozilla/5.0", Status: 404)))
                .Concat(Enumerable.Range(0, 5).Select(i => (Minute: 300, Ip: "203.0.113.7", Uri: $"/{i}.php", Agent: "Mozilla/5.0", Status: 404))).OrderBy(l => l.Minute).ToArray();
            void Write(bool withBrowser) => File.WriteAllLines(Path.Combine(folder, "u_ex.log"), [$"#Fields: date time cs-method cs-uri-stem c-ip {(withBrowser ? "cs(User-Agent) " : "")}sc-status",
                .. lines.Select(l => $"{start.AddMinutes(l.Minute):yyyy-MM-dd HH:mm:ss} GET {l.Uri} {l.Ip} {(withBrowser ? l.Agent + " " : "")}{l.Status}")]);
            Write(withBrowser: true);
            var page = await h.OpenAsync<TesterViewModel>(PageId.Tester);
            await page.LoadTask;
            var test = page.Test;
            h.Desktop.Folder = folder;
            test.ChooseFolderCommand.Execute(null);
            test.Subject = test.Subjects.Single(s => s is { Kind: SubjectKind.Rule, Name: "scan-php" });
            await test.ScanCommand.ExecuteAsync(null);
            Assert.Equal([("203.0.113.20", T.Get("Common_Shared")), ("203.0.113.7", "")], test.Items.Select(i => (i.Ip, i.Note)));
            Assert.Equal(T.Get("Common_SharedFound_One"), test.SteadyText);

            Write(withBrowser: false);
            await test.ScanCommand.ExecuteAsync(null);
            Assert.All(test.Items, i => Assert.Equal("", i.Note));
            Assert.Equal((2, T.Get("Test_SharedUnknown")), (test.Items.Count, test.SteadyText));
        }
        finally { Directory.Delete(folder, recursive: true); }
    });

    [Fact]
    public Task The_Tester_tries_a_draft_before_it_counts() => Run(async h =>
    {
        var folder = Logs(add =>
        {
            for (var i = 0; i < 500; i++) add(i, "203.0.113.60", i == 100 ? "/mine" : "/feed"); // calls all day
            add(5, "203.0.113.7", "/mine");
            add(6, "203.0.113.8", "/trap");
            add(7, "198.51.100.5", "/mine"); // on the never-ban list
            add(8, "203.0.113.9", "/off");
        });
        try
        {
            h.Service.Files["shop.json"] = Shop;
            h.Service.Rules.Add(FakeService.Rule("ssh-guess", "login"));
            var editor = await OpenAsync(h);
            await TypeAsync(editor, Shop.Replace("/trap", "/mine").Replace("\"id\": \"trap\"", "\"id\": \"trap\", \"enabled\": false"));
            var page = h.Page<TesterViewModel>(PageId.Tester);
            editor.TryCommand.Execute(null);
            await page.LoadTask;
            Assert.Same(page, h.Main.Current);
            var test = page.Test;
            Assert.Equal((SubjectKind.File, "shop.json", T.Get("Test_Draft", "shop.json")), (test.Subject!.Kind, test.Subject.Name, test.Subject.Text));
            Assert.Equal((T.Get("Test_NotYet"), ""), (test.Summary, test.Tested));

            h.Desktop.Folder = folder;
            test.ChooseFolderCommand.Execute(null);
            await test.ScanCommand.ExecuteAsync(null);
            Assert.Equal(("trap", 3L, 3), (Assert.Single(test.Rules).Id, test.Rules[0].Hits, test.Rules[0].Ips));
            Assert.Equal(["203.0.113.60", "203.0.113.7", "198.51.100.5"], test.Items.Select(i => i.Ip)); // the steady one first
            Assert.Equal((true, T.Get("Test_Steady")), (test.Items[0].IsSteady, test.Items[0].Note));
            Assert.Equal(T.Get("Test_SteadyFound_One"), test.SteadyText); // the browser is logged, and nobody is shared
            Assert.NotEmpty(test.Items[2].Protection);
            Assert.DoesNotContain(test.Items, i => i.Evidence.Contains("SECRET"));
            Assert.Contains("GET /mine?key=* -> 200", test.Items[1].Evidence);
            Assert.Contains("shop.json", test.Tested);
            Assert.Matches("Requests read: 504, from 5 addresses, since .*[0-9]", test.Summary);

            test.Selected = test.Items[0];
            await test.ShowCallerCommand.ExecuteAsync(null);
            Assert.Equal("203.0.113.60", h.Dialogs.Caller!.Ip);
            await test.NeverBanCommand.ExecuteAsync(null);
            Assert.Contains("203.0.113.60", h.Service.Settings.NeverBan);
            Assert.Equal(T.Get("Callers_Protected"), test.Items[0].Note);

            // The rule as the service has it, the changed one stays out.
            test.Subject = test.Subjects.Single(s => s is { Kind: SubjectKind.Rule, Name: "scan-php" });
            await test.ScanCommand.ExecuteAsync(null);
            Assert.Equal(("scan-php", 0L), (Assert.Single(test.Rules).Id, test.Rules[0].Hits));
            Assert.Empty(test.Items);
            Assert.StartsWith("Nobody", test.Summary);
            var tested = test.Tested;
            test.Subject = test.Subjects.Single(s => s is { Kind: SubjectKind.Rule, Name: "ssh-guess" });
            await test.ScanCommand.ExecuteAsync(null);
            Assert.Contains("reads the event logs of this server", h.Services.Status.Text); // and not "nobody"
            Assert.Equal(tested, test.Tested);
            test.Subject = test.Subjects[0];
            await test.ScanCommand.ExecuteAsync(null);
            Assert.True(test.Rules.Count > 15);
            Assert.DoesNotContain(test.Rules, t => t.Id == "ssh-guess");
            Assert.Contains(test.Warnings, w => w.StartsWith("Rules left out", StringComparison.Ordinal));
            Assert.Equal(["203.0.113.8"], test.Items.Select(i => i.Ip));

            // Broken since: said, and the old result stays.
            editor.Selected!.Text = "{ oops";
            test.Subject = test.Subjects.Single(s => s.Kind == SubjectKind.File);
            await test.ScanCommand.ExecuteAsync(null);
            Assert.Equal(StatusKind.Error, h.Services.Status.Kind);
            Assert.Contains("shop.json, line 1", h.Services.Status.Text);
            Assert.True(test.Rules.Count > 15);
            await editor.Checking;
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    });

    [Fact]
    public Task A_test_can_be_stopped() => Run(async h =>
    {
        var folder = Logs(add => { for (var i = 0; i < 120_000; i++) add(i / 240, "203.0.113.60", "/feed"); });
        try
        {
            var page = await h.OpenAsync<TesterViewModel>(PageId.Tester);
            h.Desktop.Folder = folder;
            page.Test.ChooseFolderCommand.Execute(null);
            Assert.False(page.Test.StopCommand.CanExecute(null));
            page.Test.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(ScanViewModel.IsScanning) && page.Test.IsScanning) page.Test.StopCommand.Execute(null);
            };
            await page.Test.ScanCommand.ExecuteAsync(null);
            Assert.Equal((false, "", ""), (page.Test.IsScanning, page.Test.Tested, page.Test.Progress));
            Assert.Equal(T.Get("Callers_Stopped"), h.Services.Status.Text);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    });

    [Fact]
    public Task Broken_rule_files_stop_a_scan_with_the_wrong_rules() => Run(async h =>
    {
        h.Service.Files["shop.json"] = "{ oops";
        var callers = (await h.OpenAsync<NeverBanViewModel>(PageId.NeverBan)).Callers;
        await callers.ScanCommand.ExecuteAsync(null);
        Assert.Equal((T.Get("Test_RulesBroken"), T.Get("Callers_NotYet")), (h.Services.Status.Text, callers.Summary));
        // The file can be opened and repaired.
        var editor = await OpenAsync(h);
        Assert.True(editor.HasErrors);
        await TypeAsync(editor, Shop);
        await editor.SaveCommand.ExecuteAsync(null);
        Assert.Equal(Shop, h.Service.Files["shop.json"]);
    });
}
