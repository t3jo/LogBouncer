using CommunityToolkit.Mvvm.ComponentModel;
using LogBouncer.App.Models;
using LogBouncer.App.Services;
using LogBouncer.Core.Control;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;

namespace LogBouncer.App.ViewModels;

public enum SubjectKind { All, Chosen, File, Rule }

/// <summary>What is tested.</summary>
/// <param name="Name">The file's name or the rule's id.</param>
public sealed record TestSubject(SubjectKind Kind, string Name, string Text)
{
    public bool IsSame(TestSubject? other) => other is not null && Kind == other.Kind && Name.Equals(other.Name, StringComparison.OrdinalIgnoreCase);
    public override string ToString() => Text;
}

/// <summary>A rule that can be tested together with others.</summary>
public sealed partial class RuleChoice(string id, string description) : ObservableObject
{
    public string Id => id;
    public string Description => description;

    [ObservableProperty]
    public partial bool IsChosen { get; set; }

    public override string ToString() => Id;
}

/// <summary>A group of them, which can be chosen as a whole.</summary>
public sealed class RuleChoiceGroup : ObservableObject
{
    public RuleChoiceGroup(string name, IReadOnlyList<RuleChoice> rules)
    {
        (Name, Rules) = (name, rules);
        foreach (var rule in rules) rule.PropertyChanged += (_, _) => OnPropertyChanged(nameof(IsChosen));
    }

    public string Name { get; }
    public IReadOnlyList<RuleChoice> Rules { get; }

    /// <summary>Null when only some are chosen.</summary>
    public bool? IsChosen
    {
        get => Rules.All(r => r.IsChosen) ? true : Rules.Any(r => r.IsChosen) ? null : false;
        set
        {
            foreach (var rule in Rules) rule.IsChosen = value == true;
        }
    }

    public override string ToString() => Name;
}

/// <summary>What one rule found.</summary>
/// <param name="Hits">Null, like the other numbers, when the log it reads wasn't read: a zero would look like an answer.</param>
/// <param name="Answers">Matches by the status they were answered with, or by the reason of the failure.</param>
public sealed record TestedRule(string Id, long? Hits, int? Ips, long? Triggers, string Answers)
{
    public override string ToString() => Id;
}

/// <param name="FirstUtc">Null for a protected address, which would get no ban.</param>
/// <param name="Protection">Why it is never banned, or empty.</param>
/// <param name="Site">As the service stores it.</param>
/// <param name="IsShared">Many people seem to share it.</param>
public sealed record AffectedRow(string Ip, bool IsShared, bool IsSteady, string Protection, DateTime? FirstUtc, long Requests, int? ActiveHours, string Rules, string Site, string Evidence)
{
    public bool IsFailing => IsSteady && Site.StartsWith(EventSources.SitePrefix, StringComparison.Ordinal);
    public string Note => Protection.Length > 0 ? Protection : IsShared ? T.Get("Common_Shared") : IsFailing ? T.Get("Test_Failing") : IsSteady ? T.Get("Test_Steady") : "";
    public string SiteText => T.Site(Site);
    public override string ToString() => Ip;
}

/// <summary>Runs rules over existing logs, before they count. The service isn't involved and nothing is blocked.</summary>
public sealed partial class TestViewModel : ScanViewModel
{
    /// <summary>More than a server has in a week; what is cut off is said.</summary>
    private const int Longest = 50_000;

    /// <summary>So many chosen rules are named in the result; of more only the number.</summary>
    private const int MostNamed = 4;

    private readonly RuleEditorViewModel _editor;

    public TestViewModel(AppServices services, RuleEditorViewModel editor) : base(services)
    {
        _editor = editor;
        Summary = T.Get("Test_NotYet");
    }

    public override string ScanText => T.Get("Test_Start");
    protected override string ServerText => T.Get("Test_ThisServer");
    public BulkObservableCollection<TestSubject> Subjects { get; } = [];
    public BulkObservableCollection<TestedRule> Rules { get; } = [];
    public BulkObservableCollection<AffectedRow> Items { get; } = [];

    /// <summary>For <see cref="SubjectKind.Chosen"/>.</summary>
    public BulkObservableCollection<RuleChoiceGroup> Choices { get; } = [];
    private IEnumerable<RuleChoice> Chosen => Choices.SelectMany(g => g.Rules).Where(r => r.IsChosen);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowsChoices))]
    public partial TestSubject? Subject { get; set; }

    public bool ShowsChoices => Subject?.Kind == SubjectKind.Chosen;

    /// <summary>The choice is open. It folds up when there is a result, which needs the room.</summary>
    [ObservableProperty]
    public partial bool IsChoosing { get; set; }

    public string ChosenText => T.Get("Test_ChosenHeader", T.Number(Chosen.Count()));

    partial void OnSubjectChanged(TestSubject? oldValue, TestSubject? newValue)
    {
        if (newValue?.Kind == SubjectKind.Chosen && oldValue?.Kind != SubjectKind.Chosen) IsChoosing = true;
    }

    /// <summary>Which rules and period the result belongs to: both can be chosen anew while it still shows.</summary>
    [ObservableProperty]
    public partial string Tested { get; private set; } = "";

    /// <summary>Shared addresses, steady callers, and addresses that fail all day, that would be banned: a sentence for each, or empty.</summary>
    [ObservableProperty]
    public partial string SteadyText { get; private set; } = "";

    [ObservableProperty]
    public partial AffectedRow? Selected { get; set; }

    partial void OnSelectedChanged(AffectedRow? value) => SelectionChanged();
    protected override string? SelectedIp => Selected?.Ip;

    /// <summary>Fills the choice again and keeps what was chosen, also when it is known only now.</summary>
    internal void Take(RulesView view, TestSubject? wanted)
    {
        TestSubject[] subjects =
        [
            new(SubjectKind.All, "", T.Get("Test_All")),
            new(SubjectKind.Chosen, "", T.Get("Test_Chosen")),
            .. _editor.Files.Select(f => new TestSubject(SubjectKind.File, f.Name, T.Get(f.IsChanged ? "Test_Draft" : "Test_File", f.Name))),
            .. view.Rules.Select(r => r.Id).Order(StringComparer.OrdinalIgnoreCase).Select(id => new TestSubject(SubjectKind.Rule, id, T.Get("Test_Rule", id))),
        ];
        var chosen = Chosen.Select(r => r.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var known = Choices.SelectMany(g => g.Rules.Select(r => (g.Name, r.Id, r.Description)));
        var groups = RuleTexts.ByGroup(view.Rules).Select(g => (Name: T.Group(g.Key), Rules: g.OrderBy(r => r.Id, StringComparer.OrdinalIgnoreCase).ToArray())).ToArray();
        if (!known.SequenceEqual(groups.SelectMany(g => g.Rules.Select(r => (g.Name, r.Id, r.Description)))))
        {
            Choices.ReplaceAll([.. groups.Select(g => new RuleChoiceGroup(g.Name, [.. g.Rules.Select(r => new RuleChoice(r.Id, r.Description) { IsChosen = chosen.Contains(r.Id) })]))]);
            foreach (var group in Choices) group.PropertyChanged += (_, _) => OnPropertyChanged(nameof(ChosenText));
            OnPropertyChanged(nameof(ChosenText));
        }
        wanted ??= Subject;
        if (!Subjects.SequenceEqual(subjects)) Subjects.ReplaceAll(subjects);
        Subject = Subjects.FirstOrDefault(s => s.IsSame(wanted)) ?? Subjects[0];
    }

    /// <param name="Requests">Null when no rule reads IIS logs.</param>
    /// <param name="Events">One for each event log that was looked at.</param>
    /// <param name="Shared">Addresses that many people seem to share. Null when the IIS logs weren't read or don't hold the browser.</param>
    private sealed record Results(ScanReport? Requests, IReadOnlyList<EventScan> Events, IReadOnlySet<string>? Shared);

    protected override async Task ScanAsync()
    {
        if (Subject is not { } subject) return;
        if (subject.Kind == SubjectKind.Chosen)
        {
            string[] ids = [.. Chosen.Select(r => r.Id)];
            if (ids.Length == 0)
            {
                Services.Status.Show(StatusKind.Error, T.Get("Test_ChooseOne"));
                IsChoosing = true;
                return;
            }
            subject = subject with { Text = ids.Length <= MostNamed ? string.Join(", ", ids) : T.Get("Test_ChosenCount", T.Number(ids.Length)) };
        }
        if (await Services.ReadNeverBanAsync() is not { } neverBan || await RulesOfAsync(subject) is not { } rules) return;
        var tested = T.Get("Test_Tested", subject.Text, Period.Text, T.Time(DateTime.UtcNow));
        var options = new ScanOptions { SinceUtc = SinceUtc, NeverBan = neverBan, Top = Longest };
        Rule[] iis = [.. rules.Where(r => r.Source == EventSources.Iis)];
        // A folder holds the logs of another server, or old ones: the event logs of this one don't belong to it.
        var readsEvents = !HasFolder && iis.Length < rules.Count;
        var results = await RunAsync((paths, progress, stop) =>
        {
            var logs = iis.Length > 0 ? new LogScanner(readsEvents ? iis : rules, options) : null;
            var requests = logs?.Scan(paths, progress, stop);
            return new Results(requests, readsEvents ? new EventScanner(Services.EventLogs, rules, options).Scan(progress, stop) : [], requests is { KnowsShared: true } ? logs!.SharedIps : null);
        });
        if (results is null) return;

        Tested = tested;
        IsChoosing = false;
        ShowRules(readsEvents ? rules : iis, results);
        ShowAddresses(results);
        Summary = Summarize(results);
    }

    private void ShowRules(IReadOnlyList<Rule> rules, Results results)
    {
        var found = Reports(results).SelectMany(r => r.Report.Rules).OrderByDescending(r => r.Triggers).ThenByDescending(r => r.Hits)
            .Select(r => new TestedRule(r.Id, r.Hits, r.Ips, r.Triggers, string.Join("   ", r.Responses.Select(p => T.Get("Caller_Count", T.Answer(p.Key), T.Number(p.Value)))))).ToArray();
        // A rule that found nothing is an answer too, but only when its log was read.
        bool WasRead(Rule rule) => rule.Source == EventSources.Iis ? results.Requests is { Files: > 0 } : results.Events.Any(e => e.Source.Name == rule.Source && e.WasRead);
        Rules.ReplaceAll([.. found, .. rules.Where(r => found.All(f => f.Id != r.Id)).OrderByDescending(WasRead)
            .Select(r => WasRead(r) ? new TestedRule(r.Id, 0, 0, 0, "") : new TestedRule(r.Id, null, null, null, T.Get("Test_NotRead")))]);
    }

    private void ShowAddresses(Results results)
    {
        var (banned, safe) = (new List<AffectedRow>(), new List<AffectedRow>());
        foreach (var (site, report) in Reports(results))
        {
            var ips = report.WouldBan.Select(b => b.Ip).ToHashSet();
            banned.AddRange(report.WouldBan.Select(b => new AffectedRow(b.Ip, results.Shared?.Contains(b.Ip) == true, b.Steady, "", b.FirstUtc, b.Requests, b.ActiveHours, string.Join(", ", b.Rules), b.Site, b.Evidence)));
            safe.AddRange(report.Protected.Where(p => !ips.Contains(p.Ip)).Select(p => new AffectedRow(p.Ip, false, false, T.Get("Test_Protected", p.Reason), null, p.Requests, null, string.Join(", ", p.Rules), site, "")));
        }
        Items.ReplaceAll([.. banned.OrderByDescending(b => b.IsShared).ThenByDescending(b => b.IsSteady), .. safe]);

        var total = Reports(results).Sum(r => (long)r.Report.WouldBanIps);
        string[] warnings = [.. results.Requests?.Warnings ?? [], EventNotes(results.Events), total > banned.Count ? T.Get("Test_CutOff", T.Number(banned.Count), T.Number(total)) : ""];
        Warnings.ReplaceAll(warnings.Where(w => w.Length > 0));

        var (failing, calling) = (banned.Count(b => b.IsFailing), banned.Count(b => b is { IsSteady: true, IsFailing: false }));
        // An address can be in several logs, but it is one.
        var shared = banned.Where(b => b.IsShared).Select(b => b.Ip).Distinct().Count();
        SteadyText = Lines(banned.Count > 0 && results.Shared is null ? T.Get("Test_SharedUnknown") : shared == 0 ? "" : T.Count("Common_SharedFound", shared),
            calling == 0 ? "" : T.Count("Test_SteadyFound", calling), failing == 0 ? "" : T.Count("Test_FailingFound", failing));
    }

    /// <summary>What was found, and what was read for it. "Nobody" is said only when there was something to judge.</summary>
    private static string Summarize(Results results)
    {
        var (requests, events) = (results.Requests, results.Events.Where(e => e.WasRead).ToArray());
        var failures = events.Select(e => (e.Source, Count: e.Report.Requests + e.NoAddress)).ToArray();
        var banned = Reports(results).SelectMany(r => r.Report.WouldBan).Select(b => b.Ip).Distinct().Count();
        return Lines(
            banned > 0 ? T.Get("Test_Result", T.Number(banned)) : requests is { Requests: > 0 } || failures.Any(f => f.Count > 0) ? T.Get("Test_Nobody") : "",
            requests is null ? "" : requests.Requests == 0 ? T.Get(results.Events.Count > 0 ? "Test_NoRequests" : "Callers_NoRequests") : T.Get("Test_ReadRequests", T.Number(requests.Requests), T.Number(requests.UniqueIps), T.Time(requests.FromUtc!.Value)),
            results.Events.Count == 0 ? "" : events.Length == 0 ? T.Get("Test_NoEvents")
                : T.Get("Test_ReadEvents", string.Join("; ", failures.Select(f => T.Get("Caller_Count", T.Source(f.Source.Name), T.Number(f.Count))))));
    }

    /// <summary>What limits the answer about the event logs: those that weren't read, and how far back the others go. One line for each kind.</summary>
    private string EventNotes(IReadOnlyList<EventScan> scans)
    {
        string List(string key, IEnumerable<string> names) => string.Join("; ", names) is { Length: > 0 } list ? T.Get(key, list) : "";
        static string Name(EventScan scan) => T.Source(scan.Source.Name);
        var since = SinceUtc;
        string Reach(IEnumerable<EventScan> some, string key) => List(key, some.Select(s => T.Get("Test_EventsSince", Name(s), T.Time(s.OldestUtc!.Value))));
        return Lines([
            List("Test_EventsMissing", scans.Where(s => s.State == EventLogState.Missing).Select(Name)),
            List("Test_EventsOff", scans.Where(s => s.State == EventLogState.Off).Select(Name)),
            .. scans.Where(s => s.Error is not null).Select(s => T.Get(s.WasRead ? "Test_EventsPartly" : "Test_EventsError", Name(s), s.Error!)),
            List("Test_EventsEmpty", scans.Where(s => s is { WasRead: true, Error: null, OldestUtc: null, Report.Requests: 0 }).Select(Name)),
            // "Everything" can be a few hours, so it has to be said as well.
            since is null ? Reach(scans.Where(s => s.WasRead && s.OldestUtc is not null), "Test_EventsReach") : Reach(scans.Where(s => s.WasRead && s.OldestUtc > since), "Test_EventsShort"),
            List("Test_EventsNoAddress", scans.Where(s => s.NoAddress > 0).Select(s => T.Get("Caller_Count", Name(s), T.Number(s.NoAddress))))]);
    }

    /// <summary>One for the IIS logs and one for each event log, because an address has a ban of its own in each.</summary>
    private static IEnumerable<(string Site, ScanReport Report)> Reports(Results results) =>
        [.. results.Requests is { } requests ? [("", requests)] : Array.Empty<(string, ScanReport)>(), .. results.Events.Select(e => (e.Source.Site, e.Report))];

    private static string Lines(params string[] lines) => string.Join(Environment.NewLine, lines.Where(l => l.Length > 0));

    /// <summary>Null when there is nothing to run, which the status line then says.</summary>
    private async Task<IReadOnlyList<Rule>?> RulesOfAsync(TestSubject subject)
    {
        IReadOnlyList<Rule>? rules;
        if (subject.Kind == SubjectKind.File)
        {
            // Only this file's rules, and those that are switched off as well: they are tried before they are switched on.
            if (_editor.Files.FirstOrDefault(f => f.Name.Equals(subject.Name, StringComparison.OrdinalIgnoreCase)) is not { } file) rules = null;
            else if (await _editor.CheckAsync(file) is { Error: { } error })
            {
                Services.Status.Show(StatusKind.Error, T.Get("Test_HasErrors", T.Of(error.Describe())));
                return null;
            }
            else rules = RuleLoader.Load([(file.Name, file.Text)]) is var own ? [.. own.Rules, .. own.Disabled] : null;
        }
        else
        {
            if (await Services.ReadRulesAsync() is not { } all) return null;
            var ids = (subject.Kind == SubjectKind.Chosen ? Chosen.Select(r => r.Id) : [subject.Name]).ToHashSet(StringComparer.OrdinalIgnoreCase);
            rules = subject.Kind == SubjectKind.All ? all.Rules : [.. all.Rules.Concat(all.Disabled).Where(r => ids.Contains(r.Id))];
        }
        if (rules is { Count: > 0 })
        {
            if (!HasFolder || rules.Any(r => r.Source == EventSources.Iis)) return rules;
            // Event rules would find nothing in IIS logs, which looks like an answer.
            Services.Status.Show(StatusKind.Error, T.Get("Test_EventRules", subject.Text));
            return null;
        }
        Services.Status.Show(StatusKind.Error, T.Get("Test_Gone", subject.Text));
        return null;
    }

    protected override void OnProtected(string ip)
    {
        // An address can be there more than once: for the IIS logs, and for each event log.
        for (var i = 0; i < Items.Count; i++)
            if (Items[i].Ip == ip) Items[i] = Items[i] with { Protection = T.Get("Callers_Protected") };
    }
}

/// <summary>The page of the <see cref="TestViewModel"/>.</summary>
public sealed class TesterViewModel : PageViewModel
{
    private readonly RuleEditorViewModel _editor;
    private TestSubject? _wanted;

    public TesterViewModel(AppServices services, RuleEditorViewModel editor) : base(services, PageId.Tester)
    {
        _editor = editor;
        Test = new TestViewModel(services, editor);
        editor.TryRequested += (_, file) =>
        {
            _wanted = new TestSubject(SubjectKind.File, file.Name, "");
            Services.Navigate(Id);
        };
    }

    public TestViewModel Test { get; }

    protected override async Task<bool> LoadAsync(Func<bool> isCurrent)
    {
        if (!Monitor.IsConnected || await _editor.LoadAsync(isCurrent) is not { } view) return false;
        if (!isCurrent()) return true;
        Test.Take(view, _wanted);
        _wanted = null;
        return true;
    }

    protected override void OnStateChanged() => Test.StateChanged();
}
