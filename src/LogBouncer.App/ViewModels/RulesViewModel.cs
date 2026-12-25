using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LogBouncer.App.Models;
using LogBouncer.App.Services;
using LogBouncer.Core.Control;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;

namespace LogBouncer.App.ViewModels;

/// <summary>A rule with its switch.</summary>
public sealed partial class RuleItem(RuleView rule, RulesViewModel page) : ObservableObject
{
    public RuleView Rule => rule;
    public string Id => rule.Id;
    public string Description => rule.Description;

    /// <summary>
    /// The switch. Bound both ways instead of to a command, because a screen reader flips a switch without clicking it. The change
    /// asks first, so until that is done the rule is still what it was.
    /// </summary>
    public bool Enforced
    {
        get => rule.Enforced;
        set { if (value != rule.Enforced && CanSwitch) Switching = SwitchAsync(); }
    }

    /// <summary>The change that runs, or the last one.</summary>
    internal Task Switching { get; private set; } = Task.CompletedTask;

    /// <summary>Own, changed or switched off; empty for a built-in rule.</summary>
    public string OriginText => !rule.Enabled ? T.Get("Rules_Off", rule.File ?? "") : rule.Origin switch
    {
        RuleOrigin.Own => T.Get("Rules_Own", rule.File ?? ""),
        RuleOrigin.Replaced => T.Get("Rules_Replaced", rule.File ?? ""),
        _ => "",
    };

    public string StateText => T.Get(!rule.Enabled ? "Rules_StateOff" : rule.Enforced ? "Rules_StateBans" : "Rules_StateObserves");
    public string LimitText => RuleTexts.Limit(rule);

    /// <summary>Which event log it reads, or empty for a rule on web requests.</summary>
    public string SourceText => rule.Source == EventSources.Iis ? "" : T.Get("Rules_Reads", T.Source(rule.Source));

    /// <summary>Why it can't find anything here, or empty. Only what the service says now: it knows the logs of active rules.</summary>
    public string LogText => !page.Monitor.IsConnected || !rule.Enabled || page.Monitor.Status?.EventSources.FirstOrDefault(s => s.Source == rule.Source) is not { } log ? ""
        : log.Error is not null ? T.Get("Rules_LogError")
        : log.State switch { EventLogState.Missing => T.Get("Rules_LogMissing"), EventLogState.Off => T.Get("Rules_LogOff"), _ => "" };

    private async Task SwitchAsync()
    {
        // Not inside the setter: a dialog must not open while the switch is still changing.
        await Task.Yield();
        await page.SwitchAsync(rule);
        // The switch has already flipped on the screen: show what is true.
        OnPropertyChanged(nameof(Enforced));
    }

    [RelayCommand(CanExecute = nameof(CanSwitch))]
    private Task ShowImpactAsync() => page.ShowImpactAsync(rule, asksToEnforce: false);

    /// <summary>A built-in rule can't be changed itself: a copy takes its place.</summary>
    public string EditText => T.Get(rule.Origin == RuleOrigin.BuiltIn ? "Rules_Customize" : "Rules_Edit");

    [RelayCommand]
    private void Edit() => page.Edit(rule);

    public bool CanSwitch => rule.Enabled && page.Monitor.IsConnected;

    public void StateChanged()
    {
        OnPropertyChanged(nameof(CanSwitch));
        StatusChanged();
        ShowImpactCommand.NotifyCanExecuteChanged();
    }

    public void StatusChanged() => OnPropertyChanged(nameof(LogText));

    public override string ToString() => $"{Id}, {StateText}";
}

public static class RuleTexts
{
    private static readonly string[] Order = ["exploit", "scanner", "injection", "login", "flood"];

    /// <summary>One of the groups LogBouncer has itself.</summary>
    public static bool IsKnownGroup(string group) => Order.Contains(group);

    /// <summary>By group, the most dangerous first and groups somebody made up last.</summary>
    public static IEnumerable<IGrouping<string, RuleView>> ByGroup(IEnumerable<RuleView> rules) => rules.GroupBy(r => r.Group, StringComparer.OrdinalIgnoreCase)
        .OrderBy(g => Array.IndexOf(Order, g.Key) is >= 0 and var i ? i : Order.Length).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase);

    /// <summary>3 requests, or 3 failed sign-ins, in 10 minutes. First ban: 1 hour.</summary>
    public static string Limit(RuleView rule)
    {
        var window = T.Length(TimeSpan.FromSeconds(rule.WindowSeconds));
        var (count, ofEvents) = (T.Number(rule.Count), rule.Source != EventSources.Iis);
        var limit = rule.Count == 1 ? T.Get(ofEvents ? "Rules_EventLimitOne" : "Rules_LimitOne")
            : ofEvents && rule.Distinct == "account" ? T.Get("Rules_EventLimitNames", count, window)
            : rule.Distinct is { } field ? T.Get("Rules_LimitDistinct", count, field, window)
            : rule.Ratio is { } ratio ? T.Get(ofEvents ? "Rules_EventLimitRatio" : "Rules_LimitRatio", count, window, ratio.ToString("P0", System.Globalization.CultureInfo.CurrentCulture))
            : T.Get(ofEvents ? "Rules_EventLimit" : "Rules_Limit", count, window);
        return T.Get("Rules_LimitAndBan", limit, T.Length(TimeSpan.FromSeconds(rule.FirstBanSeconds)));
    }
}

public sealed record RuleGroup(string Name, string Hint, IReadOnlyList<RuleItem> Rules);

public sealed partial class RulesViewModel : PageViewModel
{
    public RulesViewModel(AppServices services) : base(services, PageId.Rules) => Editor = new RuleEditorViewModel(services, this);

    public RuleEditorViewModel Editor { get; }

    /// <summary>The list, or the editor.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowsList))]
    public partial bool ShowsEditor { get; set; }

    public bool ShowsList
    {
        get => !ShowsEditor;
        set { if (value) ShowsEditor = false; }
    }

    public BulkObservableCollection<RuleGroup> Groups { get; } = [];
    public BulkObservableCollection<string> Problems { get; } = [];

    [ObservableProperty]
    public partial string Summary { get; private set; } = "";

    protected override async Task<bool> LoadAsync(Func<bool> isCurrent)
    {
        if (!Monitor.IsConnected || await Editor.LoadAsync(isCurrent) is not { } view) return false;
        if (!isCurrent()) return true;
        Groups.ReplaceAll(RuleTexts.ByGroup(view.Rules)
            .Select(g => new RuleGroup(T.Group(g.Key), RuleTexts.IsKnownGroup(g.Key) ? T.Get("GroupHint_" + g.Key) : "", [.. g.Select(r => new RuleItem(r, this))])));
        Problems.ReplaceAll(view.Problems.Select(T.Of));
        Summary = T.Get("Rules_Summary", T.Number(view.Rules.Count(r => r.Enforced)), T.Number(view.Rules.Count(r => r is { Enabled: true, Enforced: false })));
        return true;
    }

    protected override void OnStatus()
    {
        foreach (var rule in Groups.SelectMany(g => g.Rules)) rule.StatusChanged();
    }

    protected override void OnStateChanged()
    {
        foreach (var rule in Groups.SelectMany(g => g.Rules)) rule.StateChanged();
        Editor?.StateChanged();
    }

    internal void Edit(RuleView rule)
    {
        Editor.Open(rule);
        ShowsEditor = true;
    }

    /// <summary>Switching on shows first what the rule found. Switching off is always safe, so it doesn't ask.</summary>
    internal async Task SwitchAsync(RuleView rule)
    {
        if (!rule.Enforced && !await ShowImpactAsync(rule, asksToEnforce: true)) return;
        await Services.DoAsync(new ControlRequest { Command = ControlCommand.SetEnforced, Rule = rule.Id, Enforce = !rule.Enforced });
        Reload(); // also after a failure: another administrator may have changed it
        await LoadTask;
    }

    /// <summary>True when the rule should ban from now on.</summary>
    internal async Task<bool> ShowImpactAsync(RuleView rule, bool asksToEnforce)
    {
        var answer = await Services.AskAsync(new ControlRequest { Command = ControlCommand.RuleImpact, Rule = rule.Id, Top = 5_000 });
        return answer?.Impact is { } impact && Services.Dialogs.ShowImpact(new ImpactDialogViewModel(Services, rule, impact, asksToEnforce));
    }
}
