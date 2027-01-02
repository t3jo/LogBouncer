using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LogBouncer.App.Models;
using LogBouncer.App.Services;
using LogBouncer.Core.Control;
using LogBouncer.Core.Following;

namespace LogBouncer.App.ViewModels;

/// <param name="ActionText">What the button beside it does, or empty.</param>
public sealed record ProblemItem(string Text, string ActionText, IRelayCommand? Command)
{
    public override string ToString() => Text;
}

public sealed record SkippedItem(string Ip, string Rule, string Reason, DateTime LastUtc, long Count)
{
    public override string ToString() => $"{Ip}, {Rule}, {Reason}";
}

/// <summary>A web site whose log is read. Only texts, so that two rows can be compared.</summary>
/// <param name="Bindings">The names of the site, each once. Empty when the service doesn't know them.</param>
/// <param name="AllBindings">One for each line, with protocol and port. Null when there are none.</param>
public sealed record SiteRow(string Site, string Path, DateTime? LastRequestUtc, string Bindings, string? AllBindings)
{
    /// <summary>More lines would not fit on a small screen.</summary>
    private const int MostLines = 25;

    public static SiteRow Of(SiteStatus s)
    {
        var lines = s.Bindings.Take(MostLines).Select(LineOf).ToList();
        if (s.Bindings.Count > MostLines) lines.Add(T.Get("Binding_More", T.Number(s.Bindings.Count - MostLines)));
        return new SiteRow(s.Site, s.Path, s.LastRequestUtc, string.Join(", ", s.Bindings.Select(NameOf).Distinct(StringComparer.OrdinalIgnoreCase)),
            lines.Count == 0 ? null : string.Join(Environment.NewLine, lines));
    }

    /// <summary>As people type it: the port only when a browser needs it.</summary>
    private static string NameOf(SiteBinding b)
    {
        var isUsual = b.Port == (b.Protocol == "https" ? 443 : 80);
        if (b.Host is null) return isUsual ? T.Get("Binding_Any") : T.Get("Binding_AnyOnPort", b.Port);
        return isUsual ? b.Host : $"{b.Host}:{b.Port}";
    }

    private static string LineOf(SiteBinding b) => b.Host is null ? T.Get("Binding_AnyLine", b.Protocol, b.Port) : $"{b.Protocol}://{b.Host}:{b.Port}";

    public override string ToString() => Bindings.Length == 0 ? Site : $"{Site}, {Bindings}";
}

/// <summary>An event log that active rules read.</summary>
/// <param name="Failures">Null when the log isn't read: a zero would look like an answer.</param>
public sealed record EventLogItem(string Name, string Log, DateTime? LastUtc, long? Failures, long? NoAddress, string State)
{
    public static EventLogItem Of(EventSourceStatus s)
    {
        var isRead = s.State == EventLogState.Ready && s.Error is null;
        var state = s.Error is { } error ? T.Get("EventLog_Error", error)
            : s.State switch { EventLogState.Missing => T.Get("EventLog_Missing"), EventLogState.Off => T.Get("EventLog_Off"), _ => T.Get("EventLog_Ready") };
        return new EventLogItem(T.Source(s.Source), s.Log, s.LastEventUtc, isRead ? s.Events : null, isRead ? s.NoAddress : null, state);
    }

    public override string ToString() => $"{Name}, {State}";
}

public sealed partial class OverviewViewModel(AppServices services) : PageViewModel(services, PageId.Overview)
{
    private const int Latest = 8;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsPaused), nameof(HasBrake))]
    public partial ServiceStatus? Status { get; private set; }

    [ObservableProperty]
    public partial string Heading { get; private set; } = T.Get("State_Connecting");

    [ObservableProperty]
    public partial StatusKind Kind { get; private set; }

    [ObservableProperty]
    public partial string RunningSince { get; private set; } = "";

    /// <summary>Which rules ban, in one line.</summary>
    [ObservableProperty]
    public partial string RulesText { get; private set; } = "";

    [ObservableProperty]
    public partial string WaitingText { get; private set; } = "";

    public bool IsPaused => Status?.PausedSinceUtc is not null;
    public bool HasBrake => Status is not null && Status.Brake != "Off";

    public BulkObservableCollection<ProblemItem> Problems { get; } = [];
    public BulkObservableCollection<BanRow> LatestBans { get; } = [];
    public BulkObservableCollection<SkippedItem> Skipped { get; } = [];
    public BulkObservableCollection<SiteRow> Sites { get; } = [];

    /// <summary>Empty when no active rule reads one.</summary>
    public BulkObservableCollection<EventLogItem> EventLogs { get; } = [];

    protected override void OnStatus()
    {
        var status = Monitor.Status!;
        Status = status;
        ShowState();
        RulesText = status.EnforcedRules.Count == 0 ? T.Get("Overview_NoRuleBans") : T.Get("Overview_RulesBan", string.Join(", ", status.EnforcedRules), T.Number(status.ObservedRules));
        WaitingText = status.WaitingBans == 0 ? "" : T.Count("Overview_Waiting", status.WaitingBans);
        Refill(Problems, status.Problems.Select(ItemOf));
        Refill(Skipped, status.Skipped.Select(s => new SkippedItem(s.Ip, s.Rule, T.Of(s.Reason), s.LastUtc, s.Count)));
        Refill(Sites, status.Sites.Select(SiteRow.Of));
        Refill(EventLogs, status.EventSources.Select(EventLogItem.Of));
    }

    protected override void OnStatusWhileShown() => Reload();

    /// <summary>The heading never says more than is known: an old answer isn't "all is well".</summary>
    private void ShowState()
    {
        Heading = T.Get("State_" + Monitor.State);
        Kind = Monitor.State switch
        {
            ServiceState.Well => StatusKind.Success,
            ServiceState.Attention => StatusKind.Warning,
            ServiceState.Connecting or ServiceState.Busy => StatusKind.Info,
            _ => StatusKind.Error,
        };
        RunningSince = Status is not { } status ? "" : Monitor.State is ServiceState.Well or ServiceState.Attention
            ? T.Get("Overview_RunningSince", status.Version, T.Time(status.StartedUtc)) : T.Get("Overview_AsOf", T.Time(Monitor.StatusReadUtc ?? status.StartedUtc));
    }

    protected override void OnStateChanged()
    {
        ShowState();
        PauseCommand.NotifyCanExecuteChanged();
        ResumeCommand.NotifyCanExecuteChanged();
    }

    protected override async Task<bool> LoadAsync(Func<bool> isCurrent)
    {
        if (!Monitor.IsConnected) return false;
        var answer = await Services.AskAsync(new ControlRequest { Command = ControlCommand.Bans, SinceUtc = DateTime.UtcNow.AddDays(-7), Top = Latest });
        if (answer?.Bans is not { } bans || !isCurrent()) return answer is not null;
        Refill(LatestBans, bans.Bans.Select(b => new BanRow(b)));
        return true;
    }

    /// <summary>Only when something is different: a refilled list loses its selection and scroll position.</summary>
    private static void Refill<TItem>(BulkObservableCollection<TItem> list, IEnumerable<TItem> items)
    {
        var now = items.ToArray();
        if (!list.SequenceEqual(now)) list.ReplaceAll(now);
    }

    private ProblemItem ItemOf(ServiceMessage problem)
    {
        (string Action, IRelayCommand Command)? action = problem.Code switch
        {
            "Problem_Paused" or "Problem_BrakeFull" or "Problem_BrakeKeepExploits" => ("Overview_Resume", ResumeCommand),
            "Problem_NameLastKnown" or "Problem_NameUnknown" or "Problem_DnsCache" => ("Overview_OpenNeverBan", OpenNeverBanCommand),
            "Problem_FirewallOff" => ("Overview_OpenSettings", OpenSettingsCommand),
            "Settings_EnforceUnknown" or "Problem_EventLogMissing" or "Problem_EventLogOff" => ("Overview_OpenRules", OpenRulesCommand),
            _ when problem.Code.StartsWith("RuleFile_", StringComparison.Ordinal) => ("Overview_OpenRules", OpenRulesCommand),
            _ when problem.Code.StartsWith("Settings_", StringComparison.Ordinal) => ("Overview_OpenSettings", OpenSettingsCommand),
            _ => null,
        };
        var text = problem.Code == "Problem_Paused" && Status is { PausedSinceUtc: { } since, PauseReason: { } reason } ? T.Get("Overview_PausedSince", T.Time(since), T.Of(reason)) : T.Of(problem);
        return new ProblemItem(text, action is { } a ? T.Get(a.Action) : "", action?.Command);
    }

    private bool CanAsk => Monitor.IsConnected;

    [RelayCommand(CanExecute = nameof(CanAsk))]
    private Task PauseAsync() => Services.DoAsync(new ControlRequest { Command = ControlCommand.Pause });

    [RelayCommand(CanExecute = nameof(CanAsk))]
    private async Task ResumeAsync()
    {
        // The brake trips when a rule may be wrong. Releasing it lets that rule go on.
        if (HasBrake && !Services.Dialogs.Confirm(T.Get("Overview_ReleaseTitle"), T.Get("Overview_ReleaseQuestion"), T.Get("Overview_Release"))) return;
        await Services.DoAsync(new ControlRequest { Command = ControlCommand.Resume });
    }

    [RelayCommand]
    private void OpenSettings() => Services.Navigate(PageId.Settings);

    [RelayCommand]
    private void OpenRules() => Services.Navigate(PageId.Rules);

    [RelayCommand]
    private void OpenNeverBan() => Services.Navigate(PageId.NeverBan);

    [RelayCommand]
    private void OpenBans() => Services.Navigate(PageId.Bans);

    [RelayCommand]
    private void OpenObserved() => Services.Navigate(PageId.Observed);
}
