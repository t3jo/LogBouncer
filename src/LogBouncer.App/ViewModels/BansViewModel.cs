using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LogBouncer.App.Models;
using LogBouncer.App.Services;
using LogBouncer.Core.Control;

namespace LogBouncer.App.ViewModels;

/// <param name="Age">Bans that began in this time. Null: those running now.</param>
public sealed record PeriodChoice(string Text, TimeSpan? Age)
{
    public override string ToString() => Text;
}

/// <summary>The bans, or whom observing rules would have banned.</summary>
public sealed partial class BansViewModel : PageViewModel
{
    /// <summary>The service gives no longer list.</summary>
    private const int Most = 10_000;

    private IReadOnlyList<BanRow> _all = [];
    private long _total;
    private (long, long, long)? _seen;

    public BansViewModel(AppServices services, bool observed) : base(services, observed ? PageId.Observed : PageId.Bans)
    {
        IsObserved = observed;
        Periods =
        [
            new(T.Get(observed ? "Period_ObservedNow" : "Period_Now"), null), new(T.Get("Period_Day"), TimeSpan.FromDays(1)),
            new(T.Get("Period_Week"), TimeSpan.FromDays(7)), new(T.Get("Period_Month"), TimeSpan.FromDays(30)), new(T.Get("Period_All"), TimeSpan.FromDays(3650)),
        ];
        Period = Periods[observed ? 2 : 0];
    }

    public bool IsObserved { get; }
    public string Intro => T.Get(IsObserved ? "Observed_Intro" : "Bans_Intro");
    public IReadOnlyList<PeriodChoice> Periods { get; }
    public BulkObservableCollection<BanRow> Items { get; } = [];

    [ObservableProperty]
    public partial PeriodChoice Period { get; set; }

    partial void OnPeriodChanged(PeriodChoice value)
    {
        if (IsShown) Reload();
    }

    [ObservableProperty]
    public partial string Filter { get; set; } = "";

    partial void OnFilterChanged(string value) => ApplyFilter();

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(UnbanCommand), nameof(NeverBanCommand), nameof(CopyCommand), nameof(CopyIpCommand))]
    public partial BanRow? Selected { get; set; }

    [ObservableProperty]
    public partial string CountText { get; private set; } = "";

    /// <summary>Why the list is empty, or nothing.</summary>
    [ObservableProperty]
    public partial string EmptyText { get; private set; } = "";

    protected override async Task<bool> LoadAsync(Func<bool> isCurrent)
    {
        if (!Monitor.IsConnected) return false;
        var period = Period;
        _seen = Counters;
        var answer = await Services.AskAsync(new ControlRequest
        {
            Command = ControlCommand.Bans, Observed = IsObserved, Top = Most, SinceUtc = period.Age is { } age ? DateTime.UtcNow - age : null,
        });
        if (answer?.Bans is not { } bans) return false;
        if (!isCurrent()) return true;
        (_all, _total) = ([.. bans.Bans.Select(b => new BanRow(b))], bans.Total);
        ApplyFilter();
        UnbanAllCommand.NotifyCanExecuteChanged();
        return true;
    }

    private (long, long, long)? Counters => Monitor.Status is { } s ? (s.ActiveBans, s.BansToday, s.ObservedToday) : null;

    protected override void OnStatusWhileShown()
    {
        if (_seen != Counters) Reload();
    }

    protected override void OnStateChanged()
    {
        foreach (var command in new IRelayCommand[] { BanCommand, UnbanCommand, UnbanAllCommand, NeverBanCommand }) command.NotifyCanExecuteChanged();
    }

    private void ApplyFilter()
    {
        var words = Filter.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var shown = words.Length == 0 ? _all : [.. _all.Where(b => b.Matches(words))];
        var selected = Selected;
        if (!Items.SequenceEqual(shown))
        {
            Items.ReplaceAll(shown);
            // The list has just set the selection to nothing.
            Selected = selected is null ? null : Items.FirstOrDefault(b => b.Ip == selected.Ip && b.FromUtc == selected.FromUtc);
        }
        CopyMaskedCommand.NotifyCanExecuteChanged();
        CountText = shown.Count == _total ? T.Count("Bans_Count", _total) : T.Get("Bans_CountOf", T.Number(shown.Count), T.Number(_total));
        EmptyText = shown.Count > 0 ? "" : T.Get(_all.Count > 0 ? "Bans_NoMatch" : IsObserved ? "Observed_Empty" : Period.Age is null ? "Bans_EmptyNow" : "Bans_Empty");
    }

    private bool CanAsk => Monitor.IsConnected;
    private bool CanUnban => CanAsk && Selected is { IsRunning: true };
    private bool CanUnbanAll => CanAsk && !IsObserved && Monitor.Status is { ActiveBans: > 0 };
    private bool CanNeverBan => CanAsk && Selected is not null;
    private bool HasSelected => Selected is not null;
    private bool HasItems => Items.Count > 0;

    protected override void OnStatus() => UnbanAllCommand.NotifyCanExecuteChanged();

    /// <summary>For the selected IP from the observed list, otherwise for one that is typed.</summary>
    [RelayCommand(CanExecute = nameof(CanAsk))]
    private void Ban()
    {
        if (Services.Dialogs.ShowBan(new BanDialogViewModel(Services, IsObserved ? Selected?.Ip ?? "" : ""))) Reload();
    }

    [RelayCommand(CanExecute = nameof(CanUnban))]
    private async Task UnbanAsync()
    {
        if (await Services.DoAsync(new ControlRequest { Command = ControlCommand.Unban, Ip = Selected!.Ip })) Reload();
    }

    [RelayCommand(CanExecute = nameof(CanUnbanAll))]
    private async Task UnbanAllAsync()
    {
        var count = Monitor.Status!.ActiveBans;
        if (!Services.Dialogs.Confirm(T.Get("Bans_LiftAllTitle"), T.Count("Bans_LiftAllQuestion", count), T.Get("Bans_LiftAll"))) return;
        if (await Services.DoAsync(new ControlRequest { Command = ControlCommand.UnbanAll })) Reload();
    }

    [RelayCommand(CanExecute = nameof(CanNeverBan))]
    private async Task NeverBanAsync()
    {
        if (await Services.AddNeverBanAsync(Selected!.Ip)) Reload();
    }

    [RelayCommand(CanExecute = nameof(HasSelected))]
    private void Copy() => Services.Copy(Selected!.Describe(), T.Get("Bans_Copied"));

    [RelayCommand(CanExecute = nameof(HasSelected))]
    private void CopyIp() => Services.Copy(Selected!.Ip, T.Get("Common_CopiedText", Selected.Ip));

    /// <summary>The list as it is filtered, without IPs and identifying parts of paths.</summary>
    [RelayCommand(CanExecute = nameof(HasItems))]
    private void CopyMasked()
    {
        var masked = new BanList(Items.Count, [.. Items.Select(i => i.Entry)]).Masked();
        var lines = masked.Bans.Select(b => string.Join('\t', b.Ip, $"{b.FromUtc:yyyy-MM-dd HH:mm:ss}", $"{b.EndedUtc ?? b.UntilUtc:yyyy-MM-dd HH:mm:ss}", b.Rule, T.Site(b.Site), b.Evidence));
        Services.Copy(string.Join(Environment.NewLine, lines.Prepend(T.Get("Bans_CopyHeader").Replace('|', '\t'))), T.Count("Bans_CopiedMasked", Items.Count));
    }
}
