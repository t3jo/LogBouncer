using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LogBouncer.App.Models;
using LogBouncer.App.Services;
using LogBouncer.Core.Control;
using LogBouncer.Core.Net;
using LogBouncer.Core.Storage;

namespace LogBouncer.App.ViewModels;

/// <param name="Detail">Whom a name protects now.</param>
/// <param name="Stopped">Bans it prevented in the last 24 hours, or empty.</param>
public sealed record NeverBanItem(string Entry, string Kind, string Detail, string Stopped)
{
    public override string ToString() => $"{Entry}, {Kind}";
}

public sealed partial class NeverBanViewModel : PageViewModel
{
    private SettingsView? _view;

    public NeverBanViewModel(AppServices services) : base(services, PageId.NeverBan) => Callers = new BusyCallersViewModel(services, this);

    public BusyCallersViewModel Callers { get; }
    public BulkObservableCollection<NeverBanItem> Items { get; } = [];
    public BulkObservableCollection<string> Problems { get; } = [];

    /// <summary>Said in place of an empty list, once it is known to be empty.</summary>
    [ObservableProperty]
    public partial string EmptyText { get; private set; } = "";

    /// <summary>What needs no entry.</summary>
    [ObservableProperty]
    public partial string AlwaysText { get; private set; } = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(AddCommand))]
    [NotifyPropertyChangedFor(nameof(NewHint))]
    public partial string NewEntry { get; set; } = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RemoveCommand))]
    public partial NeverBanItem? Selected { get; set; }

    /// <summary>The list, or the search for busy callers.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowsList))]
    public partial bool ShowsCallers { get; set; }

    public bool ShowsList
    {
        get => !ShowsCallers;
        set { if (value) ShowsCallers = false; }
    }

    public string NewHint => NewEntry.Trim() is not { Length: > 0 } text ? "" : !IsValid(text) ? T.Get("NeverBan_Invalid") : NeverBanList.IsDnsName(text) ? T.Get("NeverBan_NameHint") : "";

    protected override async Task<bool> LoadAsync(Func<bool> isCurrent)
    {
        if (!Monitor.IsConnected) return false;
        if ((await Services.AskAsync(new ControlRequest { Command = ControlCommand.GetSettings }))?.Settings is not { } view) return false;
        if (!isCurrent()) return true;
        _view = view;
        AlwaysText = string.Join(", ", NeverBanList.Defaults.Select(n => n.ToString()).Concat(view.AlwaysProtected));
        Problems.ReplaceAll(view.Problems.Select(T.Of));
        ShowItems();
        CommandsChanged();
        return true;
    }

    protected override void OnStatusWhileShown() => ShowItems();

    protected override void OnStateChanged()
    {
        CommandsChanged();
        Callers.StateChanged();
    }

    private void CommandsChanged()
    {
        AddCommand.NotifyCanExecuteChanged();
        RemoveCommand.NotifyCanExecuteChanged();
        LookUpCommand.NotifyCanExecuteChanged();
    }

    private void ShowItems()
    {
        if (_view is null) return;
        var items = _view.Settings.NeverBan.Select(ItemOf).ToArray();
        EmptyText = items.Length == 0 ? T.Get("NeverBan_Empty") : "";
        if (Items.SequenceEqual(items)) return;
        var selected = Selected?.Entry;
        Items.ReplaceAll(items);
        Selected = Items.FirstOrDefault(i => i.Entry == selected);
    }

    private NeverBanItem ItemOf(string entry)
    {
        var status = Monitor.Status;
        var isAddress = NeverBanList.TryParse(entry, out var network);
        var name = isAddress ? null : status?.ProtectedNames.FirstOrDefault(n => n.Name.Equals(entry, StringComparison.OrdinalIgnoreCase));
        var addresses = name?.Addresses ?? [];
        var stopped = (status?.Skipped ?? []).Where(s => s.Reason == Skip.NeverBan && IpKey.TryParse(s.Ip, out var ip)
            && new NeverBanList(isAddress ? [network!.Value] : addresses.Where(a => NeverBanList.TryParse(a, out _)).Select(a => { NeverBanList.TryParse(a, out var n); return n!.Value; })).Contains(ip)).ToArray();
        return new NeverBanItem(entry, T.Get(!isAddress ? "NeverBan_KindName" : entry.Contains('/') ? "NeverBan_KindRange" : "NeverBan_KindAddress"),
            isAddress ? "" : addresses.Count == 0 ? T.Get("NeverBan_NameUnknown") : T.Get("NeverBan_NameNow", string.Join(", ", addresses)),
            stopped.Length == 0 ? "" : T.Get("NeverBan_Stopped", string.Join(", ", stopped.Select(s => T.Get("NeverBan_StoppedOne", s.Ip, s.Rule)).Distinct())));
    }

    private static bool IsValid(string text) => NeverBanList.TryParse(text, out _) || NeverBanList.IsDnsName(text);

    private bool CanChange => Monitor.IsConnected && _view is { CanSave: true };
    private bool CanAdd => CanChange && IsValid(NewEntry.Trim());
    private bool CanRemove => CanChange && Selected is not null;
    private bool CanLookUp => Monitor.IsConnected && _view is not null && _view.Settings.NeverBan.Any(e => !NeverBanList.TryParse(e, out _));

    [RelayCommand(CanExecute = nameof(CanAdd))]
    private async Task AddAsync()
    {
        if (!await Services.AddNeverBanAsync(NewEntry.Trim())) return;
        NewEntry = "";
        Reload();
        await LoadTask;
    }

    [RelayCommand(CanExecute = nameof(CanRemove))]
    private async Task RemoveAsync()
    {
        var item = Selected!;
        var question = item.Stopped.Length > 0 ? T.Get("NeverBan_RemoveInUse", item.Stopped) : T.Get("NeverBan_RemoveQuestion");
        if (!Services.Dialogs.Confirm(T.Get("NeverBan_RemoveTitle", item.Entry), question, T.Get("NeverBan_Remove"))) return;
        _view!.Settings.NeverBan.RemoveAll(e => e.Equals(item.Entry, StringComparison.OrdinalIgnoreCase));
        await Services.SaveAsync(_view);
        Reload();
        await LoadTask;
    }

    /// <summary>For a name that has moved. The list shows the new address with one of the next answers of the service.</summary>
    [RelayCommand(CanExecute = nameof(CanLookUp))]
    private Task LookUpAsync() => Services.DoAsync(new ControlRequest { Command = ControlCommand.LookUpNames });
}
