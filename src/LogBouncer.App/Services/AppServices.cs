using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LogBouncer.Core.Control;
using LogBouncer.Core.Following;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Windows;

namespace LogBouncer.App.Services;

public enum PageId { Overview, Bans, Observed, Rules, Tester, NeverBan, Settings }

/// <summary>The line at the bottom of the window: what the last action did.</summary>
public sealed partial class StatusLine : ObservableObject
{
    [ObservableProperty]
    public partial string Text { get; private set; } = "";

    [ObservableProperty]
    public partial StatusKind Kind { get; private set; }

    public void Show(StatusKind kind, string text) => (Kind, Text) = (kind, text);

    [RelayCommand]
    private void Clear() => Text = "";
}

/// <summary>What the pages share, and the ways they talk to the service.</summary>
public sealed class AppServices(IServiceClient client, IDialogService dialogs, IClipboardService clipboard, IFilePickerService pickers, ISettingsStore store, IEventLogs eventLogs)
{
    public ServiceMonitor Monitor { get; init; } = new(client);
    public StatusLine Status { get; } = new();
    public IDialogService Dialogs => dialogs;
    public IFilePickerService Pickers => pickers;

    /// <summary>The Windows event logs of this server. Only the Tester reads them; the rest comes from the service.</summary>
    public IEventLogs EventLogs => eventLogs;
    public AppSettings Settings { get; } = store.Load();

    public void SaveSettings() => store.Save(Settings);

    /// <summary>Set by the main window's view model.</summary>
    public Action<PageId> Navigate { get; set; } = _ => { };

    /// <summary>A question. Null when it failed, which the status line then says.</summary>
    public async Task<ControlResponse?> AskAsync(ControlRequest request)
    {
        var (answer, error) = await TryAsync(request);
        if (error is not null) Status.Show(StatusKind.Error, error);
        return error is null ? answer : null;
    }

    /// <summary>A change. The status line says what was done; a failure can't be overlooked. True when it worked.</summary>
    public async Task<bool> DoAsync(ControlRequest request)
    {
        var (answer, error) = await TryAsync(request);
        if (error is null) Status.Show(StatusKind.Success, answer?.Message is { } done ? T.Of(done) : T.Get("Common_Done"));
        else
        {
            Status.Show(StatusKind.Error, error);
            dialogs.ShowError(T.Get("Common_NotDone"), error);
        }
        await Monitor.RefreshAsync();
        return error is null;
    }

    /// <summary>For a dialog that shows the error itself.</summary>
    public async Task<(ControlResponse? Answer, string? Error)> TryAsync(ControlRequest request)
    {
        try
        {
            var answer = await client.AskAsync(request, CancellationToken.None);
            return (answer, answer.Error is { } error ? T.Of(error) : null);
        }
        catch (ServiceUnavailableException ex)
        {
            return (null, T.Of(ex));
        }
    }

    public void Copy(string text, string done)
    {
        if (clipboard.SetText(text)) Status.Show(StatusKind.Success, done);
        else Status.Show(StatusKind.Error, T.Get("Common_ClipboardBusy"));
    }

    /// <summary>Asks first, then puts an address, range or name on the never-ban list. True when it is there now.</summary>
    public async Task<bool> AddNeverBanAsync(string entry)
    {
        if ((await AskAsync(new ControlRequest { Command = ControlCommand.GetSettings }))?.Settings is not { } view) return false;
        if (view.Settings.NeverBan.Contains(entry, StringComparer.OrdinalIgnoreCase))
        {
            Status.Show(StatusKind.Info, T.Get("NeverBan_AlreadyThere", entry));
            return true;
        }
        var wide = NeverBanList.TryParse(entry, out var network) && IsWide(network.Value);
        if (!dialogs.Confirm(T.Get("NeverBan_AddTitle", entry), T.Get(wide ? "NeverBan_AddWide" : "NeverBan_AddQuestion"), T.Get("NeverBan_Add"))) return false;
        view.Settings.NeverBan.Add(entry);
        return await SaveAsync(view);
    }

    /// <summary>The never-ban list as it is now, with everything that is protected without being on it. For a scan.</summary>
    public async Task<NeverBanList?> ReadNeverBanAsync()
    {
        if ((await AskAsync(new ControlRequest { Command = ControlCommand.GetSettings }))?.Settings is not { } view) return null;
        var texts = view.Settings.NeverBan.Concat(view.AlwaysProtected).Concat(Monitor.Status?.ProtectedNames.SelectMany(n => n.Addresses) ?? []);
        return new NeverBanList([.. NeverBanList.Defaults, .. texts.Select(t => NeverBanList.TryParse(t, out var network) ? network : null).OfType<System.Net.IPNetwork>()]);
    }

    /// <summary>The rules as the service uses them, own ones included. For a scan. Null when they aren't known, which the status line then says.</summary>
    public async Task<RuleSet?> ReadRulesAsync()
    {
        if ((await AskAsync(new ControlRequest { Command = ControlCommand.GetRules }))?.Rules is not { } view) return null;
        var rules = await Task.Run(() => RuleLoader.LoadWithDefaults(view.Files.Select(f => (f.Name, f.Text))));
        if (!rules.HasErrors) return rules;
        // The service runs with the last good ones, which nobody but the service knows.
        Status.Show(StatusKind.Error, T.Get("Test_RulesBroken"));
        return null;
    }

    public Task<bool> SaveAsync(SettingsView view) =>
        DoAsync(new ControlRequest { Command = ControlCommand.SaveSettings, Settings = view.Settings, Revision = view.Revision });

    /// <summary>More than 65,536 IPv4 addresses, or more than a provider gives one customer in IPv6.</summary>
    private static bool IsWide(System.Net.IPNetwork network) =>
        network.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? network.PrefixLength < 16 : network.PrefixLength < 48;
}
