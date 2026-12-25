using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LogBouncer.App.Models;
using LogBouncer.App.Services;
using LogBouncer.Core.Net;
using LogBouncer.Core.Scanning;

namespace LogBouncer.App.ViewModels;

/// <summary>
/// A search through logs: which ones, how far back, progress and stop, and what can be done with an address it found.
/// Logs are only read.
/// </summary>
public abstract partial class ScanViewModel : ObservableObject
{
    private CancellationTokenSource? _cancel;

    protected ScanViewModel(AppServices services)
    {
        Services = services;
        Periods = [new(T.Get("Period_Day"), TimeSpan.FromDays(1)), new(T.Get("Period_Week"), TimeSpan.FromDays(7)), new(T.Get("Period_All"), null)];
        Period = Periods[0];
    }

    protected AppServices Services { get; }

    /// <summary>What the button that starts it says.</summary>
    public abstract string ScanText { get; }

    public IReadOnlyList<PeriodChoice> Periods { get; }
    public BulkObservableCollection<string> Warnings { get; } = [];

    [ObservableProperty]
    public partial PeriodChoice Period { get; set; }

    /// <summary>Null: the log folders of this server's sites.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FolderText), nameof(HasFolder))]
    public partial string? Folder { get; private set; }

    public string FolderText => Folder ?? ServerText;
    /// <summary>What is read while no folder is chosen.</summary>
    protected virtual string ServerText => T.Get("Callers_ThisServer");
    public bool HasFolder => Folder is not null;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsIdle))]
    [NotifyCanExecuteChangedFor(nameof(ScanCommand), nameof(StopCommand), nameof(ShowCallerCommand), nameof(ChooseFolderCommand), nameof(UseServerCommand))]
    public partial bool IsScanning { get; private set; }

    [ObservableProperty]
    public partial string Progress { get; private set; } = "";

    [ObservableProperty]
    public partial string Summary { get; protected set; } = "";

    protected DateTime? SinceUtc => Period.Age is { } age ? DateTime.UtcNow - age : null;
    private IReadOnlyList<string> Paths => Folder is { } folder ? [folder] : [.. (Services.Monitor.Status?.Sites ?? []).Select(s => s.Path).Distinct(StringComparer.OrdinalIgnoreCase).Where(Directory.Exists)];
    public bool IsIdle => !IsScanning;
    private bool CanScan => IsIdle && Services.Monitor.IsConnected;

    /// <summary>The address of the selected row.</summary>
    protected abstract string? SelectedIp { get; }
    private bool HasSelected => SelectedIp is not null;
    private bool CanShow => IsIdle && HasSelected;

    public void StateChanged() => ScanCommand.NotifyCanExecuteChanged();

    protected void SelectionChanged()
    {
        ShowCallerCommand.NotifyCanExecuteChanged();
        NeverBanCommand.NotifyCanExecuteChanged();
        CopyIpCommand.NotifyCanExecuteChanged();
    }

    [RelayCommand(CanExecute = nameof(IsIdle))]
    private void ChooseFolder()
    {
        if (Services.Pickers.PickFolder(T.Get("Callers_PickFolder"), Services.Settings.LastFolder) is not { } folder) return;
        Folder = Services.Settings.LastFolder = folder;
    }

    [RelayCommand(CanExecute = nameof(IsIdle))]
    private void UseServer() => Folder = null;

    [RelayCommand(CanExecute = nameof(CanScan))]
    protected abstract Task ScanAsync();

    /// <summary>What one caller does, to find out who it is.</summary>
    [RelayCommand(CanExecute = nameof(CanShow))]
    private async Task ShowCallerAsync()
    {
        if (!IpKey.TryParse(SelectedIp, out var ip)) return;
        var options = new ScanOptions { SinceUtc = SinceUtc, Top = 100 };
        if (await RunAsync((paths, progress, stop) => new CallerScanner(ip, options).Scan(paths, progress, stop)) is not { } report) return;
        Services.Dialogs.ShowCaller(new CallerDialogViewModel(Services, report));
    }

    [RelayCommand(CanExecute = nameof(HasSelected))]
    private async Task NeverBanAsync()
    {
        var ip = SelectedIp!;
        if (await Services.AddNeverBanAsync(ip)) OnProtected(ip);
    }

    /// <summary>The address is on the never-ban list now.</summary>
    protected abstract void OnProtected(string ip);

    [RelayCommand(CanExecute = nameof(HasSelected))]
    private void CopyIp() => Services.Copy(SelectedIp!, T.Get("Common_CopiedText", SelectedIp!));

    [RelayCommand(CanExecute = nameof(IsScanning))]
    private void Stop() => _cancel?.Cancel();

    /// <summary>One scan at a time, off the UI thread. Null when it was stopped or failed.</summary>
    protected async Task<TReport?> RunAsync<TReport>(Func<IReadOnlyList<string>, IProgress<ScanProgress>, CancellationToken, TReport> scan) where TReport : class
    {
        var paths = Paths;
        using var cancel = _cancel = new CancellationTokenSource();
        (IsScanning, Progress) = (true, T.Get("Callers_Starting"));
        // A report can arrive after the end.
        var progress = new Progress<ScanProgress>(p => { if (_cancel == cancel) Progress = TextOf(p); });
        try
        {
            return await Task.Run(() => scan(paths, progress, cancel.Token), cancel.Token);
        }
        catch (OperationCanceledException)
        {
            Services.Status.Show(StatusKind.Info, T.Get("Callers_Stopped"));
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Services.Status.Show(StatusKind.Error, T.Get("Callers_Failed", ex.Message));
            return null;
        }
        finally
        {
            _cancel = null;
            (IsScanning, Progress) = (false, "");
        }
    }

    private static string TextOf(ScanProgress p) => p.OfEventLogs
        ? T.Get("Test_Progress", T.Number(p.Requests), T.Number(p.FilesDone), T.Number(p.Files))
        : T.Get("Callers_Progress", T.Number(p.Requests), T.Number(p.FilesDone), T.Number(p.Files));

    protected static bool IsListed(string text, NeverBanList list) => IpKey.TryParse(text, out var ip) && list.Contains(ip);
}
