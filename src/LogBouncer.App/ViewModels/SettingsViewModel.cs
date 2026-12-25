using System.Reflection;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LogBouncer.App.Models;
using LogBouncer.App.Services;
using LogBouncer.Core.Control;

namespace LogBouncer.App.ViewModels;

public sealed record ThemeChoice(string Text, AppTheme Theme)
{
    public override string ToString() => Text;
}

/// <summary>The service's settings as a draft that is saved in one go, and the app's own theme.</summary>
public sealed partial class SettingsViewModel : PageViewModel
{
    private SettingsView? _view;

    public SettingsViewModel(AppServices services) : base(services, PageId.Settings)
    {
        Themes = [.. Enum.GetValues<AppTheme>().Select(t => new ThemeChoice(T.Get("Theme_" + t), t))];
        Theme = Themes.First(t => t.Theme == services.Settings.Theme);
    }

    public IReadOnlyList<ThemeChoice> Themes { get; }
    public BulkObservableCollection<string> Problems { get; } = [];

    /// <summary>The name, version and copyright of this app. The service's version is on the Overview.</summary>
    public string About { get; } = T.Get("Settings_About",
        (typeof(SettingsViewModel).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "?").Split('+')[0],
        typeof(SettingsViewModel).Assembly.GetCustomAttribute<AssemblyCopyrightAttribute>()?.Copyright ?? "");

    public string LicenseText { get; } = Read("License.txt");
    public string NoticesText { get; } = Read("Notices.txt");

    private static string Read(string name)
    {
        using var reader = new StreamReader(typeof(SettingsViewModel).Assembly.GetManifestResourceStream(name)!);
        return reader.ReadToEnd();
    }

    /// <summary>The view applies a new theme.</summary>
    public event EventHandler? ThemeChanged;

    [ObservableProperty]
    public partial ThemeChoice Theme { get; set; }

    partial void OnThemeChanged(ThemeChoice value)
    {
        if (value is null || Services.Settings.Theme == value.Theme) return;
        Services.Settings.Theme = value.Theme;
        Services.SaveSettings();
        ThemeChanged?.Invoke(this, EventArgs.Empty);
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsChanged), nameof(BrakeHint))]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(RevertCommand))]
    public partial long BrakeBans { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsChanged), nameof(BrakeHint))]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(RevertCommand))]
    public partial long BrakeExploitBans { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsChanged))]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(RevertCommand))]
    public partial long BrakeMinutes { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsChanged))]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(RevertCommand))]
    public partial long EvidenceDays { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsChanged))]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(RevertCommand))]
    public partial bool OtherFirewall { get; set; }

    [ObservableProperty]
    public partial string FilePath { get; private set; } = "";

    [ObservableProperty]
    public partial string LogFolders { get; private set; } = "";

    /// <summary>The service gave its settings, so there is something to change.</summary>
    [ObservableProperty]
    public partial bool CanEdit { get; private set; }

    public string BrakeHint => BrakeExploitBans < BrakeBans ? T.Get("Settings_BrakeOrder") : "";

    public bool IsChanged => _view?.Settings is { } s && (BrakeBans, BrakeExploitBans, BrakeMinutes, EvidenceDays, OtherFirewall)
        != (s.Brake.Bans, s.Brake.ExploitBans, s.Brake.Minutes, s.EvidenceDays, s.OtherFirewall);

    protected override async Task<bool> LoadAsync(Func<bool> isCurrent)
    {
        if (!Monitor.IsConnected) return false;
        if (IsChanged) return true; // a draft that isn't saved yet stays when the page is opened again
        if ((await Services.AskAsync(new ControlRequest { Command = ControlCommand.GetSettings }))?.Settings is not { } view) return false;
        if (isCurrent() && !IsChanged) Take(view);
        return true;
    }

    private void Take(SettingsView view)
    {
        _view = view;
        var s = view.Settings;
        (BrakeBans, BrakeExploitBans, BrakeMinutes, EvidenceDays, OtherFirewall) = (s.Brake.Bans, s.Brake.ExploitBans, s.Brake.Minutes, s.EvidenceDays, s.OtherFirewall);
        FilePath = view.Path;
        LogFolders = view.LogFolders.Count == 0 ? T.Get("Settings_FromIis") : string.Join(Environment.NewLine, view.LogFolders);
        Problems.ReplaceAll(view.Problems.Select(T.Of));
        CanEdit = view.CanSave;
        OnPropertyChanged(nameof(IsChanged));
        SaveCommand.NotifyCanExecuteChanged();
        RevertCommand.NotifyCanExecuteChanged();
    }

    protected override void OnStateChanged() => SaveCommand.NotifyCanExecuteChanged();

    private bool CanSave => Monitor.IsConnected && CanEdit && IsChanged && BrakeHint.Length == 0;

    [RelayCommand(CanExecute = nameof(CanSave))]
    private async Task SaveAsync()
    {
        var s = _view!.Settings;
        // A copy: when the save fails, the draft still differs from what the service has.
        var wanted = new EditableSettings
        {
            NeverBan = s.NeverBan, Enforce = s.Enforce, OtherFirewall = OtherFirewall, EvidenceDays = (int)EvidenceDays,
            Brake = new BrakeSettings { Bans = (int)BrakeBans, ExploitBans = (int)BrakeExploitBans, Minutes = (int)BrakeMinutes },
        };
        if (!await Services.SaveAsync(_view with { Settings = wanted })) return;
        _view = _view with { Settings = wanted };
        Reload();
        await LoadTask;
    }

    [RelayCommand(CanExecute = nameof(IsChanged))]
    private async Task RevertAsync()
    {
        Take(_view!);
        Reload(); // somebody else may have changed the file meanwhile
        await LoadTask;
    }
}
