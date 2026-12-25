using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LogBouncer.App.Services;

namespace LogBouncer.App.ViewModels;

public sealed partial class MainViewModel : ObservableObject
{
    private readonly AppServices _services;
    private readonly CancellationTokenSource _closing = new();
    private readonly RulesViewModel _rules;

    public MainViewModel(AppServices services)
    {
        _services = services;
        SettingsPage = new SettingsViewModel(services);
        _rules = new RulesViewModel(services);
        Pages =
        [
            new OverviewViewModel(services), new BansViewModel(services, observed: false), new BansViewModel(services, observed: true),
            _rules, new TesterViewModel(services, _rules.Editor), new NeverBanViewModel(services), SettingsPage,
        ];
        services.Navigate = id => Current = Pages.First(p => p.Id == id);
        services.Monitor.PropertyChanged += (_, _) =>
        {
            OnPropertyChanged(nameof(StateText));
            OnPropertyChanged(nameof(StateKind));
            OnPropertyChanged(nameof(ConnectionTitle));
            OnPropertyChanged(nameof(ConnectionHint));
        };
        Current = Pages[0];
    }

    public IReadOnlyList<PageViewModel> Pages { get; }
    public SettingsViewModel SettingsPage { get; }
    public ServiceMonitor Monitor => _services.Monitor;
    public StatusLine Status => _services.Status;
    public AppSettings Settings => _services.Settings;

    [ObservableProperty]
    public partial PageViewModel Current { get; set; }

    partial void OnCurrentChanged(PageViewModel oldValue, PageViewModel newValue)
    {
        oldValue?.Hide();
        // A list that is refilled selects nothing for a moment.
        newValue?.Show();
    }

    /// <summary>The service in a few words, below the pages.</summary>
    public string StateText => T.Get("State_" + Monitor.State);

    public StatusKind StateKind => Monitor.State switch
    {
        ServiceState.Well => StatusKind.Success,
        ServiceState.Connecting or ServiceState.Busy => StatusKind.Info,
        ServiceState.Attention => StatusKind.Warning,
        _ => StatusKind.Error,
    };

    /// <summary>Shown above every page while the service doesn't answer as it should. Empty when it does.</summary>
    public string ConnectionTitle => Monitor.State is ServiceState.Well or ServiceState.Attention or ServiceState.Connecting ? "" : T.Get("Connection_" + Monitor.State);

    public string ConnectionHint => Monitor.State switch
    {
        ServiceState.Well or ServiceState.Attention or ServiceState.Connecting => "",
        ServiceState.Busy when Monitor.StatusReadUtc is { } read => T.Get("Connection_Busy_Since", T.Time(read)),
        ServiceState.Unreachable => T.Get("Connection_Unreachable_Hint", Monitor.Detail),
        var state => T.Get($"Connection_{state}_Hint"),
    };

    /// <summary>Runs until the window closes.</summary>
    public Task RunAsync() => Monitor.RunAsync(_closing.Token);

    [RelayCommand]
    private void Refresh()
    {
        _ = Monitor.RefreshAsync();
        Current.Reload();
    }

    public void SetWatched(bool watched)
    {
        if (Monitor.IsWatched == watched) return;
        Monitor.IsWatched = watched;
        if (watched) _ = Monitor.RefreshAsync();
    }

    public bool RequiresCloseConfirmation() => SettingsPage.IsChanged || _rules.Editor.Drafts.Count > 0;

    public bool ConfirmClose()
    {
        var question = new List<string>();
        if (SettingsPage.IsChanged) question.Add(T.Get("Settings_CloseQuestion"));
        if (_rules.Editor.Drafts is { Count: > 0 } drafts) question.Add(T.Get("Editor_CloseQuestion", string.Join(", ", drafts)));
        return _services.Dialogs.Confirm(T.Get("Settings_CloseTitle"), string.Join(Environment.NewLine, question), T.Get("Settings_CloseAnyway"));
    }

    public void Close()
    {
        _closing.Cancel();
        _services.SaveSettings();
    }
}
