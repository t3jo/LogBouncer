using LogBouncer.App.Services;
using LogBouncer.App.ViewModels;
using LogBouncer.Core.Control;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Storage;
using LogBouncer.Core.Tests;
using LogBouncer.Windows;

namespace LogBouncer.App.Tests;

/// <summary>A service that answers what the test says. Changes work on <see cref="Settings"/> and <see cref="Rules"/>.</summary>
internal sealed class FakeService : IServiceClient
{
    public readonly List<ControlRequest> Asked = [];
    public ServiceStatus Status = new()
    {
        Version = "0.3.0", StartedUtc = Start, Problems = [], PausedSinceUtc = null, PauseReason = null, Brake = "Off",
        Sites = [new SiteStatus("W3SVC1", @"C:\none\W3SVC1", Start, [])], Requests = 5, EnforcedRules = [], ObservedRules = 2, ActiveBans = 0, BansToday = 0, ObservedToday = 0, WaitingBans = 0,
        ProtectedNames = [], Skipped = [], EventSources = [],
    };
    public List<BanEntry> Bans = [];
    public EditableSettings Settings = new() { NeverBan = ["198.51.100.0/24"], Enforce = [] };
    public List<RuleView> Rules = [Rule("scan-php"), Rule("flood-burst", "flood")];
    /// <summary>The rules folder: name and text.</summary>
    public readonly SortedDictionary<string, string> Files = new(StringComparer.OrdinalIgnoreCase);
    public RuleImpact Impact = new("scan-php", Start, 0, 0, []);
    public Unavailable? Down;
    public ServiceMessage? Refuses;

    /// <summary>An answer waits for this, per command.</summary>
    public readonly Dictionary<ControlCommand, Task> Waits = [];

    public static readonly DateTime Start = new(2026, 12, 9, 10, 0, 0, DateTimeKind.Utc);

    public static RuleView Rule(string id, string group = "scanner", bool enforced = false) =>
        new(id, group, "About " + id, RuleOrigin.BuiltIn, null, true, enforced, false, 3, 600, null, null, 3600, [], "iis");

    public static BanEntry Ban(string ip, string rule = "scan-php", int minutes = 0, bool enforced = true) =>
        new(ip, enforced, rule, "scanner", DateTime.UtcNow.AddMinutes(-10 - minutes), DateTime.UtcNow.AddHours(1), "W3SVC1", $"GET /{ip}.php -> 404", null);

    public IEnumerable<ControlRequest> Of(ControlCommand command) => Asked.Where(a => a.Command == command);

    public async Task<ControlResponse> AskAsync(ControlRequest request, CancellationToken cancellationToken)
    {
        await Task.Yield();
        Asked.Add(request);
        if (Down is { } reason) throw new ServiceUnavailableException(reason);
        var bans = Bans.ToList();
        if (Waits.TryGetValue(request.Command, out var wait)) await wait.WaitAsync(cancellationToken);
        if (Refuses is not null && request.Command is not (ControlCommand.Status or ControlCommand.Bans or ControlCommand.GetSettings or ControlCommand.GetRules or ControlCommand.RuleImpact))
            return new ControlResponse { Error = Refuses };
        switch (request.Command)
        {
            case ControlCommand.Status: return new ControlResponse { Status = Status };
            case ControlCommand.Bans: return new ControlResponse { Bans = new BanList(bans.Count, bans) };
            case ControlCommand.GetSettings:
                return new ControlResponse
                {
                    Settings = new SettingsView(new EditableSettings { NeverBan = [.. Settings.NeverBan], Enforce = Settings.Enforce, Brake = Settings.Brake, EvidenceDays = Settings.EvidenceDays, OtherFirewall = Settings.OtherFirewall },
                        "r1", true, [], [], ["192.0.2.1"], @"C:\ProgramData\LogBouncer\settings.json"),
                };
            case ControlCommand.SaveSettings: Settings = request.Settings!; return Done("Done_Saved");
            case ControlCommand.GetRules: return new ControlResponse { Rules = new RulesView([.. Rules], [.. Files.Select(f => new RuleFileView(f.Key, f.Value, RevisionOf(f.Value)))], false, []) };
            case ControlCommand.SetEnforced:
                Rules = [.. Rules.Select(r => r.Id == request.Rule ? r with { Enforced = request.Enforce } : r)];
                return Done("Done_Enforced", request.Rule!);
            case ControlCommand.SaveRuleFile or ControlCommand.DeleteRuleFile:
                var name = request.FileName!;
                if ((Files.TryGetValue(name, out var now) ? RevisionOf(now) : "") != (request.Revision ?? "")) return new ControlResponse { Error = ServiceMessage.Of("Error_Changed", name) };
                if (request.Command == ControlCommand.DeleteRuleFile)
                {
                    Files.Remove(name);
                    return Done("Done_RuleFileDeleted", name);
                }
                if (RuleFileCheck.Of(Files.Select(f => (f.Key, f.Value)), name, request.FileText).Error is { } error) return new ControlResponse { Error = ServiceMessage.Of("Error_RuleFileInvalid") with { Inner = error.Describe() } };
                Files[name] = request.FileText!.Replace("\"enforce\"", "\"observe\"");
                return Done("Done_RuleFileSaved", name);
            case ControlCommand.RuleImpact: return new ControlResponse { Impact = Impact };
            default: return Done("Done_Paused");
        }
    }

    private static string RevisionOf(string text) => "r" + text.GetHashCode(StringComparison.Ordinal);

    private static ControlResponse Done(string code, params string[] args) => new() { Message = ServiceMessage.Of(code, args) };
}

internal sealed class FakeDialogs : IDialogService
{
    public readonly List<string> Shown = [];
    public bool Answer = true;
    public Func<ImpactDialogViewModel, bool> OnImpact = _ => true;
    public Func<BanDialogViewModel, bool> OnBan = _ => false;
    public CallerDialogViewModel? Caller;

    public bool Confirm(string title, string message, string confirmText)
    {
        Shown.Add($"{title} {message}");
        return Answer;
    }

    public void ShowError(string title, string message) => Shown.Add(message);
    public bool ShowBan(BanDialogViewModel viewModel) => OnBan(viewModel);
    public bool ShowImpact(ImpactDialogViewModel viewModel) => OnImpact(viewModel);
    public void ShowCaller(CallerDialogViewModel viewModel) => Caller = viewModel;
}

internal sealed class FakeDesktop : IClipboardService, IFilePickerService, ISettingsStore
{
    public string? Copied;
    public string? Folder;
    public AppSettings? Saved;

    public bool SetText(string text)
    {
        Copied = text;
        return true;
    }

    public string? PickFolder(string title, string? initialDir) => Folder;
    public AppSettings Load() => new();
    public void Save(AppSettings settings) => Saved = settings;
}

internal sealed class Harness
{
    public readonly FakeService Service = new();
    public readonly FakeDialogs Dialogs = new();
    public readonly FakeDesktop Desktop = new();
    public readonly FakeEventLogs Events = new();
    public readonly AppServices Services;
    public readonly MainViewModel Main;

    public Harness()
    {
        Services = new AppServices(Service, Dialogs, Desktop, Desktop, Desktop, Events) { Monitor = new ServiceMonitor(Service) { BusyAfter = TimeSpan.FromMilliseconds(150) } };
        Main = new MainViewModel(Services);
    }

    public ServiceMonitor Monitor => Services.Monitor;

    public RuleEditorViewModel Editor => Page<RulesViewModel>(PageId.Rules).Editor;

    public TPage Page<TPage>(PageId id) where TPage : PageViewModel => (TPage)Main.Pages.First(p => p.Id == id);

    /// <summary>Connects and opens a page, with its data loaded.</summary>
    public async Task<TPage> OpenAsync<TPage>(PageId id) where TPage : PageViewModel
    {
        await Monitor.RefreshAsync();
        Main.Current = Page<TPage>(id);
        await Main.Current.LoadTask;
        return (TPage)Main.Current;
    }
}
