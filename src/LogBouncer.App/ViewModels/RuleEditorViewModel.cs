using System.ComponentModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LogBouncer.App.Models;
using LogBouncer.App.Services;
using LogBouncer.Core.Control;
using LogBouncer.Core.Rules;

namespace LogBouncer.App.ViewModels;

/// <param name="Line">Null when the problem is in another file.</param>
public sealed record ProblemRow(int? Line, string Where, string Text, StatusKind Kind)
{
    public override string ToString() => $"{Where}: {Text}";
}

public sealed record ExampleChoice(string Text, RuleExample Example)
{
    public override string ToString() => Text;
}

public sealed record ReferenceRow(string Name, string Help)
{
    public override string ToString() => $"{Name}: {Help}";
}

public sealed record ReferenceGroup(string Title, IReadOnlyList<ReferenceRow> Rows);

/// <summary>
/// The files with own rules as text, one draft for each. The text is checked while it is typed, with the same check the service
/// makes before it saves. A changed rule only observes after saving; the service sees to that.
/// </summary>
public sealed partial class RuleEditorViewModel : ObservableObject
{
    private const string Ending = ".json";

    private readonly AppServices _services;
    private readonly RulesViewModel _page;
    private IReadOnlyList<RuleFileView> _saved = [];
    private IReadOnlySet<string> _enforce = new HashSet<string>();
    private int _check;

    public RuleEditorViewModel(AppServices services, RulesViewModel page)
    {
        (_services, _page) = (services, page);
        Examples = [.. RuleText.Examples.Select(e => new ExampleChoice(T.Of(ServiceMessage.Of(e.Name)), e))];
        Example = Examples[0];
        Reference = [.. RuleReference.Sections.Select(s => new ReferenceGroup(T.Of(s.Title), [.. s.Entries.Select(e => new ReferenceRow(e.Name, T.Of(e.Help)))]))];
    }

    public BulkObservableCollection<EditedFile> Files { get; } = [];
    public BulkObservableCollection<ProblemRow> Problems { get; } = [];
    public IReadOnlyList<ExampleChoice> Examples { get; }
    public IReadOnlyList<ReferenceGroup> Reference { get; }

    /// <summary>"Try on logs" was chosen for this file.</summary>
    public event EventHandler<EditedFile>? TryRequested;

    /// <summary>How long to wait after a key before the text is checked.</summary>
    internal TimeSpan CheckDelay { get; init; } = TimeSpan.FromMilliseconds(300);

    /// <summary>The check that runs, or the last one.</summary>
    internal Task Checking { get; private set; } = Task.CompletedTask;

    /// <summary>The files are known, so it can be said that there are none.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EmptyText))]
    [NotifyCanExecuteChangedFor(nameof(NewCommand))]
    public partial bool IsReady { get; private set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EmptyText), nameof(HasFile))]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(RevertCommand), nameof(DeleteCommand), nameof(InsertCommand), nameof(TryCommand))]
    public partial EditedFile? Selected { get; set; }

    public bool HasFile => Selected is not null;
    public string EmptyText => IsReady && !HasFile ? T.Get("Editor_Empty") : "";

    [ObservableProperty]
    public partial ExampleChoice Example { get; set; }

    [ObservableProperty]
    public partial bool ShowsReference { get; set; } = true;

    /// <summary>The line the view should go to. The view sets it back to null.</summary>
    [ObservableProperty]
    public partial int? GoToLine { get; set; }

    [ObservableProperty]
    public partial ProblemRow? SelectedProblem { get; set; }

    partial void OnSelectedProblemChanged(ProblemRow? value)
    {
        if (value?.Line is { } line) GoToLine = line;
    }

    /// <summary>What the last check says, in a few words.</summary>
    [ObservableProperty]
    public partial string CheckText { get; private set; } = "";

    [ObservableProperty]
    public partial StatusKind CheckKind { get; private set; }

    /// <summary>Which rules stop banning when this is saved, or empty.</summary>
    [ObservableProperty]
    public partial string ObservingText { get; private set; } = "";

    /// <summary>Why the name can't be used, or empty.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand))]
    public partial string NameHint { get; private set; } = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(TryCommand))]
    public partial bool HasErrors { get; private set; }

    /// <summary>It is being saved, so the text can't be changed.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(RevertCommand), nameof(DeleteCommand), nameof(InsertCommand), nameof(NewCommand))]
    public partial bool IsSaving { get; private set; }

    /// <summary>The names of files that would be lost when the app closes.</summary>
    public IReadOnlyList<string> Drafts => [.. Files.Where(f => f.IsChanged).Select(f => f.Name)];

    partial void OnSelectedChanged(EditedFile? oldValue, EditedFile? newValue)
    {
        if (oldValue is not null) oldValue.PropertyChanged -= OnFileChanged;
        if (newValue is not null) newValue.PropertyChanged += OnFileChanged;
        Problems.ReplaceAll([]);
        (CheckText, ObservingText, HasErrors) = ("", "", false);
        ShowNameHint();
        Check(TimeSpan.Zero);
    }

    private void OnFileChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(EditedFile.Text) or nameof(EditedFile.Name)) Check(CheckDelay);
        if (e.PropertyName is nameof(EditedFile.Name) or nameof(EditedFile.IsNew)) ShowNameHint();
        SaveCommand.NotifyCanExecuteChanged();
        RevertCommand.NotifyCanExecuteChanged();
    }

    private void ShowNameHint() => NameHint = Selected is not { IsNew: true } file ? ""
        : !SettingsSource.IsGoodName(file.Name) ? T.Get("Editor_NameInvalid")
        : Files.Any(f => f != file && IsSame(f.Name, file.Name)) || _saved.Any(f => IsSame(f.Name, file.Name)) ? T.Get("Editor_NameTaken") : "";

    private static bool IsSame(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);

    public void StateChanged()
    {
        SaveCommand.NotifyCanExecuteChanged();
        DeleteCommand.NotifyCanExecuteChanged();
    }

    // --- the files

    /// <summary>Asks the service for the files. Drafts stay as they are. Null when it didn't answer.</summary>
    internal async Task<RulesView?> LoadAsync(Func<bool> isCurrent)
    {
        if ((await _services.AskAsync(new ControlRequest { Command = ControlCommand.GetRules }))?.Rules is not { } view) return null;
        if ((await _services.AskAsync(new ControlRequest { Command = ControlCommand.GetSettings }))?.Settings is not { } settings) return null;
        if (isCurrent()) Take(view.Files, settings.Settings.Enforce);
        return view;
    }

    private void Take(IReadOnlyList<RuleFileView> saved, IEnumerable<string> enforce)
    {
        (_saved, _enforce) = (saved, enforce.ToHashSet(StringComparer.OrdinalIgnoreCase));
        foreach (var file in Files) file.Take(saved.FirstOrDefault(s => IsSame(s.Name, file.Name)));
        var files = Files.Where(f => f.IsChanged || saved.Any(s => IsSame(s.Name, f.Name))).ToList();
        files.AddRange(saved.Where(s => !files.Any(f => IsSame(f.Name, s.Name))).Select(s => new EditedFile(s.Name, s.Text, s)));
        Show(files, Selected);
        IsReady = true;
        Check(TimeSpan.Zero);
    }

    private void Show(IEnumerable<EditedFile> files, EditedFile? selected)
    {
        var sorted = files.OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase).ToArray();
        if (!Files.SequenceEqual(sorted)) Files.ReplaceAll(sorted);
        // A list that is refilled selects nothing for a moment.
        Selected = selected is not null && Files.Contains(selected) ? selected : Files.FirstOrDefault();
    }

    /// <summary>Opens a rule: its file, or for a built-in one a new file with a copy that takes its place.</summary>
    internal void Open(RuleView rule)
    {
        var file = rule.Origin == RuleOrigin.BuiltIn ? Files.FirstOrDefault(f => f.IsNew && f.CustomizedId == rule.Id) : Files.FirstOrDefault(f => IsSame(f.Name, rule.File ?? ""));
        if (file is null && rule.Origin == RuleOrigin.BuiltIn && RuleText.Customize(rule.Id) is { } text)
            file = Add(new EditedFile(FreeFileName(rule.Id), text, null) { CustomizedId = rule.Id });
        if (file is null) return;
        Selected = file;
        GoToLine = RuleText.LineOf(file.Text, rule.Id);
    }

    private EditedFile Add(EditedFile file)
    {
        Show(Files.Append(file), file);
        return file;
    }

    private string FreeFileName(string name) => RuleText.FreeName(name, Ending, Files.Select(f => f.Name).Concat(_saved.Select(f => f.Name)));

    /// <summary>Every id that is in use, in drafts as well.</summary>
    private IEnumerable<string> TakenIds() => new[] { RuleLoader.LoadDefaults() }.Concat(Files.Select(f => RuleLoader.Load([(f.Name, f.Text)]))).SelectMany(s => s.Rules.Concat(s.Disabled)).Select(r => r.Id);

    // --- checking

    private void Check(TimeSpan delay) => Checking = CheckSelectedAsync(delay);

    private async Task CheckSelectedAsync(TimeSpan delay)
    {
        var check = ++_check;
        if (Selected is not { } file) return;
        if (delay > TimeSpan.Zero) await Task.Delay(delay);
        if (check != _check) return;
        var (saved, enforce) = (_saved, _enforce);
        var result = await CheckAsync(file);
        var stops = await Task.Run(() => result.Unproven(ActiveOf(saved), enforce).Where(r => RuleFileCheck.WouldBan(r, enforce)).Select(r => r.Id).ToArray());
        if (check != _check) return; // the text is another one by now

        var rows = result.Problems.Select(p => IsSame(p.File, file.Name)
            ? new ProblemRow(p.Line, p.RuleId is null ? T.Get("Editor_Line", p.Line ?? 1) : T.Get("Editor_LineRule", p.Line ?? 1, p.RuleId), T.Of(p.Message), KindOf(p))
            : new ProblemRow(null, p.File, T.Of(p.Message), KindOf(p))).ToArray();
        if (!Problems.SequenceEqual(rows)) Problems.ReplaceAll(rows);
        HasErrors = result.Error is not null;
        var count = result.After.Rules.Concat(result.After.Disabled).Count(r => IsSame(r.File, file.Name));
        (CheckKind, CheckText) = HasErrors ? (StatusKind.Error, T.Get("Editor_HasErrors")) : rows.Length > 0 ? (StatusKind.Warning, T.Get("Editor_HasWarnings")) : (StatusKind.Success, T.Count("Editor_Good", count));
        ObservingText = HasErrors || !file.IsChanged || stops.Length == 0 ? "" : T.Get("Editor_WillObserve", string.Join(", ", stops));
    }

    private static StatusKind KindOf(RuleProblem problem) => problem.Level == ProblemLevel.Error ? StatusKind.Error : StatusKind.Warning;

    /// <summary>The text as it is now, beside the other files as the service has them.</summary>
    internal Task<RuleFileCheck> CheckAsync(EditedFile file)
    {
        var (saved, name, text) = (_saved, file.Name, file.Text);
        return Task.Run(() => RuleFileCheck.Of(saved.Select(f => (f.Name, f.Text)), name, text));
    }

    private static RuleSet ActiveOf(IReadOnlyList<RuleFileView> saved) => RuleLoader.LoadWithDefaults(saved.Select(f => (f.Name, f.Text)));

    // --- commands

    private bool CanNew => IsReady && !IsSaving;
    private bool CanEdit => HasFile && !IsSaving;
    private bool CanSave => CanEdit && Selected!.IsChanged && !HasErrors && NameHint.Length == 0 && _services.Monitor.IsConnected;
    private bool CanRevert => CanEdit && Selected is { IsNew: false } file && (file.IsChanged || file.IsOutdated);
    private bool CanDelete => CanEdit && (Selected!.IsNew || _services.Monitor.IsConnected);
    private bool CanTry => HasFile && !HasErrors;

    [RelayCommand(CanExecute = nameof(CanNew))]
    private void New() => Add(new EditedFile(FreeFileName("my-rules"), RuleText.FileOf(RuleText.Examples[0], TakenIds()), null));

    [RelayCommand(CanExecute = nameof(CanEdit))]
    private void Insert()
    {
        var file = Selected!;
        if (RuleText.Add(file.Text, Example.Example, TakenIds()) is not { } text)
        {
            _services.Status.Show(StatusKind.Error, T.Get("Editor_CantInsert"));
            return;
        }
        file.Text = text;
        var id = RuleLoader.Load([(file.Name, text)]).Rules.LastOrDefault()?.Id;
        GoToLine = id is null ? null : RuleText.LineOf(text, id);
    }

    [RelayCommand(CanExecute = nameof(CanTry))]
    private void Try() => TryRequested?.Invoke(this, Selected!);

    [RelayCommand(CanExecute = nameof(CanSave))]
    private async Task SaveAsync()
    {
        var file = Selected!;
        IsSaving = true;
        try
        {
            Check(TimeSpan.Zero); // what was typed last may not be checked yet
            await Checking;
            if (HasErrors || Selected != file) return;
            // Keys add Windows line ends. A file that has others keeps them.
            if (file.Saved is { } before && before.Text.Contains('\n') && !before.Text.Contains("\r\n", StringComparison.Ordinal)) file.Text = file.Text.Replace("\r\n", "\n", StringComparison.Ordinal);
            if (await _services.DoAsync(new ControlRequest { Command = ControlCommand.SaveRuleFile, FileName = file.Name, FileText = file.Text, Revision = file.Saved?.Revision })) file.WasSaved();
            await ReloadAsync(); // also after a failure: another administrator may have changed the file
        }
        finally
        {
            IsSaving = false;
        }
    }

    [RelayCommand(CanExecute = nameof(CanRevert))]
    private void Revert()
    {
        var file = Selected!;
        if (!_services.Dialogs.Confirm(T.Get("Editor_RevertTitle", file.Name), T.Get("Editor_RevertQuestion"), T.Get("Editor_Revert"))) return;
        if (!file.Revert()) Show(Files.Where(f => f != file), null);
        else Check(TimeSpan.Zero);
        RevertCommand.NotifyCanExecuteChanged();
    }

    [RelayCommand(CanExecute = nameof(CanDelete))]
    private async Task DeleteAsync()
    {
        var file = Selected!;
        if (file.IsNew)
        {
            if (_services.Dialogs.Confirm(T.Get("Editor_DeleteTitle", file.Name), T.Get("Editor_DiscardQuestion"), T.Get("Editor_Delete"))) Show(Files.Where(f => f != file), null);
            return;
        }
        var saved = _saved;
        var (gone, back) = await Task.Run(() =>
        {
            var before = ActiveOf(saved);
            var after = ActiveOf([.. saved.Where(f => !IsSame(f.Name, file.Name))]);
            var ids = before.Rules.Concat(before.Disabled).Where(r => !r.IsBuiltIn && IsSame(r.File, file.Name)).Select(r => r.Id).ToArray();
            var builtIn = after.Rules.Where(r => r.IsBuiltIn).Select(r => r.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            return (string.Join(", ", ids.Where(id => !builtIn.Contains(id))), string.Join(", ", ids.Where(builtIn.Contains)));
        });
        string[] question = [T.Get("Editor_DeleteQuestion"), .. gone.Length > 0 ? [T.Get("Editor_DeleteGone", gone)] : Array.Empty<string>(), .. back.Length > 0 ? [T.Get("Editor_DeleteBack", back)] : Array.Empty<string>()];
        if (!_services.Dialogs.Confirm(T.Get("Editor_DeleteTitle", file.Name), string.Join(Environment.NewLine, question), T.Get("Editor_Delete"))) return;
        IsSaving = true;
        try
        {
            if (await _services.DoAsync(new ControlRequest { Command = ControlCommand.DeleteRuleFile, FileName = file.Name, Revision = file.Saved!.Revision })) Show(Files.Where(f => f != file), null);
            await ReloadAsync();
        }
        finally
        {
            IsSaving = false;
        }
    }

    private async Task ReloadAsync()
    {
        _page.Reload();
        await _page.LoadTask;
        await Checking;
    }
}
