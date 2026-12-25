using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LogBouncer.Core.IO;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Storage;
using LogBouncer.Core.Text;
using Microsoft.Extensions.Logging;

namespace LogBouncer.Core.Control;

/// <param name="RulesKey">Differs when the rules differ.</param>
public sealed record Configuration(ServiceSettings Settings, IReadOnlyList<Rule> Rules, string RulesKey)
{
    /// <summary>Rules that are switched off in their file.</summary>
    public IReadOnlyList<Rule> Disabled { get; init; } = [];
}

/// <summary>
/// Reads settings.json and the rules folder, and notices changes. Files with errors are refused: the last good ones stay active,
/// also after a restart. Without any good ones the built-in rules run and nothing is enforced. Changes from the app are checked
/// first, written in one step, and leave comments alone.
/// </summary>
public sealed partial class SettingsSource(string folder, Store store, ILogger<SettingsSource> logger)
{
    public const string FileName = "settings.json";
    public const string RulesFolder = "rules";
    public const int MaxRuleFile = 256 * 1024;
    private const string LastGood = "last_good_settings";

    private string? _seen;

    public Configuration Current { get; private set; } = new(new ServiceSettings(), RuleLoader.LoadDefaults().Rules, "");

    /// <summary>What is wrong with the files now. <see cref="Refused"/>: they aren't in use because of it.</summary>
    public IReadOnlyList<ServiceMessage> Problems { get; private set; } = [];
    public bool Refused { get; private set; }

    /// <summary>Reads the files again. True when <see cref="Current"/> changed.</summary>
    public bool Refresh()
    {
        var problems = new List<ServiceMessage>();
        Dictionary<string, string> files;
        try
        {
            files = ReadFiles();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // An editor can hold the file for a moment. At start there must be something to run with all the same.
            Problems = [ServiceMessage.Of("Settings_CantRead", ex.Message)];
            Refused = true;
            return _seen is null && UseLastGood();
        }
        var text = JsonSerializer.Serialize(files, SettingsJsonContext.Default.DictionaryStringString);
        if (text == _seen) return false;
        var first = _seen is null;
        _seen = text;

        var lastGood = store.GetState(LastGood);
        var configuration = !files.ContainsKey(FileName) && lastGood is not null && Files(lastGood).ContainsKey(FileName)
            ? Missing(problems)
            : Load(files, problems);
        (Problems, Refused) = (problems, configuration is null);
        foreach (var problem in problems) logger.LogWarning("Settings: {Problem}", problem);
        if (configuration is null) return first && UseLastGood();
        Current = configuration;
        if (text != lastGood) store.SetState(LastGood, text);
        return true;
    }

    private static Configuration? Missing(List<ServiceMessage> problems)
    {
        problems.Add(ServiceMessage.Of("Settings_Missing"));
        return null;
    }

    private bool UseLastGood()
    {
        if (store.GetState(LastGood) is not { } text || Load(Files(text), []) is not { } configuration) return false;
        Current = configuration;
        return true;
    }

    private static Dictionary<string, string> Files(string text) => JsonSerializer.Deserialize(text, SettingsJsonContext.Default.DictionaryStringString) ?? [];

    private Dictionary<string, string> ReadFiles()
    {
        var files = new Dictionary<string, string>();
        var settings = Path.Combine(folder, FileName);
        if (File.Exists(settings)) files[FileName] = File.ReadAllText(settings);
        var rules = Path.Combine(folder, RulesFolder);
        if (Directory.Exists(rules))
            foreach (var file in Directory.GetFiles(rules, "*.json").Order(StringComparer.OrdinalIgnoreCase))
                files[RulesFolder + "/" + Path.GetFileName(file)] = File.ReadAllText(file);
        return files;
    }

    private static Configuration? Load(Dictionary<string, string> files, List<ServiceMessage> problems)
    {
        var settings = files.TryGetValue(FileName, out var json) ? ServiceSettings.Parse(json, problems) : new ServiceSettings();
        var own = files.Where(f => f.Key != FileName).OrderBy(f => f.Key, StringComparer.OrdinalIgnoreCase).Select(f => (f.Key, f.Value)).ToArray();
        var rules = RuleLoader.LoadWithDefaults(own);
        problems.AddRange(rules.Problems.Select(p => p.Describe()));
        if (settings is null || rules.HasErrors) return null;
        // An id that no longer exists must not put the whole file out of use, the never-ban list with it.
        foreach (var id in settings.Enforce.Where(id => !rules.Rules.Any(r => r.Id.Equals(id, StringComparison.OrdinalIgnoreCase))))
            problems.Add(ServiceMessage.Of("Settings_EnforceUnknown", id));
        return new Configuration(settings, rules.Rules, string.Join('\n', own.Select(f => f.Key + "\n" + f.Value))) { Disabled = rules.Disabled };
    }

    // --- changes from the app and logbouncer. Each returns why nothing was saved, or null.

    private string SettingsPath => Path.Combine(folder, FileName);
    private string RulePath(string name) => Path.Combine(folder, RulesFolder, name);

    /// <summary>settings.json as it is now.</summary>
    public SettingsView View(IReadOnlyList<string> alwaysProtected)
    {
        var problems = new List<ServiceMessage>();
        var (text, _) = ReadText(SettingsPath);
        // Without a file: the settings that are active, but only a first one can be written.
        var file = text is null ? null : ServiceSettings.ReadFile(text, problems);
        var canSave = text is null ? store.GetState(LastGood) is not { } good || !Files(good).ContainsKey(FileName) : ServiceSettings.Parse(text, []) is not null;
        if (!canSave && text is not null && file is not null) ServiceSettings.Parse(text, problems);
        if (!canSave && text is null) Missing(problems);
        return new SettingsView(Editable(file ?? new SettingsFile()), RevisionOf(text), canSave, problems, file?.LogFolders ?? [], alwaysProtected, SettingsPath);
    }

    public ServiceMessage? Save(EditableSettings wanted, string? revision)
    {
        var (text, bom) = ReadText(SettingsPath);
        if (RevisionOf(text) != revision) return ServiceMessage.Of("Error_Changed", FileName);
        return Write(text, bom, wanted);
    }

    /// <summary>Makes a rule ban, or only observe, in whichever file decides that.</summary>
    public ServiceMessage? SetEnforced(Rule rule, bool enforce)
    {
        if (!enforce && rule.Mode == RuleMode.Enforce && !rule.IsBuiltIn)
        {
            var (rules, rulesBom) = ReadText(Path.Combine(folder, rule.File));
            if (rules is null || Observing(rules, rule) is not { } changed) return ServiceMessage.Of("Error_RuleModeEdit", rule.File);
            if (TryWrite(Path.Combine(folder, rule.File), changed, rulesBom, rule.File) is { } failed) return failed;
        }
        var (text, bom) = ReadText(SettingsPath);
        var problems = new List<ServiceMessage>();
        var file = ServiceSettings.ReadFile(text ?? "{ }", problems);
        if (file is null) return Invalid(problems[0]);
        var wanted = Editable(file);
        var isListed = wanted.Enforce.Contains(rule.Id, StringComparer.OrdinalIgnoreCase);
        if (enforce && rule.Mode != RuleMode.Enforce && !isListed) wanted.Enforce.Add(rule.Id);
        else if (!enforce && isListed) wanted.Enforce.RemoveAll(id => id.Equals(rule.Id, StringComparison.OrdinalIgnoreCase));
        else return null;
        return Write(text, bom, wanted);
    }

    public IReadOnlyList<RuleFileView> RuleFiles() =>
        Directory.Exists(Path.Combine(folder, RulesFolder))
            ? [.. Directory.GetFiles(Path.Combine(folder, RulesFolder), "*.json").Order(StringComparer.OrdinalIgnoreCase)
                .Select(f => (Name: Path.GetFileName(f), ReadText(f).Text)).Where(f => f.Text is not null).Select(f => new RuleFileView(f.Name, f.Text!, RevisionOf(f.Text)))]
            : [];

    /// <summary>
    /// Saves a rule file. A rule in it that is new, or finds something else than before, only observes afterwards: nobody has seen
    /// yet whom it would ban. The one way to make a rule ban is <see cref="SetEnforced"/>.
    /// </summary>
    /// <param name="observing">The rules that would have banned otherwise.</param>
    public ServiceMessage? SaveRuleFile(string name, string text, string? revision, out IReadOnlyList<string> observing)
    {
        observing = [];
        var files = RuleFiles();
        if (files.FirstOrDefault(f => f.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) is { } existing) name = existing.Name;
        else if (!IsGoodName(name)) return ServiceMessage.Of("Error_RuleFileName", Printable.Clean(name, 100));
        if (text.Length > MaxRuleFile) return ServiceMessage.Of("Error_RuleFileTooLarge");
        var (before, bom) = ReadText(RulePath(name));
        if (RevisionOf(before) != (revision ?? "")) return ServiceMessage.Of("Error_Changed", name);
        var check = RuleFileCheck.Of(files.Select(f => (f.Name, f.Text)), name, text);
        if (check.Error is { } error) return ServiceMessage.Of("Error_RuleFileInvalid") with { Inner = error.Describe() };

        return Change(check, text, bom, out observing);
    }

    /// <summary>Deletes a rule file. A built-in rule that comes back only observes, unless it banned before just as it is.</summary>
    public ServiceMessage? DeleteRuleFile(string name, string? revision, out IReadOnlyList<string> observing)
    {
        observing = [];
        var files = RuleFiles();
        if (files.FirstOrDefault(f => f.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) is not { } file) return ServiceMessage.Of("Error_NoSuchFile", Printable.Clean(name, 100));
        if (file.Revision != revision) return ServiceMessage.Of("Error_Changed", file.Name);
        return Change(RuleFileCheck.Of(files.Select(f => (f.Name, f.Text)), file.Name, null), null, false, out observing);
    }

    /// <summary>
    /// settings.json goes first: when the rule file can't be written after that, a rule observes that could ban, never the other
    /// way round. Nothing takes effect between the two, because the files are read again only afterwards.
    /// </summary>
    /// <param name="text">Null: the file is deleted.</param>
    private ServiceMessage? Change(RuleFileCheck check, string? text, bool bom, out IReadOnlyList<string> observing)
    {
        observing = [];
        var active = new RuleSet(Current.Rules, []) { Disabled = Current.Disabled };
        var unproven = check.Unproven(active, Current.Settings.Enforce);
        var (settings, settingsBom) = ReadText(SettingsPath);
        var problems = ProblemsOf(settings);
        // Nobody can say whom "enforce" lists there, and once the file is repaired these rules would ban.
        if (problems.Count > 0 && unproven.Count > 0) return Invalid(problems[0]);

        foreach (var rule in unproven.Where(r => r.Mode == RuleMode.Enforce && !r.IsBuiltIn))
        {
            text = Observing(text!, rule);
            if (text is null) return ServiceMessage.Of("Error_RuleModeEdit", check.Name);
        }

        var hasChanged = false;
        string[] stopped = [];
        if (problems.Count == 0)
        {
            var wanted = Editable(ServiceSettings.ReadFile(settings ?? "{ }", [])!);
            var listed = wanted.Enforce.ToHashSet(StringComparer.OrdinalIgnoreCase);
            stopped = [.. unproven.Where(r => RuleFileCheck.WouldBan(r, listed)).Select(r => r.Id)];
            var gone = check.Gone(active).Concat(stopped).ToHashSet(StringComparer.OrdinalIgnoreCase);
            hasChanged = wanted.Enforce.RemoveAll(gone.Contains) > 0;
            if (hasChanged && Write(settings, settingsBom, wanted) is { } failed) return failed;
        }
        if ((text is null ? TryDelete(RulePath(check.Name), check.Name) : TryWrite(RulePath(check.Name), text, bom, check.Name)) is { } notSaved)
        {
            if (hasChanged) TryWrite(SettingsPath, settings!, settingsBom, FileName);
            return notSaved;
        }
        observing = stopped;
        return null;
    }

    private static ServiceMessage? TryDelete(string path, string name)
    {
        try
        {
            File.Delete(path);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return ServiceMessage.Of("Error_CantDelete", name, ex.Message);
        }
    }

    private static ServiceMessage Invalid(ServiceMessage problem) => ServiceMessage.Of("Error_SettingsInvalid") with { Inner = problem };

    /// <summary>Why settings.json can't be changed as it is.</summary>
    private List<ServiceMessage> ProblemsOf(string? text)
    {
        var problems = new List<ServiceMessage>();
        if (text is not null) ServiceSettings.Parse(text, problems);
        else if (_seen is not null && store.GetState(LastGood) is { } good && Files(good).ContainsKey(FileName)) Missing(problems);
        return problems;
    }

    /// <summary>Changes only what differs. The result has to read back as exactly what was wanted.</summary>
    private ServiceMessage? Write(string? text, bool bom, EditableSettings wanted)
    {
        var problems = ProblemsOf(text);
        if (problems.Count > 0) return Invalid(problems[0]);
        var file = ServiceSettings.ReadFile(text ?? "{ }", [])!;
        var now = Editable(file);

        string changed;
        try
        {
            var edit = new JsonTextEdit(text ?? "{\r\n}\r\n");
            void List(string name, List<string> before, List<string> after) => edit.ChangeList(name,
                before.Except(after, StringComparer.OrdinalIgnoreCase), after.Except(before, StringComparer.OrdinalIgnoreCase));
            List("neverBan", now.NeverBan, wanted.NeverBan);
            List("enforce", now.Enforce, wanted.Enforce);
            if (now.Brake.Bans != wanted.Brake.Bans) edit.Set($"{wanted.Brake.Bans}", "brake", "bans");
            if (now.Brake.ExploitBans != wanted.Brake.ExploitBans) edit.Set($"{wanted.Brake.ExploitBans}", "brake", "exploitBans");
            if (now.Brake.Minutes != wanted.Brake.Minutes) edit.Set($"{wanted.Brake.Minutes}", "brake", "minutes");
            if (now.OtherFirewall != wanted.OtherFirewall) edit.Set(wanted.OtherFirewall ? "true" : "false", "otherFirewall");
            if (now.EvidenceDays != wanted.EvidenceDays) edit.Set($"{wanted.EvidenceDays}", "evidenceDays");
            changed = edit.ToString();
        }
        catch (JsonException)
        {
            return ServiceMessage.Of("Error_SettingsEdit");
        }
        if (changed == text) return null;
        if (ServiceSettings.Parse(changed, problems) is null) return ServiceMessage.Of("Error_SettingsValue") with { Inner = problems[0] };
        var result = ServiceSettings.ReadFile(changed, [])!;
        if (!IsSame(Editable(result), wanted) || !(result.LogFolders ?? []).SequenceEqual(file.LogFolders ?? [])) return ServiceMessage.Of("Error_SettingsEdit");
        return TryWrite(SettingsPath, changed, bom, FileName);
    }

    private static ServiceMessage? TryWrite(string path, string text, bool bom, string name)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            FileReplace.Write(path, text, bom);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return ServiceMessage.Of("Error_CantSave", name, ex.Message);
        }
    }

    /// <summary>The rule file with "mode": "observe" for this rule, or null when that can't be done safely.</summary>
    private static string? Observing(string text, Rule rule)
    {
        try
        {
            var edit = new JsonTextEdit(text);
            if (!edit.SetInItems("rules", "id", rule.Id, "mode", "\"observe\"")) return null;
            var (before, after) = (RuleLoader.Load([(rule.File, text)]), RuleLoader.Load([(rule.File, edit.ToString())]));
            static string Key(Rule r) => r.Id + r.Fingerprint + r.StartAt;
            return !after.HasErrors && after.Rules.Select(Key).SequenceEqual(before.Rules.Select(Key)) && after.Rules.All(r => r.Id != rule.Id || r.Mode == RuleMode.Observe)
                ? edit.ToString() : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static EditableSettings Editable(SettingsFile file) => new()
    {
        NeverBan = [.. (file.NeverBan ?? []).Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => e.Trim())],
        Enforce = [.. (file.Enforce ?? []).Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => e.Trim())],
        Brake = file.Brake ?? new BrakeSettings(),
        OtherFirewall = file.OtherFirewall,
        EvidenceDays = file.EvidenceDays,
    };

    private static bool IsSame(EditableSettings a, EditableSettings b)
    {
        static bool Same(List<string> x, List<string> y) => x.Select(e => e.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(y.Select(e => e.Trim()));
        return Same(a.NeverBan, b.NeverBan) && Same(a.Enforce, b.Enforce) && a.OtherFirewall == b.OtherFirewall && a.EvidenceDays == b.EvidenceDays
            && (a.Brake.Bans, a.Brake.ExploitBans, a.Brake.Minutes) == (b.Brake.Bans, b.Brake.ExploitBans, b.Brake.Minutes);
    }

    private static (string? Text, bool Bom) ReadText(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var memory = new MemoryStream();
            stream.CopyTo(memory);
            var bom = memory.ToArray().AsSpan().StartsWith(Encoding.UTF8.Preamble);
            memory.Position = 0;
            using var reader = new StreamReader(memory);
            return (reader.ReadToEnd(), bom);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return (null, false);
        }
    }

    private static string RevisionOf(string? text) => text is null ? "" : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    /// <summary>A plain name for a new file: no folders, and none of the names Windows keeps for devices.</summary>
    public static bool IsGoodName(string name) => RuleFileName().IsMatch(name) && !DeviceName().IsMatch(name);

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}\.json\z")]
    private static partial Regex RuleFileName();

    [GeneratedRegex(@"\A(?:CON|PRN|AUX|NUL|COM\d|LPT\d) *\.", RegexOptions.IgnoreCase)]
    private static partial Regex DeviceName();
}
