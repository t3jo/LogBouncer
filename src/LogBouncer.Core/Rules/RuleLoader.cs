using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using LogBouncer.Core.Control;
using LogBouncer.Core.Logs;

namespace LogBouncer.Core.Rules;

public enum ProblemLevel { Warning, Error }

/// <param name="RuleId">Null when it isn't about a rule, or the rule has no id.</param>
/// <param name="Line">Where in the file, counted from 1.</param>
public sealed record RuleProblem(ProblemLevel Level, string File, string? RuleId, ServiceMessage Message, int? Line = null)
{
    /// <summary>With the file, the line and the rule.</summary>
    public ServiceMessage Describe() => (RuleId, Line) switch
    {
        (null, null) => ServiceMessage.Of("RuleFile_Problem", File),
        (null, { } line) => ServiceMessage.Of("RuleFile_ProblemLine", File, $"{line}"),
        ({ } id, null) => ServiceMessage.Of("RuleFile_RuleProblem", File, id),
        ({ } id, { } line) => ServiceMessage.Of("RuleFile_RuleProblemLine", File, $"{line}", id),
    } with { Inner = Message };
}

/// <summary>Rules and what is wrong with them. With errors the set must not be used: keep the last good one.</summary>
public sealed record RuleSet(IReadOnlyList<Rule> Rules, IReadOnlyList<RuleProblem> Problems)
{
    /// <summary>The rules that are switched off with "enabled": false.</summary>
    public IReadOnlyList<Rule> Disabled { get; init; } = [];

    public bool HasErrors => Problems.Any(p => p.Level == ProblemLevel.Error);
}

/// <summary>Reads and checks rule files.</summary>
public static partial class RuleLoader
{
    public const int MaxCount = 100_000;
    public const int MaxRatioCount = 1_000;
    private const int MaxDepth = 10;
    private const int MaxPattern = 4_000;
    public static readonly TimeSpan MaxWindow = TimeSpan.FromDays(1);

    /// <summary>The rules that ship with the app: file name and content.</summary>
    public static IEnumerable<(string Name, string Json)> DefaultFiles()
    {
        var assembly = typeof(RuleLoader).Assembly;
        foreach (var name in assembly.GetManifestResourceNames().Where(n => n.StartsWith("Rules.", StringComparison.Ordinal)).Order(StringComparer.Ordinal))
        {
            using var reader = new StreamReader(assembly.GetManifestResourceStream(name)!);
            yield return (name["Rules.".Length..], reader.ReadToEnd());
        }
    }

    public static RuleSet LoadDefaults() => Defaults.Value;

    /// <summary>Rules never change once they are made, and building the regexes takes about 100 ms.</summary>
    private static readonly Lazy<RuleSet> Defaults = new(() => Load(DefaultFiles(), builtIn: true));

    /// <summary>One .json file, or every .json file of a folder.</summary>
    public static RuleSet LoadPath(string path)
    {
        var files = Directory.Exists(path) ? [.. Directory.GetFiles(path, "*.json").Order(StringComparer.OrdinalIgnoreCase)] : new[] { path };
        if (files.Length == 0) return new RuleSet([], [new RuleProblem(ProblemLevel.Error, path, null, ServiceMessage.Of("RuleFile_NoFiles"))]);
        return Load(files.Select(f => (Path.GetFileName(f), File.ReadAllText(f))));
    }

    /// <summary>The built-in rules plus your own. A rule with the id of a built-in one replaces it.</summary>
    public static RuleSet LoadWithDefaults(IEnumerable<(string Name, string Json)> files)
    {
        var own = Load(files);
        var ids = own.Rules.Select(r => r.Id).Concat(own.Disabled.Select(r => r.Id)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return own with { Rules = [.. LoadDefaults().Rules.Where(r => !ids.Contains(r.Id)), .. own.Rules] };
    }

    public static RuleSet Load(IEnumerable<(string Name, string Json)> files) => Load(files, builtIn: false);

    private static RuleSet Load(IEnumerable<(string Name, string Json)> files, bool builtIn)
    {
        var rules = new List<Rule>();
        var problems = new List<RuleProblem>();
        var ids = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var disabled = new List<Rule>();
        foreach (var (name, json) in files)
        {
            var map = new RuleFileMap(json);
            void Error(int line, string code, params string[] args) => problems.Add(new RuleProblem(ProblemLevel.Error, name, null, ServiceMessage.Of(code, args), line));
            if (map.Error is { } broken)
            {
                Error(broken.Line, "RuleFile_Json", broken.Message);
                continue;
            }
            foreach (var (unknown, line, possible) in map.Unknown) Error(line, "RuleFile_Unknown", unknown, possible);
            if (map.Unknown.Count > 0) continue;

            RuleFile? file;
            try
            {
                file = JsonSerializer.Deserialize(json, RuleJsonContext.Default.RuleFile);
            }
            catch (JsonException ex)
            {
                var path = (ex.Path ?? "").TrimStart('$', '.');
                Error((int)(ex.LineNumber ?? 0) + 1, CodeForType(path), path);
                continue;
            }
            if (file?.Rules is not { Count: > 0 })
            {
                Error(map.LineOf("rules"), "RuleFile_NoRules");
                continue;
            }
            if (file.Version != 1) Error(map.LineOf("version"), "RuleFile_Version", $"{file.Version}");

            for (var i = 0; i < file.Rules.Count; i++)
            {
                var definition = file.Rules[i];
                var check = new Checker(name, builtIn, definition?.Id, map, $"rules[{i}]", problems);
                if (definition is null) { check.Error("", "RuleFile_EmptyRule"); continue; }
                if (definition.Id is not null && !ids.TryAdd(definition.Id, name)) check.Error("id", "RuleFile_SameId", ids[definition.Id]);
                if (check.Build(definition) is not { } rule) continue;
                if (definition.Enabled) rules.Add(rule);
                else disabled.Add(rule);
            }
        }
        return new RuleSet(rules, problems) { Disabled = disabled };
    }

    /// <summary>What a value must be, when it is of the wrong type.</summary>
    private static string CodeForType(string path) => path[(path.LastIndexOf('.') + 1)..].Split('[')[0] switch
    {
        "version" or "count" or "atLeast" or "min" or "max" => "RuleFile_NeedsWhole",
        "ratio" => "RuleFile_NeedsNumber",
        "enabled" => "RuleFile_NeedsBoolean",
        "sites" or "equals" or "in" or "contains" or "startsWith" => "RuleFile_NeedsValues",
        "rules" when path == "rules" => "RuleFile_NeedsList",
        "any" or "all" when !path.EndsWith(']') => "RuleFile_NeedsList",
        "" or "rules" or "match" or "trigger" or "ban" or "range" or "not" or "any" or "all" => "RuleFile_NeedsObject",
        _ => "RuleFile_NeedsText",
    };

    /// <summary>The operators of a condition, each with how to see that it is used.</summary>
    private static readonly (string Name, Func<ConditionDefinition, bool> IsUsed)[] Kinds =
    [
        ("equals", c => c.EqualTo is not null), ("in", c => c.In is not null), ("contains", c => c.Contains is not null), ("startsWith", c => c.StartsWith is not null),
        ("regex", c => c.Regex is not null), ("range", c => c.Range is not null), ("any", c => c.Any is not null), ("all", c => c.All is not null), ("not", c => c.Not is not null),
    ];

    public static IReadOnlyList<string> Operators { get; } = [.. Kinds.Select(k => k.Name)];

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z")]
    private static partial Regex IdPattern();

    [GeneratedRegex(@"\\\{\d+(?:,\d*)?\\?\}")]
    private static partial Regex EscapedQuantifier();

    [GeneratedRegex(@"%[0-9A-Fa-f]{2}|%[0-9A-Fa-f]\[")]
    private static partial Regex PercentCode();

    /// <summary>Checks one rule. A place in it is given as a path such as match.any[0].</summary>
    private sealed class Checker(string file, bool builtIn, string? id, RuleFileMap map, string root, List<RuleProblem> problems)
    {
        private readonly HashSet<string> _fields = new(StringComparer.Ordinal);
        private bool _failed;

        /// <summary>The names of the fields the rule can use. Null when its source is unknown, so they can't be checked.</summary>
        private IReadOnlyCollection<string>? _known;
        private bool _isIis;

        public void Error(string at, string code, params string[] args)
        {
            _failed = true;
            Add(ProblemLevel.Error, at, code, args);
        }

        private void Warn(string at, string code, params string[] args) => Add(ProblemLevel.Warning, at, code, args);

        private void Add(ProblemLevel level, string at, string code, string[] args) =>
            problems.Add(new RuleProblem(level, file, id, ServiceMessage.Of(code, args), map.LineOf(at.Length == 0 ? root : $"{root}.{at}")));

        public Rule? Build(RuleDefinition d)
        {
            if (d.Id is null || !IdPattern().IsMatch(d.Id)) Error("id", "RuleFile_Id");
            var source = EventSources.Names.FirstOrDefault(n => n == d.Source);
            if (source is null) Error("source", "RuleFile_Source", d.Source ?? "", string.Join(", ", EventSources.Names));
            _isIis = source == EventSources.Iis;
            _known = _isIis ? [.. IisFields.Names] : EventSources.Find(source)?.Fields;
            var mode = d.Mode switch { "observe" => RuleMode.Observe, "enforce" => RuleMode.Enforce, _ => (RuleMode?)null };
            if (mode is null) Error("mode", "RuleFile_Mode");
            if (d.Sites is { Count: 0 }) Error("sites", "RuleFile_NoSites");
            else if (d.Sites is not null && source is not null && !_isIis) Error("sites", "RuleFile_SitesOfEvents");

            Condition? match = null;
            if (d.Match is null) Error("match", "RuleFile_NoMatch");
            else match = Build(d.Match, "match", 0);

            var trigger = d.Trigger ?? new TriggerDefinition();
            var window = TimeSpan.Zero;
            if (d.Trigger is null) Error("trigger", "RuleFile_NoTrigger");
            else if (!Durations.TryParse(trigger.Window, out window) || window > MaxWindow) Error("trigger.window", "RuleFile_Window");
            if (trigger.Count is < 1 or > MaxCount) Error("trigger.count", "RuleFile_Count", $"{MaxCount}");
            if (trigger.Distinct is { } distinct) CheckField(distinct, "trigger.distinct");
            if (trigger.Ratio is { } ratio)
            {
                if (ratio is not (> 0 and <= 1)) Error("trigger.ratio", "RuleFile_Ratio");
                if (trigger.Distinct is not null) Error("trigger.ratio", "RuleFile_RatioOrDistinct");
                if (trigger.Count > MaxRatioCount) Error("trigger.count", "RuleFile_RatioCount", $"{MaxRatioCount}");
            }

            var startAt = TimeSpan.Zero;
            if (d.Ban?.StartAt is { } text && !Durations.TryParse(text, out startAt)) Error("ban.startAt", "RuleFile_StartAt");

            if (_failed || match is null) return null;
            return new Rule
            {
                Id = d.Id!, Group = d.Group ?? "custom", Description = d.Description ?? "", Mode = mode!.Value, Source = source!,
                Sites = d.Sites is null ? null : new HashSet<string>(d.Sites, StringComparer.OrdinalIgnoreCase),
                Match = match, Count = trigger.Count, Window = window, Distinct = trigger.Distinct, Ratio = trigger.Ratio,
                StartAt = startAt, Fields = _fields, File = file, IsBuiltIn = builtIn, Fingerprint = FingerprintOf(d),
            };
        }

        private static string FingerprintOf(RuleDefinition d)
        {
            var part = new RuleDefinition { Source = d.Source, Sites = d.Sites, Match = d.Match, Trigger = d.Trigger };
            return Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(part, RuleJsonContext.Default.RuleDefinition)))[..16];
        }

        private void CheckField(string field, string path)
        {
            var at = path == "trigger.distinct" ? path : path + ".field";
            if (_known is null) return;
            if (_known.Contains(field)) _fields.Add(field);
            else if (field is "clientIp" or "c-ip") Error(at, "RuleFile_ClientIp", path);
            else Error(at, "RuleFile_UnknownField", path, field, string.Join(", ", _known));
        }

        private Condition? Build(ConditionDefinition? c, string path, int depth)
        {
            if (c is null) { Error(path, "RuleFile_Empty", path); return null; }
            if (depth > MaxDepth) { Error(path, "RuleFile_TooDeep", path); return null; }

            var used = Kinds.Where(k => k.IsUsed(c)).Select(k => k.Name).ToArray();
            if (used.Length != 1)
            {
                if (used.Length == 0) Error(path, "RuleFile_NeedsOperator", path, string.Join(", ", Operators));
                else Error(path, "RuleFile_TwoOperators", path, string.Join(", ", used));
                return null;
            }

            var isGroup = used[0] is "any" or "all" or "not";
            if (isGroup && c.Field is not null) Error(path + ".field", "RuleFile_FieldInGroup", path, used[0]);
            if (c.AtLeast is not null && c.Any is null) Error(path + ".atLeast", "RuleFile_AtLeastAlone", path);
            if (c.Any is not null)
            {
                var items = BuildList(c.Any, path + ".any", depth);
                if (c.AtLeast is { } n && (n < 1 || n > c.Any.Count)) Error(path + ".atLeast", "RuleFile_AtLeast", path, $"{c.Any.Count}");
                return items is null ? null : new AnyCondition(items, c.AtLeast ?? 1);
            }
            if (c.All is not null) return BuildList(c.All, path + ".all", depth) is { } items ? new AllCondition(items) : null;
            if (c.Not is not null) return Build(c.Not, path + ".not", depth + 1) is { } item ? new NotCondition(item) : null;

            if (c.Field is null) { Error(path, "RuleFile_NoField", path); return null; }
            CheckField(c.Field, path);

            if (c.Range is { } range)
            {
                if (range.Min is null && range.Max is null) Error(path + ".range", "RuleFile_RangeEmpty", path);
                if (range.Min > range.Max) Error(path + ".range", "RuleFile_RangeOrder", path);
                return new RangeCondition(c.Field, range.Min ?? long.MinValue, range.Max ?? long.MaxValue);
            }
            if (c.Regex is not null) return BuildRegex(c.Field, c.Regex, path);

            var values = (c.EqualTo ?? c.In ?? c.Contains ?? c.StartsWith)!;
            if (values.Count == 0 || values.Any(string.IsNullOrEmpty)) { Error($"{path}.{used[0]}", "RuleFile_EmptyValue", path, used[0]); return null; }
            foreach (var value in values) CheckPercent(c.Field, value, path, used[0]);
            if (c.Field == "reason" && !_isIis && (c.EqualTo ?? c.In)?.FirstOrDefault(v => !EventSources.Reasons.Contains(v, StringComparer.OrdinalIgnoreCase)) is { } unknown)
                Error($"{path}.{used[0]}", "RuleFile_Reason", path, unknown, string.Join(", ", EventSources.Reasons));
            string[] array = [.. values];
            return c.Contains is not null ? new ContainsCondition(c.Field, array)
                : c.StartsWith is not null ? new StartsWithCondition(c.Field, array)
                : new EqualsCondition(c.Field, array);
        }

        private Condition[]? BuildList(List<ConditionDefinition> list, string path, int depth)
        {
            if (list.Count == 0) { Error(path, "RuleFile_Empty", path); return null; }
            var items = new Condition[list.Count];
            for (var i = 0; i < list.Count; i++) items[i] = Build(list[i], $"{path}[{i}]", depth + 1)!;
            return Array.Exists(items, i => i is null) ? null : items;
        }

        private RegexCondition? BuildRegex(string field, string pattern, string path)
        {
            var at = path + ".regex";
            if (pattern.Length > MaxPattern) { Error(at, "RuleFile_RegexTooLong", path, $"{MaxPattern}"); return null; }
            Regex regex;
            try
            {
                // Attackers choose the text, so a pattern must not be able to run for minutes. This engine's time grows
                // linearly with the text. It has no lookaround and no backreferences.
                regex = new Regex(pattern, RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            }
            catch (NotSupportedException)
            {
                Error(at, "RuleFile_RegexUnsupported", path);
                return null;
            }
            catch (ArgumentException ex)
            {
                Error(at, "RuleFile_RegexInvalid", path, ex.Message);
                return null;
            }
            if (regex.IsMatch("")) Error(at, "RuleFile_RegexMatchesAll", path);
            if (EscapedQuantifier().IsMatch(pattern)) Warn(at, "RuleFile_EscapedQuantifier", path);
            CheckPercent(field, pattern, path, "regex");
            return new RegexCondition(field, regex);
        }

        private void CheckPercent(string field, string text, string path, string kind)
        {
            if (_isIis && IisFields.IsDecoded(field) && PercentCode().IsMatch(text))
                Warn($"{path}.{kind}", "RuleFile_PercentCode", path, field);
        }
    }
}
