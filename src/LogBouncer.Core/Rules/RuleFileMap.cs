using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace LogBouncer.Core.Rules;

/// <summary>Finds the lines of a rule file's parts, and names that don't belong there, so that messages can point to them.</summary>
internal sealed class RuleFileMap
{
    private enum Kind { Value, File, Rule, Condition, Trigger, Ban, Range }

    private readonly byte[] _json;
    private readonly Dictionary<string, int> _lines = [];
    private int _counted, _line = 1;

    public RuleFileMap(string json)
    {
        _json = Encoding.UTF8.GetBytes(json);
        var reader = new Utf8JsonReader(_json, new JsonReaderOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        try
        {
            reader.Read();
            Walk(ref reader, "", Kind.File);
            reader.Read(); // what follows must be nothing
        }
        catch (JsonException ex)
        {
            // The reader adds " LineNumber: 3 | ..." to its sentence. The line is said in our own words.
            var message = ex.Message;
            Error = (message.IndexOf(" LineNumber:", StringComparison.Ordinal) is > 0 and var end ? message[..end] : message, (int)(ex.LineNumber ?? 0) + 1);
        }
        catch (InvalidOperationException ex)
        {
            Error = (ex.Message, _line); // half of a surrogate pair in a name
        }
    }

    /// <summary>Why the text isn't JSON, or null.</summary>
    public (string Message, int Line)? Error { get; }

    /// <summary>Misspelled names, with those that would be possible there.</summary>
    public List<(string Name, int Line, string Possible)> Unknown { get; } = [];

    /// <summary>The line of a part such as rules[0].match.any[2]. For one that isn't there: the line of what should hold it.</summary>
    public int LineOf(string path)
    {
        while (true)
        {
            if (_lines.TryGetValue(path, out var line)) return line;
            if (path.Length == 0) return 1;
            path = path[..Math.Max(0, path.LastIndexOfAny(['.', '[']))];
        }
    }

    private void Walk(ref Utf8JsonReader reader, string path, Kind kind)
    {
        // A property has the line of its name already.
        if (!_lines.ContainsKey(path)) _lines[path] = LineAt(reader.TokenStartIndex);
        if (reader.TokenType == JsonTokenType.StartArray)
        {
            for (var i = 0; reader.Read() && reader.TokenType != JsonTokenType.EndArray; i++) Walk(ref reader, $"{path}[{i}]", kind);
            return;
        }
        if (reader.TokenType != JsonTokenType.StartObject) return;
        while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
        {
            var name = reader.GetString()!;
            var line = LineAt(reader.TokenStartIndex);
            if (kind != Kind.Value && NamesOf(kind) is var names && !names.Contains(name)) Unknown.Add((name, line, string.Join(", ", names)));
            var child = path.Length == 0 ? name : $"{path}.{name}";
            _lines[child] = line;
            reader.Read();
            Walk(ref reader, child, ChildOf(kind, name));
        }
    }

    /// <summary>Positions only ever grow, so each line break is counted once.</summary>
    private int LineAt(long position)
    {
        _line += _json.AsSpan(_counted..(int)position).Count((byte)'\n');
        _counted = (int)position;
        return _line;
    }

    private static Kind ChildOf(Kind kind, string name) => (kind, name) switch
    {
        (Kind.File, "rules") => Kind.Rule,
        (Kind.Rule, "match") or (Kind.Condition, "any" or "all" or "not") => Kind.Condition,
        (Kind.Rule, "trigger") => Kind.Trigger,
        (Kind.Rule, "ban") => Kind.Ban,
        (Kind.Condition, "range") => Kind.Range,
        _ => Kind.Value,
    };

    private static IReadOnlyList<string> NamesOf(Kind kind)
    {
        JsonTypeInfo type = kind switch
        {
            Kind.File => RuleJsonContext.Default.RuleFile,
            Kind.Rule => RuleJsonContext.Default.RuleDefinition,
            Kind.Condition => RuleJsonContext.Default.ConditionDefinition,
            Kind.Trigger => RuleJsonContext.Default.TriggerDefinition,
            Kind.Ban => RuleJsonContext.Default.BanDefinition,
            _ => RuleJsonContext.Default.RangeDefinition,
        };
        return [.. type.Properties.Select(p => p.Name)];
    }
}
