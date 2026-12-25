using System.Text.Json;
using System.Text.Json.Serialization;

namespace LogBouncer.Core.Rules;

// The rule file as written in JSON. Properties use "set": source-generated JSON would overwrite the defaults of init properties.

public sealed class RuleFile
{
    public int Version { get; set; } = 1;
    public List<RuleDefinition>? Rules { get; set; }
}

public sealed class RuleDefinition
{
    public string? Id { get; set; }

    /// <summary>What the rule belongs to: exploit, scanner, injection, login, flood or a name of your own.</summary>
    public string? Group { get; set; }

    public string? Description { get; set; }
    public bool Enabled { get; set; } = true;
    public string Source { get; set; } = "iis";

    /// <summary>observe (default): report only. enforce: ban.</summary>
    public string Mode { get; set; } = "observe";

    /// <summary>Site folders (W3SVC1) the rule applies to. None means all.</summary>
    [JsonConverter(typeof(ValueListConverter))]
    public List<string>? Sites { get; set; }

    public ConditionDefinition? Match { get; set; }
    public TriggerDefinition? Trigger { get; set; }
    public BanDefinition? Ban { get; set; }
}

/// <summary>Either a group (any, all, not) or a field with one operator.</summary>
public sealed class ConditionDefinition
{
    public List<ConditionDefinition>? Any { get; set; }

    /// <summary>With <see cref="Any"/>: how many of its conditions must match. Default 1.</summary>
    public int? AtLeast { get; set; }

    public List<ConditionDefinition>? All { get; set; }
    public ConditionDefinition? Not { get; set; }

    public string? Field { get; set; }

    [JsonConverter(typeof(ValueListConverter))]
    [JsonPropertyName("equals")]
    public List<string>? EqualTo { get; set; }

    [JsonConverter(typeof(ValueListConverter))]
    public List<string>? In { get; set; }

    [JsonConverter(typeof(ValueListConverter))]
    public List<string>? Contains { get; set; }

    [JsonConverter(typeof(ValueListConverter))]
    public List<string>? StartsWith { get; set; }

    public string? Regex { get; set; }
    public RangeDefinition? Range { get; set; }
}

public sealed class RangeDefinition
{
    public long? Min { get; set; }
    public long? Max { get; set; }
}

public sealed class TriggerDefinition
{
    public int Count { get; set; } = 1;

    /// <summary>30s, 5m, 1h, 7d.</summary>
    public string? Window { get; set; }

    /// <summary>Count different values of this field instead of requests.</summary>
    public string? Distinct { get; set; }

    /// <summary>Also require that matching requests are at least this share (0 to 1) of all the IP's requests in the window.</summary>
    public double? Ratio { get; set; }
}

public sealed class BanDefinition
{
    /// <summary>The first ban's length: a step of the ban ladder.</summary>
    public string? StartAt { get; set; }
}

/// <summary>A list that may be written as one value: "x", 404, or ["x", 404].</summary>
internal sealed class ValueListConverter : JsonConverter<List<string>>
{
    public override List<string> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartArray) return [Value(ref reader)];
        var values = new List<string>();
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) values.Add(Value(ref reader));
        return values;
    }

    private static string Value(ref Utf8JsonReader reader) => reader.TokenType switch
    {
        JsonTokenType.String => reader.GetString()!,
        JsonTokenType.Number => reader.TryGetInt64(out var n)
            ? n.ToString(System.Globalization.CultureInfo.InvariantCulture)
            : throw new JsonException("Expected a whole number."),
        _ => throw new JsonException("Expected a text, a number, or a list of them."),
    };

    public override void Write(Utf8JsonWriter writer, List<string> value, JsonSerializerOptions options)
    {
        if (value.Count == 1) { writer.WriteStringValue(value[0]); return; }
        writer.WriteStartArray();
        foreach (var v in value) writer.WriteStringValue(v);
        writer.WriteEndArray();
    }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    ReadCommentHandling = JsonCommentHandling.Skip,
    AllowTrailingCommas = true,
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(RuleFile))]
internal sealed partial class RuleJsonContext : JsonSerializerContext;
