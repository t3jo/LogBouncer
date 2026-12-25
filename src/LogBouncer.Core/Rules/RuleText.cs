using System.Text.Encodings.Web;
using System.Text.Json;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Rules;

/// <summary>A complete rule to start from.</summary>
/// <param name="Name">The name of its text in Texts.resx; its description is Name + "Text".</param>
/// <param name="Id">The id it gets, with a number behind it when that is taken.</param>
/// <param name="Json">The rule, with {id} and {description} left open.</param>
public sealed record RuleExample(string Name, string Id, string Json);

/// <summary>Puts rule files together as text, so that comments stay and regexes keep the way they were written.</summary>
public static class RuleText
{
    /// <summary>As in the built-in files: quotation marks and backslashes are escaped, the rest stays readable.</summary>
    private static readonly JavaScriptEncoder Readable = JavaScriptEncoder.UnsafeRelaxedJsonEscaping;

    public static IReadOnlyList<RuleExample> Examples { get; } =
    [
        new("Example_Trap", "trap-page", """
            {
              "id": "{id}",
              "group": "scanner",
              "description": "{description}",
              "match": { "field": "uri", "equals": "/members/backup.zip" },
              "trigger": { "count": 1, "window": "10m" }
            }
            """),
        new("Example_Login", "my-login", """
            {
              "id": "{id}",
              "group": "login",
              "description": "{description}",
              "match": { "all": [
                { "field": "method", "equals": "POST" },
                { "field": "uri", "startsWith": "/account/login" }
              ] },
              "trigger": { "count": 20, "window": "10m" }
            }
            """),
        new("Example_NotFound", "my-404", """
            {
              "id": "{id}",
              "group": "scanner",
              "description": "{description}",
              "match": { "all": [
                { "field": "status", "equals": 404 },
                { "not": { "field": "extension", "in": [ ".png", ".jpg", ".ico", ".css", ".js" ] } }
              ] },
              "trigger": { "count": 30, "window": "10m", "ratio": 0.5 }
            }
            """),
        new("Example_Agent", "my-tools", """
            {
              "id": "{id}",
              "group": "scanner",
              "description": "{description}",
              "match": { "field": "userAgent", "regex": "\\b(?:sqlmap|nikto|nuclei)\\b" },
              "trigger": { "count": 1, "window": "10m" },
              "ban": { "startAt": "24h" }
            }
            """),
        new("Example_Site", "my-site", """
            {
              "id": "{id}",
              "group": "scanner",
              "description": "{description}",
              "sites": [ "W3SVC1" ],
              "match": { "field": "uri", "startsWith": "/admin/" },
              "trigger": { "count": 100, "window": "10m", "distinct": "uri" }
            }
            """),
        new("Example_Logons", "my-logons", """
            {
              "id": "{id}",
              "group": "login",
              "description": "{description}",
              "source": "windows-logon",
              "match": { "field": "reason", "in": [ "unknown-user", "bad-credentials" ] },
              "trigger": { "count": 10, "window": "1h", "distinct": "account" }
            }
            """),
    ];

    /// <summary>A file with nothing in it but one built-in rule, as it is written there. Null when there is no such rule.</summary>
    public static string? Customize(string id)
    {
        foreach (var (_, json) in RuleLoader.DefaultFiles())
            if (new JsonTextEdit(json).FindItem("rules", "id", id) is { } rule)
                return FileOf(rule.Text, $"  // {Texts.Get("RuleFile_CustomizeComment", id)}\n");
        return null;
    }

    /// <summary>The line where a rule begins, or null when it can't be found.</summary>
    public static int? LineOf(string text, string id)
    {
        try
        {
            return new JsonTextEdit(text).FindItem("rules", "id", id)?.Line;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>A file with one rule.</summary>
    public static string FileOf(RuleExample example, IEnumerable<string> takenIds) => FileOf(Fill(example, takenIds), "");

    /// <summary>The file with one more rule at the end. Null when the text isn't JSON, or has no place for a rule.</summary>
    public static string? Add(string text, RuleExample example, IEnumerable<string> takenIds)
    {
        try
        {
            var edit = new JsonTextEdit(text);
            edit.AddItem("rules", Fill(example, takenIds));
            return edit.ToString();
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string FileOf(string rule, string comment) =>
        $"{{\n{comment}  \"version\": 1,\n  \"rules\": [\n    {rule}\n  ]\n}}\n".Replace("\r\n", "\n").Replace("\n", "\r\n"); // Windows line ends, whatever the build made of the source files

    private static string Fill(RuleExample example, IEnumerable<string> takenIds)
    {
        var id = FreeName(example.Id, "", takenIds);
        var rule = example.Json.Replace("{id}", id).Replace("{description}", JsonEncodedText.Encode(Texts.Get(example.Name + "Text"), Readable).ToString());
        return rule.Replace("\r\n", "\n").Replace("\n", "\n    ");
    }

    /// <summary>name, or name-2, name-3 and so on when it is taken.</summary>
    public static string FreeName(string name, string ending, IEnumerable<string> taken)
    {
        var known = taken.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var free = name + ending;
        for (var i = 2; known.Contains(free); i++) free = $"{name}-{i}{ending}";
        return free;
    }
}
