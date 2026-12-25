using System.Text.Json;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Tests;

public sealed class JsonTextEditTests
{
    private const string Installed = """
        {
          // Never banned: addresses, ranges and DNS names.
          "neverBan": [ "203.0.113.7" ],

          // Rules that ban. All others only observe.
          "enforce": [ ]
        }
        """;

    private const string ByHand = """
        {
          "neverBan": [
            "203.0.113.7",      // office
            "198.51.100.0/24",  // payment provider
            "kiosk.example.com" // lobby, ask Reception
          ],
          "enforce": [ "nemesiis-strong", "scan-secrets" ], // since December
          "brake": { "bans": 50 /* was 20 */ }
        }
        """;

    private static string Edit(string json, Action<JsonTextEdit> change)
    {
        var edit = new JsonTextEdit(json);
        change(edit);
        return edit.ToString();
    }

    private static string[] List(string json, string name) =>
        [.. JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }).RootElement.GetProperty(name).EnumerateArray().Select(e => e.GetString()!)];

    [Fact]
    public void Adds_to_the_file_the_installer_writes()
    {
        var result = Edit(Installed, e => { e.ChangeList("neverBan", [], ["office.example.com"]); e.ChangeList("enforce", [], ["scan-php"]); e.Set("true", "otherFirewall"); });
        Assert.Contains("""  "neverBan": [ "203.0.113.7", "office.example.com" ],""", result);
        Assert.Contains("""  "enforce": [ "scan-php" ]""", result);
        Assert.Contains("// Never banned: addresses", result);
        Assert.StartsWith("{" + (Installed.Contains("\r\n") ? "\r\n" : "\n") + "  \"otherFirewall\": true,", result);
    }

    [Fact]
    public void A_comment_goes_only_with_its_own_entry()
    {
        var result = Edit(ByHand, e => e.ChangeList("neverBan", ["198.51.100.0/24"], []));
        Assert.Equal(["203.0.113.7", "kiosk.example.com"], List(result, "neverBan"));
        Assert.DoesNotContain("payment provider", result);
        Assert.Contains("// office", result);
        Assert.Contains("\"kiosk.example.com\" // lobby, ask Reception", result);
        Assert.Contains("// since December", result);
    }

    [Fact]
    public void A_new_entry_gets_its_own_line_and_the_last_comment_stays_with_its_entry()
    {
        var result = Edit(ByHand, e => e.ChangeList("neverBan", [], ["192.0.2.1"])).ReplaceLineEndings("\n");
        Assert.Contains("    \"kiosk.example.com\", // lobby, ask Reception\n    \"192.0.2.1\"\n  ],", result);
    }

    [Fact]
    public void Nested_values_are_changed_or_added()
    {
        var result = Edit(ByHand, e => { e.Set("80", "brake", "bans"); e.Set("15", "brake", "minutes"); });
        Assert.Contains("""{ "minutes": 15, "bans": 80 /* was 20 */ }""", result);
        Assert.Contains("""{ "exploitBans": 600 }""", Edit(Installed, e => e.Set("600", "brake", "exploitBans")));
        Assert.Equal("""{ "a": 1 }""", Edit("{ }", e => e.Set("1", "a")));
    }

    [Theory]
    [InlineData("""{ "l": [ "a", "b", "c" ] }""", "a", """{ "l": [ "b", "c" ] }""")]
    [InlineData("""{ "l": [ "a", "b", "c" ] }""", "b", """{ "l": [ "a", "c" ] }""")]
    [InlineData("""{ "l": [ "a", "b", "c" ] }""", "C", """{ "l": [ "a", "b" ] }""")]
    [InlineData("""{ "l": ["a"] }""", "a", """{ "l": [] }""")]
    public void Removes_from_a_list_on_one_line(string json, string remove, string expected) => Assert.Equal(expected, Edit(json, e => e.ChangeList("l", [remove], [])));

    [Fact]
    public void Text_that_isnt_json_is_refused() => Assert.ThrowsAny<JsonException>(() => new JsonTextEdit("{ \"a\": "));

    [Fact]
    public void Items_are_found_by_their_id()
    {
        const string rules = """{ "rules": [ { "id": "a", "mode": "enforce" }, { "id": "B", /* mine */ "mode": "enforce" }, { "id": "c" } ] }""";
        var edit = new JsonTextEdit(rules);
        Assert.True(edit.SetInItems("rules", "id", "b", "mode", "\"observe\""));
        Assert.False(edit.SetInItems("rules", "id", "x", "mode", "\"observe\""));
        Assert.Equal(rules.Replace("/* mine */ \"mode\": \"enforce\"", "/* mine */ \"mode\": \"observe\""), edit.ToString());
    }

    /// <summary>Lists written in every odd way: the entries must be right, and comments about entries that stay must stay.</summary>
    [Fact]
    public void Random_lists_read_back_as_wanted()
    {
        var random = new Random(7);
        for (var round = 0; round < 3000; round++)
        {
            var entries = Enumerable.Range(0, random.Next(0, 6)).Select(i => $"e{i}").ToList();
            string Space() => random.Next(6) switch { 0 => "", 1 => " ", 2 => "\n    ", 3 => "\r\n\t", 4 => " /* , \"x\" ] */ ", _ => " // , \"y\" [\n" };
            var text = "{ \"before\": 1," + Space() + "\"l\":" + Space() + "[" + Space()
                + string.Join("", entries.Select((e, i) => $"\"{e}\"" + Space() + (i < entries.Count - 1 || random.Next(3) == 0 ? "," : "") + Space())) + "]" + Space() + "}";
            var remove = entries.Where(_ => random.Next(3) == 0).ToArray();
            var add = Enumerable.Range(0, random.Next(0, 3)).Select(i => $"n{i}").ToArray();
            var result = Edit(text, e => { e.ChangeList("l", remove, add); e.Set("2", "after"); });
            Assert.Equal([.. entries.Except(remove), .. add], List(result, "l"));
        }
    }
}
