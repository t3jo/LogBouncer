using LogBouncer.Core.Rules;

namespace LogBouncer.Core.Tests;

public sealed class RuleLoaderTests
{
    internal static string Json(string match, string trigger = """{ "count": 1, "window": "5m" }""", string more = "") =>
        $$"""{ "version": 1, "rules": [ { "id": "test", "match": {{match}}, "trigger": {{trigger}} {{more}} } ] }""";

    internal static Rule One(string match, string trigger = """{ "count": 1, "window": "5m" }""", string more = "")
    {
        var set = RuleLoader.Load([("test.json", Json(match, trigger, more))]);
        Assert.False(set.HasErrors, string.Join("\n", set.Problems));
        return Assert.Single(set.Rules);
    }

    private static string Problem(string json, ProblemLevel level = ProblemLevel.Error)
    {
        var set = RuleLoader.Load([("test.json", json)]);
        Assert.Equal(level == ProblemLevel.Error, set.HasErrors);
        return string.Join("\n", set.Problems.Where(p => p.Level == level).Select(p => p.Message.ToString()));
    }

    [Fact]
    public void Default_rules_load_without_problems_and_only_observe()
    {
        var set = RuleLoader.LoadDefaults();
        Assert.Empty(set.Problems);
        Assert.True(set.Rules.Count >= 15);
        Assert.All(set.Rules, r => Assert.Equal(RuleMode.Observe, r.Mode));
    }

    [Theory]
    [InlineData("""{ "field": "status", "equals": 404 }""", 404, true)]
    [InlineData("""{ "field": "status", "equals": "404" }""", 404, true)]
    [InlineData("""{ "field": "status", "in": [ 401, "403" ] }""", 403, true)]
    [InlineData("""{ "field": "status", "range": { "min": 500 } }""", 404, false)]
    [InlineData("""{ "field": "status", "range": { "min": 400, "max": 499 } }""", 404, true)]
    [InlineData("""{ "field": "uri", "startsWith": "/ADMIN" }""", 200, true)]
    [InlineData("""{ "field": "uri", "contains": [ "nope", "MIN/X" ] }""", 200, true)]
    [InlineData("""{ "field": "uri", "regex": "^/admin/\\w$" }""", 200, true)]
    [InlineData("""{ "not": { "field": "status", "equals": 200 } }""", 200, false)]
    [InlineData("""{ "all": [ { "field": "status", "equals": 200 }, { "field": "method", "equals": "POST" } ] }""", 200, false)]
    [InlineData("""{ "any": [ { "field": "status", "equals": 200 }, { "field": "method", "equals": "POST" } ] }""", 200, true)]
    [InlineData("""{ "atLeast": 2, "any": [ { "field": "status", "equals": 200 }, { "field": "method", "equals": "POST" } ] }""", 200, false)]
    [InlineData("""{ "field": "host", "equals": "x" }""", 200, false)] // not logged
    public void Operators(string match, int status, bool expected) =>
        Assert.Equal(expected, One(match).Match.IsMatch(TestLog.Event(uri: "/admin/x", status: status)));

    [Theory]
    [InlineData("""{ "field": "clientIp", "equals": "203.0.113.7" }""", "can't use the client IP")]
    [InlineData("""{ "field": "url2", "equals": "x" }""", "unknown field")]
    [InlineData("""{ "field": "uri" }""", "needs one of")]
    [InlineData("""{ "field": "uri", "equals": "a", "contains": "b" }""", "Use one per condition")]
    [InlineData("""{ "equals": "a" }""", "\"field\" is missing")]
    [InlineData("""{ "any": [] }""", "is empty")]
    [InlineData("""{ "field": "uri", "contains": "" }""", "empty value")]
    [InlineData("""{ "field": "uri", "regex": "(" }""", "invalid")]
    [InlineData("""{ "field": "uri", "regex": "(?=a)b" }""", "lookahead")]
    [InlineData("""{ "field": "uri", "regex": "(a)\\1" }""", "backreference")]
    [InlineData("""{ "field": "uri", "regex": "a*" }""", "matches every request")]
    [InlineData("""{ "field": "status", "range": { } }""", "min, max or both")]
    [InlineData("""{ "atLeast": 3, "any": [ { "field": "uri", "contains": "a" } ] }""", "atLeast")]
    public void Refuses_bad_conditions(string match, string expected) => Assert.Contains(expected, Problem(Json(match)));

    [Theory]
    [InlineData("""{ "count": 0, "window": "5m" }""", "trigger.count")]
    [InlineData("""{ "count": 1 }""", "trigger.window")]
    [InlineData("""{ "count": 1, "window": "5 minutes" }""", "trigger.window")]
    [InlineData("""{ "count": 1, "window": "2d" }""", "trigger.window")]
    [InlineData("""{ "count": 1, "window": "5m", "ratio": 1.5 }""", "trigger.ratio")]
    [InlineData("""{ "count": 1, "window": "5m", "ratio": 0.5, "distinct": "uri" }""", "not both")]
    public void Refuses_bad_triggers(string trigger, string expected) =>
        Assert.Contains(expected, Problem(Json("""{ "field": "uri", "contains": "a" }""", trigger)));

    [Fact]
    public void Refuses_every_misspelled_name_and_says_what_is_possible()
    {
        var set = RuleLoader.Load([("a.json", """
            { "rules": [
              { "id": "a", "match": { "field": "uri", "containz": "a" },
                "trigger": { "count": 1, "windows": "5m" } }
            ] }
            """)]);
        Assert.Equal([2, 3], set.Problems.Select(p => p.Line!.Value));
        Assert.Contains("\"containz\" is not known here. Possible: any, atLeast", set.Problems[0].Message.ToString());
        Assert.Contains("startsWith", set.Problems[0].Message.ToString());
        Assert.Contains("count, window, distinct, ratio", set.Problems[1].Message.ToString());
    }

    private const string ManyLines = """
        {
          // a comment
          "version": 1,
          "rules": [
            {
              "id": "one",
              "match": { "any": [
                { "field": "uri", "contains": "a" },
                { "field": "uri",
                  "regex": "b" }
              ] },
              "trigger": {
                "count": 1,
                "window": "5m"
              }
            },
            { "id": "two", "match": { "field": "status", "equals": 404 }, "trigger": { "count": 2, "window": "5m" } }
          ]
        }
        """;

    [Theory]
    [InlineData("\"version\": 1,", "\"version\": 2,", 3, "RuleFile_Version")]
    [InlineData("\"version\": 1,", "\"version\": 1", 4, "RuleFile_Json")]
    [InlineData("\"id\": \"one\",", "", 5, "RuleFile_Id")]
    [InlineData("\"id\": \"one\"", "\"id\": \"TWO\"", 17, "RuleFile_SameId")]
    [InlineData("\"id\": \"one\"", "\"id\": \"one\", \"mode\": \"ban\"", 6, "RuleFile_Mode")]
    [InlineData("\"contains\": \"a\"", "\"contains\": \"\"", 8, "RuleFile_EmptyValue")]
    [InlineData("\"regex\": \"b\"", "\"regex\": \"(\"", 10, "RuleFile_RegexInvalid")]
    [InlineData("\"regex\": \"b\"", "\"regex\": 5", 10, "RuleFile_NeedsText")]
    [InlineData("\"count\": 1,", "\"count\": 0,", 13, "RuleFile_Count")]
    [InlineData("\"count\": 1,", "\"count\": \"5\",", 13, "RuleFile_NeedsWhole")]
    [InlineData("\"count\": 1,", "\"count\": 5, \"ratio\": true,", 13, "RuleFile_NeedsNumber")]
    [InlineData("\"window\": \"5m\"\n", "\"window\": \"5\"\n", 14, "RuleFile_Window")]
    [InlineData("\"equals\": 404", "\"equals\": 404.5", 17, "RuleFile_NeedsValues")]
    [InlineData("\"id\": \"two\"", "\"id\": \"two\", \"enabled\": \"no\"", 17, "RuleFile_NeedsBoolean")]
    [InlineData("\"field\": \"status\"", "\"field\": \"state\"", 17, "RuleFile_UnknownField")]
    [InlineData("{ \"field\": \"status\", \"equals\": 404 }", "[ ]", 17, "RuleFile_NeedsObject")]
    public void A_problem_has_its_line(string from, string to, int line, string code)
    {
        var text = ManyLines.Replace("\r\n", "\n");
        Assert.Contains(from, text);
        var changed = text.Replace(from, to);
        foreach (var json in new[] { changed, changed.Replace("\n", "\r\n") })
        {
            var problem = Assert.Single(RuleLoader.Load([("a.json", json)]).Problems);
            Assert.Equal((line, code), (problem.Line, problem.Message.Code));
            Assert.Contains($"a.json, line {line}", problem.Describe().ToString());
            // No text may be left with an open value.
            Assert.DoesNotContain("{0}", problem.Message.ToString());
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("[ ]")]
    [InlineData("null")]
    [InlineData("{ } x")]
    [InlineData("{ \"rules\": { } }")]
    [InlineData("{ \"rules\": [ 5 ] }")]
    [InlineData("{ \"\\ud800\": 1 }")]
    [InlineData("{ \"rules\": [ null ] }")]
    public void Any_text_gets_an_answer(string json)
    {
        var set = RuleLoader.Load([("a.json", json)]);
        Assert.True(set.HasErrors);
        Assert.All(set.Problems, p => Assert.Equal(1, p.Line));
    }

    // --- putting files together

    [Fact]
    public void Customizing_keeps_every_built_in_rule_as_it_is()
    {
        foreach (var rule in RuleLoader.LoadDefaults().Rules)
        {
            var text = RuleText.Customize(rule.Id)!;
            var own = Assert.Single(RuleLoader.Load([("a.json", text)]).Rules);
            Assert.Equal((rule.Id, rule.Fingerprint, rule.StartAt, rule.Group, rule.Description), (own.Id, own.Fingerprint, own.StartAt, own.Group, own.Description));
            Assert.DoesNotContain("\n", text.Replace("\r\n", ""));
        }
        Assert.Contains("// Login.ashx", RuleText.Customize("login-post"));
        Assert.Contains("replaces the built-in rule login-post", RuleText.Customize("login-post"));
        Assert.Null(RuleText.Customize("gone"));
    }

    [Fact]
    public void Examples_are_good_rules_and_leave_the_file_as_it_is()
    {
        var text = ManyLines.Replace("\r\n", "\n").Replace("    }\n  ]", "    } // last\n  ]");
        string[] taken = ["trap-page"];
        foreach (var example in RuleText.Examples)
        {
            var alone = RuleLoader.Load([("a.json", RuleText.FileOf(example, taken))]);
            Assert.Empty(alone.Problems);
            Assert.False(string.IsNullOrEmpty(Assert.Single(alone.Rules).Description));
            Assert.DoesNotContain("Example_", alone.Rules[0].Description);
            text = RuleText.Add(text, example, taken)!;
        }
        var all = RuleLoader.Load([("a.json", text)]);
        Assert.Empty(all.Problems);
        Assert.Equal(["one", "two", "trap-page-2", "my-login", "my-404", "my-tools", "my-site", "my-logons"], all.Rules.Select(r => r.Id));
        Assert.Contains("// a comment", text);
        Assert.DoesNotContain("\r", text);
        Assert.NotNull(RuleText.Add("{ }", RuleText.Examples[0], []));
        foreach (var bad in new[] { "", "{", "[ ]", "{ \"rules\": 5 }" }) Assert.Null(RuleText.Add(bad, RuleText.Examples[0], []));
    }

    [Fact]
    public void Everything_in_the_reference_exists_and_has_a_text()
    {
        Assert.All(RuleReference.Sections.SelectMany(s => s.Entries.Select(e => e.Help).Append(s.Title)), m => Assert.NotEqual(m.Code, m.ToString()));
        var parts = RuleReference.Sections[^1].Entries.Select(e => e.Name.Split('.')[^1]).Append("trigger").Append("ban");
        var unknown = RuleLoader.Load([("a.json", """{ "rules": [ { "x": 1, "trigger": { "x": 1 }, "ban": { "x": 1 } } ] }""")]).Problems;
        Assert.Equal(unknown.SelectMany(p => p.Message.Args[1].Split(", ")).Order(StringComparer.Ordinal), parts.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Refuses_two_rules_with_one_id()
    {
        var json = Json("""{ "field": "uri", "contains": "a" }""");
        var set = RuleLoader.Load([("a.json", json), ("b.json", json)]);
        Assert.Equal("Another rule has the same id, in a.json.", Assert.Single(set.Problems).Message.ToString());
    }

    [Fact]
    public void Disabled_rules_are_checked_but_not_used()
    {
        var set = RuleLoader.Load([("a.json", Json("""{ "field": "uri", "contains": "a" }""", more: ", \"enabled\": false"))]);
        Assert.Empty(set.Problems);
        Assert.Empty(set.Rules);
    }

    [Fact]
    public void Warns_about_the_escaped_quantifier_of_the_first_NemesIIS_rule() =>
        Assert.Contains("escaped quantifier", Problem(Json("""{ "field": "uri", "regex": "\\(/\\.\\.\\.\\)\\{3,\\}" }"""), ProblemLevel.Warning));

    [Fact]
    public void Warns_about_percent_codes_in_a_decoded_field()
    {
        Assert.Contains("already percent-decoded", Problem(Json("""{ "field": "uri", "regex": "%E2%80%9[CD]" }"""), ProblemLevel.Warning));
        Assert.Empty(RuleLoader.Load([("a.json", Json("""{ "field": "uri.raw", "regex": "%E2%80%9[CD]" }"""))]).Problems);
    }
}
