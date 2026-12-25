using LogBouncer.Cli;

namespace LogBouncer.Cli.Tests;

public sealed class CommandLineTests : IDisposable
{
    private readonly TempFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    private static (int Code, string Out, string Error) Run(params string[] args)
    {
        var (output, error) = (new StringWriter(), new StringWriter());
        var code = CommandLine.Run(args, output, error);
        return (code, output.ToString(), error.ToString());
    }

    private string WriteLog()
    {
        var site = Directory.CreateDirectory(_folder.Path("W3SVC1")).FullName;
        File.WriteAllText(Path.Combine(site, "u_ex261209.log"),
            "#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status\r\n" +
            "2026-12-09 10:00:00 GET /.../.../.../x.aspx - 203.0.113.7 curl/8.0 404 0 2\r\n" +
            "2026-12-09 10:00:01 GET / - 198.51.100.1 Mozilla/5.0 200 0 0\r\n");
        return _folder.Dir;
    }

    [Fact]
    public void Scan_writes_a_report()
    {
        var (code, output, error) = Run("scan", WriteLog());
        Assert.Equal((CommandLine.Ok, ""), (code, error));
        Assert.Contains("2 requests from 2 IPs in 1 file", output);
        Assert.Contains("IPs that would have been banned: 1", output);
        Assert.Contains("203.0.113.7  1 ban, longest 24h", output);
        Assert.Contains("nemesiis-strong", output);
    }

    [Fact]
    public void Caller_describes_one_ip()
    {
        var folder = WriteLog();
        var (code, output, _) = Run("caller", folder, "203.0.113.7");
        Assert.Equal(CommandLine.Ok, code);
        Assert.Contains("203.0.113.7: 1 request in 1 hour", output);
        Assert.Contains("curl/8.0", output);
        Assert.DoesNotContain("203.0.113.7", Run("caller", folder, "203.0.113.7", "--mask").Out);
        Assert.Contains("No requests from 203.0.113.9.", Run("caller", folder, "203.0.113.9").Out);
        foreach (var args in new string[][] { ["caller", folder], ["caller", folder, "nonsense"], ["caller", folder + "x", "203.0.113.7"], ["caller", folder, "203.0.113.7", "--what"] })
            Assert.Equal(CommandLine.Usage, Run(args).Code);
    }

    [Fact]
    public void Scan_leaves_the_log_unchanged()
    {
        var file = Path.Combine(WriteLog(), "W3SVC1", "u_ex261209.log");
        var before = (File.ReadAllBytes(file), File.GetLastWriteTimeUtc(file));
        Run("scan", _folder.Dir);
        Assert.Equal(before.Item1, File.ReadAllBytes(file));
        Assert.Equal(before.Item2, File.GetLastWriteTimeUtc(file));
        Assert.Single(Directory.GetFiles(_folder.Dir, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public void Json_output_is_json()
    {
        var (code, output, _) = Run("scan", WriteLog(), "--json", "--mask");
        Assert.Equal(CommandLine.Ok, code);
        using var json = System.Text.Json.JsonDocument.Parse(output);
        Assert.Equal(2, json.RootElement.GetProperty("requests").GetInt32());
        Assert.DoesNotContain("203.0.113.7", output);
    }

    [Fact]
    public void Never_ban_and_since()
    {
        var log = WriteLog();
        Assert.Contains("would have been banned: 0", Run("scan", log, "--never-ban", "203.0.113.0/24").Out);
        Assert.StartsWith("2 requests", Run("scan", log, "--since", "2026-12-09 10:00").Out);
        Assert.Contains("No requests found", Run("scan", log, "--since", "2026-12-10").Out);
    }

    [Theory]
    [InlineData("scan")]
    [InlineData("scan", "Z:\\no\\such\\folder")]
    [InlineData("scan", ".", "--what")]
    [InlineData("scan", ".", "--since", "yesterday")]
    [InlineData("scan", ".", "--since")]
    [InlineData("scan", ".", "--never-ban", "10")]
    [InlineData("scan", ".", "--top", "0")]
    [InlineData("scna")]
    [InlineData("rules", "check", "Z:\\no\\such\\file.json")]
    public void Wrong_usage(params string[] args)
    {
        var (code, output, error) = Run(args);
        Assert.Equal((CommandLine.Usage, ""), (code, output));
        Assert.Contains("logbouncer help", error);
    }

    [Fact]
    public void Exported_rules_pass_the_check_and_are_not_overwritten()
    {
        var folder = _folder.Path("my-rules");
        Assert.Equal(CommandLine.Ok, Run("rules", "export", folder).Code);
        var (code, output, error) = Run("rules", "check", folder);
        Assert.Equal((CommandLine.Ok, ""), (code, error));
        Assert.Contains("rules are OK", output);
        Assert.Equal(CommandLine.Failed, Run("rules", "export", folder).Code);
        Assert.Equal(CommandLine.Ok, Run("scan", WriteLog(), "--rules", folder).Code);
    }

    [Fact]
    public void Rules_with_errors_stop_the_scan()
    {
        var rules = _folder.Path("bad.json");
        File.WriteAllText(rules, """{ "version": 1, "rules": [ { "id": "x", "match": { "field": "nope", "equals": 1 }, "trigger": { "count": 1, "window": "5m" } } ] }""");
        Assert.Equal(CommandLine.Failed, Run("rules", "check", rules).Code);
        var (code, output, error) = Run("scan", WriteLog(), "--rules", rules);
        Assert.Equal((CommandLine.Failed, ""), (code, output));
        Assert.Contains("Nothing was scanned", error);
    }

    [Fact]
    public void Since_understands_ages_and_dates()
    {
        var now = new DateTime(2026, 12, 23, 12, 0, 0, DateTimeKind.Utc);
        Assert.Equal(now.AddDays(-7), CommandLine.ParseSince("7d", now));
        Assert.Equal(new DateTime(2026, 12, 8, 0, 0, 0, DateTimeKind.Utc), CommandLine.ParseSince("2026-12-08", now));
    }
}
