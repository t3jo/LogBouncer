namespace LogBouncer.Cli.Tests;

public sealed class SharedCommandTests : IDisposable
{
    private const string Fields = "#Fields: date time s-ip cs-method cs-uri-stem c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status\r\n";

    private readonly TempFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    private static (int Code, string Out, string Error) Run(params string[] args)
    {
        var (output, error) = (new StringWriter(), new StringWriter());
        return (CommandLine.Run(args, output, error), output.ToString(), error.ToString());
    }

    private string Write(string name, string text)
    {
        var path = Path.Combine(Directory.CreateDirectory(_folder.Path("W3SVC77")).FullName, name);
        File.WriteAllText(path, text);
        return path;
    }

    private static string Line(int second, string agent, string referrer = "-") => $"2026-12-09 10:00:{second:00} 10.0.0.5 GET /hidden-page 203.0.113.7 {agent} {referrer} 200 0 0\r\n";

    [Fact]
    public void Shared_shows_numbers_only()
    {
        Write("a.log", Fields + string.Concat(Enumerable.Range(0, 12).Select(i => Line(i, $"Mozilla/5.0+(Android;+SM-{i}4711)", "https://www.search.example/"))));
        var (code, output, error) = Run("shared", _folder.Dir);
        Assert.Equal(CommandLine.Ok, code);
        Assert.Matches(@"Addresses +1, of them IPv6 networks: 0", output);
        Assert.Matches(@"Browsers in 24 hours +Addresses +Reached a limit +Exploit, scanner or injection", output);
        Assert.Equal(4, System.Text.RegularExpressions.Regex.Count(output, @"(?m)^(10 to 19|1) +1 +0 +0\r?$"));
        Assert.Matches(@"Reached no limit\r?\nNormal requests +under 10% +10 to 49% +50 to 89% +90 to 98% +99% or more\r?\n", output);
        Assert.Matches(@"Browsers in 24 hours: 10 to 19 +0 +0 +0 +0 +1\r?\n", output);
        Assert.Contains("50 or more", output);
        Assert.Contains("20 or more", output);
        // The missing query column is worth a warning, which names the site.
        Assert.Contains("W3SVC77", error);
        Assert.Contains("a column they read isn't logged", output);
        foreach (var secret in new[] { "203.0.113", "10.0.0.5", "4711", "Mozilla", "search.example", "hidden-page", "W3SVC77", "a.log", _folder.Dir }) Assert.DoesNotContain(secret, output);
    }

    [Fact]
    public void Shared_shows_what_was_known_at_the_limit()
    {
        var pages = string.Concat(Enumerable.Range(0, 12).Select(i => Line(i, $"Mozilla/5.0+(Android;+SM-{i}4711)")));
        Write("a.log", Fields + pages + Line(20, "Mozilla/5.0").Replace("/hidden-page", "/.../.../.../x.aspx") + Line(30, "Mozilla/5.0"));
        var (code, output, _) = Run("shared", _folder.Dir);
        Assert.Equal(CommandLine.Ok, code);
        Assert.Contains("at least 90% normal requests, 3 active hours, and 5 browsers or 10 visits.", output);
        Assert.Matches(@"another group: 0\r?\n", output);
        Assert.Matches(@"injection rule: 1\r?\nWithin 24 hours of the first request .*: 1\r?\n", output);
        Assert.Matches(@"Called shared +Addresses +Nothing +under 10% +10 to 49% +50 to 89% +90 to 98% +99% or more\r?\nAt the limit +0 .*\r?\nA day or more before +0 .*\r?\nBoth of these +0 .*\r?\nNeither +1 +0 +0 +0 +0 +0 +1\r?\n", output);
        Assert.Matches(@"injection rule +1 +0\r?\n", output);
        Assert.Matches(@"Rule +Addresses +Called shared +Nothing +1 to 9 +under 10% .*\r?\nnemesiis-strong +1 +0 +0 +1 +0 +0 +0 +0 +0\r?\n", output);
        foreach (var secret in new[] { "203.0.113", "10.0.0.5", "4711", "Mozilla", "hidden-page", "x.aspx", "W3SVC77", "a.log", _folder.Dir }) Assert.DoesNotContain(secret, output);
    }

    [Fact]
    public void Shared_says_what_it_could_not_read_without_naming_it()
    {
        Write("a.log", Fields + Line(0, "Mozilla/5.0"));
        var path = Write("locked.log", Fields);
        using var locked = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
        var (code, output, error) = Run("shared", _folder.Dir);
        Assert.Equal(CommandLine.Failed, code);
        Assert.Contains("Not read, or not completely: 1", output);
        Assert.DoesNotContain("locked", output);
        Assert.Contains("locked.log", error);
    }

    [Fact]
    public void Shared_says_what_is_not_logged()
    {
        Write("a.log", "#Fields: date time c-ip cs-uri-stem sc-status\r\n2026-12-09 10:00:00 203.0.113.7 / 200\r\n");
        var output = Run("shared", _folder.Dir).Out;
        Assert.Contains("Visits in 24 hours: not logged", output);
        Assert.DoesNotContain("or more", output);
        Assert.Contains("At the first limit: not logged", output);
        Assert.Contains("No requests found", Run("shared", _folder.Dir, "--since", "2026-12-10").Out);
    }

    [Fact]
    public void Wrong_usage()
    {
        foreach (var args in new string[][] { ["shared"], ["shared", "Z:\\no\\such\\folder"], ["shared", ".", "--what"], ["shared", ".", "."], ["shared", ".", "--since"] })
            Assert.Equal((CommandLine.Usage, ""), (Run(args).Code, Run(args).Out));
    }
}
