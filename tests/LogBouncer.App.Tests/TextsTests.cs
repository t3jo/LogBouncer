using System.Collections;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using LogBouncer.App.Services;
using LogBouncer.Core.Control;

namespace LogBouncer.App.Tests;

public sealed partial class TextsTests
{
    private static string Source([CallerFilePath] string path = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(path)!, "..", "..", "src", "LogBouncer.App"));

    private static HashSet<string> Known => [.. T.Manager.GetResourceSet(CultureInfo.InvariantCulture, true, false)!.Cast<DictionaryEntry>().Select(e => (string)e.Key)];

    private static string[] Files(string pattern) => [.. Directory.GetFiles(Source(), pattern, SearchOption.AllDirectories).Where(f => !f.Contains(@"\obj\") && !f.Contains(@"\bin\"))];

    /// <summary>Keys are plain texts in XAML and C#, so nothing but this test notices a typing mistake or a text nobody uses.</summary>
    [Fact]
    public void Keys_and_texts_belong_together()
    {
        var known = Known;
        var xaml = Files("*.xaml").SelectMany(f => XamlKey().Matches(File.ReadAllText(f)).Select(m => m.Groups[1].Value)).ToHashSet();
        Assert.Empty(xaml.Except(known));
        var code = string.Join("\n", Files("*.cs").Select(File.ReadAllText));
        var called = CodeKey().Matches(code).Select(m => m.Groups[1].Value).ToHashSet();
        Assert.True(xaml.Count > 80 && called.Count > 60);
        Assert.Equal([], called.Except(known).Where(k => !k.EndsWith('_')).ToArray());
        Assert.Empty(CountKey().Matches(code).SelectMany(m => new[] { m.Groups[1].Value + "_One", m.Groups[1].Value + "_Many" }).Except(known));

        // Put together from a name: every value needs its text.
        foreach (var state in Enum.GetNames<ServiceState>()) Assert.Contains("State_" + state, known);
        foreach (var page in Enum.GetNames<PageId>()) Assert.Contains("Page_" + page, known);
        foreach (var theme in Enum.GetNames<AppTheme>()) Assert.Contains("Theme_" + theme, known);
        foreach (var source in Core.Logs.EventSources.All) Assert.Contains("Source_" + source.Name, known);

        var unused = known.Where(k => !xaml.Contains(k) && !code.Contains($"\"{k}\"") && !code.Contains($"\"{CountSuffix().Replace(k, "")}\"")
            && !Regex.IsMatch(k, "^(State|Page|Theme|Connection|Group|GroupHint|Message|Source)_"));
        Assert.Empty(unused);
    }

    /// <summary>A text typed into XAML can't be translated.</summary>
    [Fact]
    public void Xaml_holds_no_texts_of_its_own()
    {
        var found = Files("*.xaml").SelectMany(f => XamlText().Matches(File.ReadAllText(f)).Select(m => Path.GetFileName(f) + ": " + m.Value)).Where(m => !m.Contains("\"LogBouncer\""));
        Assert.Empty(found);
    }

    /// <summary>The Fluent theme's own header shows an empty square instead of the arrow on Server 2019.</summary>
    [Fact]
    public void Every_table_has_the_header_with_our_arrow()
    {
        var tables = Files("*.xaml").SelectMany(f => TableTag().Matches(File.ReadAllText(f)).Select(m => Path.GetFileName(f) + ": " + m.Value)).ToArray();
        Assert.True(tables.Length > 10);
        Assert.All(tables, t => Assert.Contains("ColumnHeaderStyle=\"{StaticResource ColumnHeader}\"", t));
    }

    [Fact]
    public void The_apps_own_text_goes_before_the_services()
    {
        Assert.DoesNotContain("logbouncer", T.Of(ServiceMessage.Of("Problem_Paused")));
        Assert.Contains("203.0.113.7", T.Of(ServiceMessage.Of("Done_Unbanned", "203.0.113.7")));
        Assert.Equal(["45 seconds", "1 minute", "1 hour", "24 hours", "2 days"], new[] { 45, 60, 3600, 86400, 172800 }.Select(s => T.Length(TimeSpan.FromSeconds(s))));
    }

    [GeneratedRegex("<DataGrid [^>]*>")]
    private static partial Regex TableTag();

    [GeneratedRegex(@"\{l:Text (\w+)\}")]
    private static partial Regex XamlKey();

    [GeneratedRegex("""T\.Get\("(\w+)"[,)]""")]
    private static partial Regex CodeKey();

    [GeneratedRegex("""T\.Count\("(\w+)",""")]
    private static partial Regex CountKey();

    [GeneratedRegex("_(One|Many)$")]
    private static partial Regex CountSuffix();

    [GeneratedRegex("""\b(?:Text|Content|Header|ToolTip|Title|AutomationProperties\.Name)="[^"{][^"]*[A-Za-z]{2}[^"]*" """)]
    private static partial Regex XamlText();
}
