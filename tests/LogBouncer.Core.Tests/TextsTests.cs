using System.Collections;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using LogBouncer.Core.Storage;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Tests;

public sealed partial class TextsTests
{
    private static string Source([CallerFilePath] string path = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(path)!, "..", "..", "src"));

    /// <summary>Codes are plain texts in the source, so nothing but this test notices a typing mistake.</summary>
    [Fact]
    public void Every_code_in_the_source_has_a_text()
    {
        var known = Texts.Manager.GetResourceSet(CultureInfo.InvariantCulture, true, false)!.Cast<DictionaryEntry>().Select(e => (string)e.Key).ToHashSet();
        var used = new[] { "Core", "Windows", "Service", "Cli" }.SelectMany(p => Directory.GetFiles(Path.Combine(Source(), "LogBouncer." + p), "*.cs", SearchOption.AllDirectories))
            .Where(f => !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar))
            .SelectMany(f => Code().Matches(File.ReadAllText(f)).Select(m => m.Groups[1].Value)).ToHashSet();
        Assert.True(used.Count > 60);
        Assert.Empty(used.Except(known).Except(["Problem_Brake", "Pause_", "Skip_", "Service_"])); // put together from a name
        foreach (var skip in Enum.GetNames<Skip>()) Assert.Contains("Skip_" + skip, known);
    }

    [Fact]
    public void An_unknown_code_still_says_something()
    {
        Assert.Equal("New_Code: a, b", Texts.Get("New_Code", "a", "b"));
        Assert.Equal("Plain text {0}", Control.ServiceMessage.Plain("Plain text {0}").ToString());
    }

    [GeneratedRegex("\"((?:Problem|Settings|RuleFile|Iis|Skip|Pause|Done|Error|Service|Scan|Evidence|Event)_\\w*)\"")]
    private static partial Regex Code();
}
