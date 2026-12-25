using System.Globalization;
using System.Resources;

namespace LogBouncer.Core.Text;

/// <summary>Everything Core says to people, from Texts.resx. Another language is one more file: Texts.nl.resx.</summary>
public static class Texts
{
    internal static ResourceManager Manager { get; } = new("LogBouncer.Core.Texts", typeof(Texts).Assembly);

    /// <summary>The text in the thread's language. An unknown key gives the key and the values, never an exception.</summary>
    public static string Get(string key, params IReadOnlyList<string> args)
    {
        var text = Manager.GetString(key, CultureInfo.CurrentUICulture);
        if (text is null) return args.Count == 0 ? key : $"{key}: {string.Join(", ", args)}";
        return args.Count == 0 ? text : string.Format(CultureInfo.CurrentCulture, text, [.. args]);
    }
}
