using System.Text;
using System.Text.RegularExpressions;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Scanning;

/// <summary>
/// Describes a request without giving away what it carried. Query strings can hold tokens and customer data, so only the
/// parameter names and the piece the rule matched are kept.
/// </summary>
public static partial class Evidence
{
    public const int MaxLength = 200;
    private const int MaxMatch = 80;

    public static string Describe(ILogEvent e, Rule rule, bool mask)
    {
        // What the rule matched can be a user name, and people type passwords there.
        if (e is WindowsLogEvent windows) return Printable.Clean(windows.Describe(), MaxLength);
        var path = e.Get("uri.raw") ?? "";
        var text = new StringBuilder().Append(e.Get("method") ?? "?").Append(' ').Append(Printable.Clean(mask ? Scrub(path) : path, 90));
        if (e.Get("query.raw") is { } query) text.Append('?').Append(Printable.Clean(ParameterNames(query), 40));
        text.Append(" -> ").Append(e.Get("status") ?? "?");

        var matches = new List<string>();
        rule.Match.CollectMatches(e, matches);
        if (matches.Count > 0)
        {
            var match = matches.Distinct(StringComparer.OrdinalIgnoreCase).First();
            text.Append(" [").Append(Printable.Clean(mask ? Scrub(match) : match, MaxMatch)).Append(']');
        }
        return Printable.Clean(text.ToString(), MaxLength);
    }

    /// <summary>"id=5&amp;token=abc" becomes "id=*&amp;token=*". A part without "=" is all value.</summary>
    internal static string ParameterNames(string query) =>
        string.Join('&', query.Split('&', 12).Take(11).Select(part => part.IndexOf('=') is > 0 and <= 30 and var i ? part[..(i + 1)] + "*" : "*"));

    /// <summary>Hides what can identify a person or an order: e-mail addresses, IPs, long numbers, GUIDs and long random-looking parts.</summary>
    internal static string Scrub(string text)
    {
        text = Email().Replace(text, "(email)");
        text = IPv4().Replace(text, "(ip)");
        text = LongToken().Replace(text, "(id)");
        return LongNumber().Replace(text, "(n)");
    }

    [GeneratedRegex(@"[^\s/?&=;]+(?:@|%40)[^\s/?&=;]+")]
    private static partial Regex Email();

    [GeneratedRegex(@"\b\d{1,3}(?:\.\d{1,3}){3}\b")]
    private static partial Regex IPv4();

    [GeneratedRegex(@"[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}|[A-Za-z0-9_+=-]{32,}")]
    private static partial Regex LongToken();

    [GeneratedRegex(@"\d{4,}")]
    private static partial Regex LongNumber();
}
