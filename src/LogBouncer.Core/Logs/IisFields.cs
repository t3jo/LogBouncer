namespace LogBouncer.Core.Logs;

/// <summary>The field names rules can use for IIS logs, and the W3C columns behind them.</summary>
public static class IisFields
{
    private static readonly Dictionary<string, string[]> Known = new(StringComparer.Ordinal)
    {
        ["uri"] = ["cs-uri-stem"],
        ["uri.raw"] = ["cs-uri-stem"],
        ["uri.length"] = ["cs-uri-stem"],
        ["extension"] = ["cs-uri-stem"],
        ["query"] = ["cs-uri-query"],
        ["query.raw"] = ["cs-uri-query"],
        ["url"] = ["cs-uri-stem", "cs-uri-query"],
        ["url.raw"] = ["cs-uri-stem", "cs-uri-query"],
        ["url.length"] = ["cs-uri-stem", "cs-uri-query"],
        ["method"] = ["cs-method"],
        ["status"] = ["sc-status"],
        ["substatus"] = ["sc-substatus"],
        ["win32Status"] = ["sc-win32-status"],
        ["userAgent"] = ["cs(User-Agent)"],
        ["referer"] = ["cs(Referer)"],
        ["host"] = ["cs-host"],
        ["username"] = ["cs-username"],
        ["port"] = ["s-port"],
        ["bytesSent"] = ["sc-bytes"],
        ["bytesReceived"] = ["cs-bytes"],
        ["timeTaken"] = ["time-taken"],
        ["site"] = [],
    };

    /// <summary>What each one means is in Texts.resx: Field_ and the name.</summary>
    public static IEnumerable<string> Names => Known.Keys;

    public static bool IsKnown(string field) => Known.ContainsKey(field);

    /// <summary>The value was percent-decoded, so a pattern with %XX in it can't match.</summary>
    public static bool IsDecoded(string field) => field is "uri" or "query" or "url";

    public static IReadOnlyList<string> ColumnsOf(string field) => Known.TryGetValue(field, out var columns) ? columns : [];
}
