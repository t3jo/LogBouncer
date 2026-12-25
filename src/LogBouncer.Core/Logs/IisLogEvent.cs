using System.Globalization;
using System.Net;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Logs;

/// <summary>The columns of a "#Fields:" line that the app uses, as positions. -1 means not logged.</summary>
internal sealed class ColumnMap
{
    public ColumnMap(string[] names)
    {
        Count = names.Length;
        Names = new HashSet<string>(names, StringComparer.OrdinalIgnoreCase);
        int At(string name) => Array.FindIndex(names, n => n.Equals(name, StringComparison.OrdinalIgnoreCase));
        Date = At("date"); Time = At("time"); ClientIp = At("c-ip"); Stem = At("cs-uri-stem"); Query = At("cs-uri-query");
        Method = At("cs-method"); Status = At("sc-status"); Substatus = At("sc-substatus"); Win32 = At("sc-win32-status");
        UserAgent = At("cs(User-Agent)"); Referer = At("cs(Referer)"); Host = At("cs-host"); Username = At("cs-username");
        ServerIp = At("s-ip"); Port = At("s-port"); BytesSent = At("sc-bytes"); BytesReceived = At("cs-bytes"); TimeTaken = At("time-taken");
    }

    public int Count { get; }
    public HashSet<string> Names { get; }
    public int Date { get; }
    public int Time { get; }
    public int ClientIp { get; }
    public int Stem { get; }
    public int Query { get; }
    public int Method { get; }
    public int Status { get; }
    public int Substatus { get; }
    public int Win32 { get; }
    public int UserAgent { get; }
    public int Referer { get; }
    public int Host { get; }
    public int Username { get; }
    public int ServerIp { get; }
    public int Port { get; }
    public int BytesSent { get; }
    public int BytesReceived { get; }
    public int TimeTaken { get; }
}

/// <summary>One request from an IIS W3C log. Values are cut out of the line only when a rule asks for them.</summary>
public sealed class IisLogEvent : ILogEvent
{
    private readonly string _line;
    private readonly int[] _starts; // one entry per column, plus one past the end
    private readonly ColumnMap _map;
    private string? _uri, _query, _url, _userAgent;

    internal IisLogEvent(string line, int[] starts, ColumnMap map, DateTime timeUtc, IPAddress clientIp, string site)
    {
        (_line, _starts, _map) = (line, starts, map);
        (TimeUtc, ClientIp, Site) = (timeUtc, clientIp, site);
    }

    public DateTime TimeUtc { get; }
    public IPAddress ClientIp { get; }
    public string Source => EventSources.Iis;
    public string Site { get; }

    /// <summary>The server address the request came in on (s-ip), or null when it isn't logged.</summary>
    public ReadOnlySpan<char> ServerIp => _map.ServerIp < 0 ? default : Span(_map.ServerIp);

    /// <summary>The log has this column, even when the request sent nothing.</summary>
    public bool HasUserAgent => _map.UserAgent >= 0;
    public bool HasReferrer => _map.Referer >= 0;

    // For what looks at every request: as logged, without a text of its own. Empty when the request sent nothing.
    internal ReadOnlySpan<char> RawUserAgent => Sent(_map.UserAgent);
    internal ReadOnlySpan<char> RawReferrer => Sent(_map.Referer);
    internal ReadOnlySpan<char> RawHost => Sent(_map.Host);
    internal ReadOnlySpan<char> Method => Sent(_map.Method);

    public string Uri => _uri ??= UrlDecoder.Decode(Raw(_map.Stem) ?? "");
    public string Query => _query ??= UrlDecoder.Decode(Raw(_map.Query) ?? "", plusIsSpace: true);
    public string UserAgent => _userAgent ??= (Raw(_map.UserAgent) ?? "").Replace('+', ' ');

    public string? Get(string field) => field switch
    {
        "uri" => NullIfEmpty(Uri),
        "uri.raw" => Raw(_map.Stem),
        "extension" => Extension(),
        "query" => NullIfEmpty(Query),
        "query.raw" => Raw(_map.Query),
        "url" => _url ??= Query.Length == 0 ? Uri : Uri + "?" + Query,
        "url.raw" => Raw(_map.Query) is { } q ? Raw(_map.Stem) + "?" + q : Raw(_map.Stem),
        "method" => Raw(_map.Method),
        "status" => Raw(_map.Status),
        "substatus" => Raw(_map.Substatus),
        "win32Status" => Raw(_map.Win32),
        "userAgent" => NullIfEmpty(UserAgent),
        "referer" => Raw(_map.Referer),
        "host" => Raw(_map.Host),
        "username" => Raw(_map.Username),
        "port" => Raw(_map.Port),
        "site" => Site,
        "uri.length" or "url.length" or "bytesSent" or "bytesReceived" or "timeTaken" => GetNumber(field)?.ToString(CultureInfo.InvariantCulture),
        _ => null,
    };

    public long? GetNumber(string field)
    {
        switch (field)
        {
            case "uri.length": return Length(_map.Stem);
            case "url.length": return Length(_map.Stem) + (Length(_map.Query) is > 0 and var q ? q + 1 : 0);
        }
        var column = field switch
        {
            "status" => _map.Status,
            "substatus" => _map.Substatus,
            "win32Status" => _map.Win32,
            "port" => _map.Port,
            "bytesSent" => _map.BytesSent,
            "bytesReceived" => _map.BytesReceived,
            "timeTaken" => _map.TimeTaken,
            _ => -1,
        };
        return column >= 0 && long.TryParse(Span(column), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;
    }

    private string? Extension()
    {
        var uri = Uri;
        var dot = uri.LastIndexOf('.');
        return dot > uri.LastIndexOf('/') && dot < uri.Length - 1 ? uri[dot..].ToLowerInvariant() : null;
    }

    private ReadOnlySpan<char> Span(int column) => _line.AsSpan(_starts[column], _starts[column + 1] - _starts[column] - 1);

    private ReadOnlySpan<char> Sent(int column) => column < 0 || Span(column) is "-" ? default : Span(column);

    private int Length(int column) => column < 0 || Span(column) is "-" ? 0 : Span(column).Length;

    private string? Raw(int column)
    {
        if (column < 0) return null;
        var span = Span(column);
        return span.IsEmpty || span is "-" ? null : span.ToString();
    }

    private static string? NullIfEmpty(string text) => text.Length == 0 ? null : text;
}
