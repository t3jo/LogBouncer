using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace LogBouncer.Core.Logs;

/// <summary>What an entry of an event log is to a source.</summary>
public enum EventKind
{
    /// <summary>Something else, such as a good sign-in.</summary>
    Other,

    /// <summary>A failed sign-in, but the entry doesn't say from where. It counts for nobody.</summary>
    NoAddress,

    Failure,
}

/// <summary>
/// A kind of failed sign-in in the Windows Event Log: where it is found, and the one place its address comes from.
/// </summary>
/// <param name="Name">What rules write as "source".</param>
/// <param name="Log">The event log's name.</param>
public sealed record EventSource(string Name, string Log, IReadOnlyList<int> EventIds, IReadOnlyList<string> Fields)
{
    internal delegate EventKind Reader(EventSource source, RawEvent raw, out WindowsLogEvent? e);
    internal Reader Read { private get; init; } = null!;

    /// <summary>What bans and reports show as the site. No IIS log folder can have this name, because of the colon.</summary>
    public string Site { get; } = EventSources.SitePrefix + Name;

    /// <param name="e">Set for a <see cref="EventKind.Failure"/> only.</param>
    public EventKind Interpret(RawEvent raw, out WindowsLogEvent? e)
    {
        e = null;
        return EventIds.Contains(raw.Id) ? Read(this, raw, out e) : EventKind.Other;
    }
}

/// <summary>
/// The sources rules can use beside "iis". A rule can't choose the address: attackers choose the user name, so an address in a
/// text can be a trap. It is taken only from where Windows or the server wrote it, and only when all of it is as expected.
/// </summary>
public static partial class EventSources
{
    public const string Iis = "iis", Rdp = "rdp", WindowsLogon = "windows-logon", Smb = "smb", Sql = "sql", Ssh = "ssh";
    public const string SitePrefix = "event:";

    /// <summary>OpenSSH cuts its messages at 1024 characters, which could cut off the real address behind a planted one.</summary>
    private const int LongestMessage = 1000;

    public static IReadOnlyList<EventSource> All { get; } =
    [
        // 131 isn't used: it is written for good connections too.
        new(Rdp, "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", [140], ["event"]) { Read = ReadRdp },
        new(WindowsLogon, "Security", [4625], ["event", "reason", "logonType", "process", "account"]) { Read = ReadLogon },
        new(Smb, "Microsoft-Windows-SMBServer/Security", [551], ["event", "reason", "account"]) { Read = ReadSmb },
        new(Sql, "Application", [18456], ["event", "account"]) { Read = ReadSql },
        new(Ssh, "OpenSSH/Operational", [4], ["event", "reason", "account"]) { Read = ReadSsh },
    ];

    public static IReadOnlyList<string> Reasons { get; } = ["unknown-user", "wrong-password", "bad-credentials", "locked", "disabled", "expired", "other"];

    /// <summary>Every name a rule can write as "source".</summary>
    public static IReadOnlyList<string> Names { get; } = [Iis, .. All.Select(s => s.Name)];

    /// <summary>The source of a ban by the site that is stored with it: "event:rdp" is rdp, and W3SVC1 is iis.</summary>
    public static string NameOfSite(string site) => site.StartsWith(SitePrefix, StringComparison.Ordinal) ? site[SitePrefix.Length..] : Iis;

    public static EventSource? Find(string? name) => All.FirstOrDefault(s => s.Name == name);

    private static EventKind Failure(EventSource source, RawEvent raw, IPAddress? address, out WindowsLogEvent? e, string? account = null, string? reason = null, int? logonType = null, string? process = null)
    {
        e = address is null ? null : new WindowsLogEvent(source, raw, address, account, reason, logonType, process);
        return e is null ? EventKind.NoAddress : EventKind.Failure;
    }

    private static EventKind ReadRdp(EventSource source, RawEvent raw, out WindowsLogEvent? e) => Failure(source, raw, AddressOf(raw.Get("IPString")), out e);

    private static EventKind ReadLogon(EventSource source, RawEvent raw, out WindowsLogEvent? e)
    {
        var process = raw.Get("ProcessName");
        return Failure(source, raw, AddressOf(raw.Get("IpAddress")), out e, raw.Get("TargetUserName"),
            ReasonOf(StatusOf(raw.Get("SubStatus")) is var sub and not 0 ? sub : StatusOf(raw.Get("Status"))),
            int.TryParse(raw.Get("LogonType"), NumberStyles.None, CultureInfo.InvariantCulture, out var type) ? type : null,
            process is null or "" or "-" ? null : process[(process.LastIndexOf('\\') + 1)..]);
    }

    private static EventKind ReadSmb(EventSource source, RawEvent raw, out WindowsLogEvent? e) =>
        Failure(source, raw, SocketAddressOf(raw.Get("ClientAddress")), out e, raw.Get("UserName"),
            ReasonOf(StatusOf(raw.Get("Status")) is var status and not 0 ? status : StatusOf(raw.Get("TranslatedStatus"))));

    /// <summary>The values are the login name, the reason and "[CLIENT: address]". They have no names, so all must be there.</summary>
    private static EventKind ReadSql(EventSource source, RawEvent raw, out WindowsLogEvent? e)
    {
        e = null;
        if (raw.Provider != "MSSQLSERVER" && !raw.Provider.StartsWith("MSSQL$", StringComparison.Ordinal)) return EventKind.Other;
        var client = raw.Values.Count >= 3 && SqlClient().Match(raw.Values[^1].Value) is { Success: true } match ? match.Groups[1].Value : null;
        return Failure(source, raw, AddressOf(client), out e, raw.Values.Count > 0 ? raw.Values[0].Value : null);
    }

    private static EventKind ReadSsh(EventSource source, RawEvent raw, out WindowsLogEvent? e)
    {
        e = null;
        var text = raw.Get("payload") ?? "";
        if (!SshFailure().IsMatch(text)) return EventKind.Other;
        var match = text.Length < LongestMessage ? SshSender.Match(text) : Match.Empty;
        return Failure(source, raw, match.Success ? AddressOf(match.Groups[3].Value) : null, out e, match.Groups[2].Value,
            match.Groups[1].Success ? "unknown-user" : "wrong-password");
    }

    // Keys aren't counted: a good client tries all it has.
    [GeneratedRegex(@"\AFailed (?:password|keyboard-interactive)")]
    private static partial Regex SshFailure();

    /// <summary>The server writes the address behind the user name, so the last one counts, up to the end of the text.</summary>
    private static readonly Regex SshSender = new(@"\AFailed (?:password|keyboard-interactive\S*) for (invalid user )?(.*) from (\S+) port [0-9]{1,5} ssh2\z",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant | RegexOptions.Singleline);

    [GeneratedRegex(@"\A\s*\[CLIENT: ([0-9A-Fa-f.:%]+)\]\s*\z")]
    private static partial Regex SqlClient();

    /// <summary>An address, with or without a port. Null for everything else, and for addresses that are nobody's.</summary>
    internal static IPAddress? AddressOf(string? text)
    {
        text = text?.Trim();
        // IPAddress also takes "5" and "10.1".
        if (string.IsNullOrEmpty(text) || (!text.Contains(':') && text.Count(c => c == '.') != 3)) return null;
        if (!IPAddress.TryParse(text, out var address)) address = IPEndPoint.TryParse(text, out var end) ? end.Address : null;
        return Usable(address);
    }

    /// <summary>A Windows socket address (SOCKADDR) as hexadecimal digits.</summary>
    internal static IPAddress? SocketAddressOf(string? hex)
    {
        byte[] bytes;
        try { bytes = Convert.FromHexString(hex?.Trim() ?? ""); }
        catch (FormatException) { return null; }
        if (bytes.Length < 2) return null;
        return BinaryPrimitives.ReadUInt16LittleEndian(bytes) switch
        {
            2 when bytes.Length >= 8 => Usable(new IPAddress(bytes.AsSpan(4, 4))),
            23 when bytes.Length >= 24 => Usable(new IPAddress(bytes.AsSpan(8, 16))),
            _ => null,
        };
    }

    private static IPAddress? Usable(IPAddress? address)
    {
        if (address is null) return null;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast) ? null : address;
    }

    private static uint StatusOf(string? text)
    {
        if (text is null) return 0;
        var isHex = text.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        return uint.TryParse(isHex ? text.AsSpan(2) : text, isHex ? NumberStyles.AllowHexSpecifier : NumberStyles.None, CultureInfo.InvariantCulture, out var status) ? status : 0;
    }

    private static string ReasonOf(uint status) => status switch
    {
        0xC0000064 => "unknown-user",
        0xC000006A => "wrong-password",
        0xC000006D => "bad-credentials", // one of the two; Windows doesn't say which
        0xC0000234 => "locked",
        0xC0000072 => "disabled",
        0xC0000071 or 0xC0000193 or 0xC0000224 => "expired",
        _ => "other",
    };
}
