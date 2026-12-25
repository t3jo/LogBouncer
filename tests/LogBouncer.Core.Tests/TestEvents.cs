using System.Net;
using System.Security;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;

namespace LogBouncer.Core.Tests;

/// <summary>Event logs in memory. Entries are made up, as XML the way Windows writes it.</summary>
internal sealed class FakeEventLogs : IEventLogs
{
    public const string RdpLog = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", LogonLog = "Security", SmbLog = "Microsoft-Windows-SMBServer/Security",
        SqlLog = "Application", SshLog = "OpenSSH/Operational";

    public readonly Dictionary<string, List<RawEvent>> Logs = [];
    public readonly Dictionary<string, EventLogState> States = [];
    public readonly Dictionary<string, string> Fails = [];

    /// <summary>How many entries were handed over, to notice when a log is searched again and again.</summary>
    public int HandedOver;

    /// <summary>The log's own numbers are too low, as those of Windows' summary were.</summary>
    public int Lags { get; set; }

    /// <summary>Hands over entries that come before the asked place.</summary>
    public bool StartsTooEarly { get; set; }

    private readonly Dictionary<string, long> _next = [];

    public void Add(string log, DateTime timeUtc, int id, string provider, string xml)
    {
        if (!Logs.TryGetValue(log, out var entries)) Logs[log] = entries = [];
        var record = _next[log] = _next.GetValueOrDefault(log) + 1;
        entries.Add(new RawEvent(record, timeUtc, id, provider, RawEvent.ValuesOf(xml)));
    }

    public void Clear(string log)
    {
        Logs[log].Clear();
        _next[log] = 0;
    }

    public EventLogInfo Look(string log)
    {
        if (Fails.TryGetValue(log, out var error)) throw new InvalidOperationException(error);
        if (States.TryGetValue(log, out var state) && state != EventLogState.Ready) return new EventLogInfo(state);
        return Logs.TryGetValue(log, out var entries) && entries.Count > 0 ? new EventLogInfo(EventLogState.Ready, entries[0].Record, entries[^1].Record - Lags) : new EventLogInfo(EventLogState.Ready, 1, 0);
    }

    public IEnumerable<RawEvent> Read(string log, IReadOnlyList<int> ids, long after, DateTime? sinceUtc)
    {
        foreach (var e in Logs.GetValueOrDefault(log, []).ToArray())
        {
            if (!ids.Contains(e.Id) || (!StartsTooEarly && (e.Record <= after || e.TimeUtc < sinceUtc))) continue;
            HandedOver++;
            yield return e;
        }
    }

    public DateTime? TimeOf(string log, long record) => Logs.GetValueOrDefault(log, []).Find(e => e.Record == record)?.TimeUtc;
}

internal static class TestEvents
{
    public const string Attacker = "203.0.113.7";

    private static string Text(string value) => SecurityElement.Escape(value);
    private static string Event(string data) => $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='x'/><Computer>SERVER</Computer></System>{data}</Event>";
    private static string Named(params (string Name, string Value)[] values) => Event($"<EventData>{string.Concat(values.Select(v => $"<Data Name='{v.Name}'>{Text(v.Value)}</Data>"))}</EventData>");

    public static string Rdp(string ip = Attacker) => Named(("IPString", ip));

    public static string Logon(string ip = Attacker, string user = "guess", int type = 3, string status = "0xc000006d", string sub = "0xc0000064", string workstation = "PC", string process = "-") => Named(
        ("SubjectUserSid", "S-1-0-0"), ("SubjectUserName", "-"), ("TargetUserName", user), ("TargetDomainName", user), ("Status", status), ("FailureReason", "%%2313"), ("SubStatus", sub),
        ("LogonType", $"{type}"), ("WorkstationName", workstation), ("ProcessName", process), ("IpAddress", ip), ("IpPort", "50000"));

    public static string Smb(string ip = Attacker, string user = "guess", string status = "0xc000006d", string client = "PC") => Event($"""
        <UserData><EventData xmlns='Smb3'><SessionGUID>x</SessionGUID><Status>{status}</Status><TranslatedStatus>{status}</TranslatedStatus><ClientAddressLength>128</ClientAddressLength>
        <ClientAddress>{SocketAddress(ip)}</ClientAddress><UserNameLength>5</UserNameLength><UserName>{Text(user)}</UserName><ClientName>{Text(client)}</ClientName></EventData></UserData>
        """);

    public static string Sql(string ip = Attacker, string user = "sa", string reason = " Reason: Password did not match that for the login provided.") =>
        Event($"<EventData><Data>{Text(user)}</Data><Data>{Text(reason)}</Data><Data> [CLIENT: {Text(ip)}]</Data><Binary>184800000E000000</Binary></EventData>");

    public static string Ssh(string payload) => Named(("process", "sshd"), ("payload", payload));
    public static string SshFailed(string ip = Attacker, string user = "root", bool known = false) => Ssh($"Failed password for {(known ? "" : "invalid user ")}{user} from {ip} port 50000 ssh2");

    public static string SocketAddress(string ip)
    {
        var address = IPAddress.Parse(ip);
        var bytes = address.GetAddressBytes();
        byte[] all = bytes.Length == 4 ? [2, 0, 0xC3, 0x50, .. bytes] : [23, 0, 0xC3, 0x50, 0, 0, 0, 0, .. bytes, 0, 0, 0, 0];
        return Convert.ToHexString([.. all, .. new byte[128 - all.Length]]);
    }

    public static (string Log, int Id, string Provider) Of(string source) => source switch
    {
        EventSources.Rdp => (FakeEventLogs.RdpLog, 140, "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS"),
        EventSources.WindowsLogon => (FakeEventLogs.LogonLog, 4625, "Microsoft-Windows-Security-Auditing"),
        EventSources.Smb => (FakeEventLogs.SmbLog, 551, "Microsoft-Windows-SMBServer"),
        EventSources.Sql => (FakeEventLogs.SqlLog, 18456, "MSSQLSERVER"),
        _ => (FakeEventLogs.SshLog, 4, "OpenSSH"),
    };

    /// <summary>A failed sign-in, as the source writes it.</summary>
    public static string Failure(string source, string ip = Attacker, string user = "guess") => source switch
    {
        EventSources.Rdp => Rdp(ip),
        EventSources.WindowsLogon => Logon(ip, user, workstation: user),
        EventSources.Smb => Smb(ip, user, client: user),
        EventSources.Sql => Sql(ip, user),
        _ => SshFailed(ip, user),
    };

    public static void Add(this FakeEventLogs logs, string source, DateTime timeUtc, string? xml = null)
    {
        var (log, id, provider) = Of(source);
        logs.Add(log, timeUtc, id, provider, xml ?? Failure(source));
    }

    public static EventKind Interpret(string source, string xml, out WindowsLogEvent? e, string? provider = null, DateTime? timeUtc = null)
    {
        var (_, id, usual) = Of(source);
        return EventSources.Find(source)!.Interpret(new RawEvent(1, timeUtc ?? TestLog.Start, id, provider ?? usual, RawEvent.ValuesOf(xml)), out e);
    }

    public static WindowsLogEvent Read(string source, string? xml = null, DateTime? timeUtc = null)
    {
        Assert.Equal(EventKind.Failure, Interpret(source, xml ?? Failure(source), out var e, timeUtc: timeUtc));
        return e!;
    }
}
