using System.Globalization;
using System.Net;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Logs;

/// <summary>A failed sign-in from a Windows event log.</summary>
public sealed class WindowsLogEvent : ILogEvent
{
    private readonly EventSource _source;
    private readonly string? _account;

    internal WindowsLogEvent(EventSource source, RawEvent raw, IPAddress clientIp, string? account = null, string? reason = null, int? logonType = null, string? process = null)
    {
        (_source, TimeUtc, ClientIp, Id) = (source, raw.TimeUtc, clientIp, raw.Id);
        (_account, Reason, LogonType, Process) = (account, reason, logonType, process);
    }

    public DateTime TimeUtc { get; }
    public IPAddress ClientIp { get; }
    public string Source => _source.Name;
    public string Site => _source.Site;

    public int Id { get; }

    /// <summary>One of <see cref="EventSources.Reasons"/>, or null when the source doesn't say.</summary>
    public string? Reason { get; }
    public int? LogonType { get; }
    public string? Process { get; }

    /// <summary>"account" is for comparing and counting only. People type passwords there, so it must never be shown or stored.</summary>
    public string? Get(string field) => field switch
    {
        "event" => Id.ToString(CultureInfo.InvariantCulture),
        "reason" => Reason,
        "logonType" => LogonType?.ToString(CultureInfo.InvariantCulture),
        "process" => Process,
        "account" => string.IsNullOrEmpty(_account) ? null : _account,
        _ => null,
    };

    public long? GetNumber(string field) => field switch { "event" => Id, "logonType" => LogonType, _ => null };

    /// <summary>For people: a fixed sentence, with nothing in it that the sender chose.</summary>
    public string Describe()
    {
        var reason = Texts.Get("Reason_" + (Reason ?? "other"));
        return _source.Name switch
        {
            EventSources.WindowsLogon => LogonType switch
            {
                3 => Texts.Get("Evidence_LogonNetwork", reason),
                10 => Texts.Get("Evidence_LogonRemote", reason),
                _ => Texts.Get("Evidence_LogonOther", $"{LogonType}", reason),
            },
            EventSources.Rdp => Texts.Get("Evidence_Rdp"),
            EventSources.Smb => Texts.Get("Evidence_Smb", reason),
            EventSources.Sql => Texts.Get("Evidence_Sql"),
            _ => Texts.Get("Evidence_Ssh", reason),
        };
    }
}
