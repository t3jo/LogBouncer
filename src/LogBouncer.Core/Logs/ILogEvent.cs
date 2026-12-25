using System.Net;

namespace LogBouncer.Core.Logs;

/// <summary>One log entry, whatever log it came from.</summary>
public interface ILogEvent
{
    DateTime TimeUtc { get; }

    /// <summary>The kind of log it comes from: one of <see cref="EventSources.Names"/>. Only rules of this source see it.</summary>
    string Source { get; }

    /// <summary>Who sent the request. The log source decides this, never a rule: for IIS it is always c-ip.</summary>
    IPAddress ClientIp { get; }

    /// <summary>The IIS site folder (W3SVC1), or event: and the source for an event log.</summary>
    string Site { get; }

    /// <summary>A field by its rule name, or null when the log doesn't have it or it is empty.</summary>
    string? Get(string field);

    long? GetNumber(string field);
}
