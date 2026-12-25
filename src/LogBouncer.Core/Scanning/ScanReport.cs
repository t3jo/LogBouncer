using System.Text.Json;
using System.Text.Json.Serialization;

namespace LogBouncer.Core.Scanning;

/// <summary>What a scan found. Everything in it is safe to show: cleaned, shortened, and with query values left out.</summary>
public sealed record ScanReport
{
    public required DateTime? FromUtc { get; init; }
    public required DateTime? ToUtc { get; init; }
    public required int Files { get; init; }
    public required long Requests { get; init; }
    public required int UniqueIps { get; init; }
    public required bool Masked { get; init; }

    /// <summary>False when no log holds the browser: then <see cref="WouldBan.Shared"/> says nothing.</summary>
    public bool KnowsShared { get; init; }
    public required IReadOnlyList<string> Warnings { get; init; }
    public required IReadOnlyList<RuleSummary> Rules { get; init; }

    /// <summary>How many IPs the rules would have banned; <see cref="WouldBan"/> may list fewer.</summary>
    public required int WouldBanIps { get; init; }

    /// <summary>The most dangerous first: exploits, injection, scanners, logins, floods.</summary>
    public required IReadOnlyList<WouldBan> WouldBan { get; init; }

    /// <summary>IPs that reached a limit but are never banned.</summary>
    public required IReadOnlyList<ProtectedIp> Protected { get; init; }

    public required IReadOnlyList<Caller> TopIps { get; init; }

    /// <summary>Steady callers with no exploit or scanner hits: candidates for the never-ban list.</summary>
    public required IReadOnlyList<Caller> BusyCallers { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ScanJsonContext.Default.ScanReport);
}

/// <param name="Hits">Requests that matched.</param>
/// <param name="Triggers">How often an IP reached the limit.</param>
/// <param name="Responses">Matching requests by status class ("2xx"). A 2xx doesn't prove that an attack worked, nor a 5xx that it failed.</param>
public sealed record RuleSummary(string Id, string Group, string Description, long Hits, int Ips, long Triggers, IReadOnlyDictionary<string, long> Responses);

/// <param name="Bans">Bans the IP would have got, one after the other.</param>
/// <param name="LongestBan">Length of the longest one, such as 24h.</param>
/// <param name="Evidence">The request that caused the first ban.</param>
/// <param name="ActiveHours">Clock hours with at least one request.</param>
/// <param name="Steady">It calls through much of the day, as kiosks and partners do. Look at it before a rule bans it.</param>
/// <param name="Shared">Many people seem to share it, see <see cref="Detection.SharedAddresses"/>. For IIS logs only.</param>
public sealed record WouldBan(string Ip, int Bans, string LongestBan, DateTime FirstUtc, DateTime LastUtc, long Requests, IReadOnlyList<string> Rules, string Site, string Evidence, int ActiveHours, bool Steady, bool Shared);

/// <param name="Reason">Why it is never banned.</param>
public sealed record ProtectedIp(string Ip, long Requests, IReadOnlyList<string> Rules, string Reason);

/// <param name="ActiveHours">Clock hours with at least one request.</param>
/// <param name="ErrorShare">Share of 4xx and 5xx answers.</param>
/// <param name="Rules">Rules that would have banned it.</param>
public sealed record Caller(string Ip, long Requests, int ActiveHours, double ErrorShare, string UserAgent, IReadOnlyList<string> Rules);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true)]
[JsonSerializable(typeof(ScanReport))]
internal sealed partial class ScanJsonContext : JsonSerializerContext;
