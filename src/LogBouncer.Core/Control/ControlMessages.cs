using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;
using LogBouncer.Core.Following;
using LogBouncer.Core.Net;
using LogBouncer.Core.Scanning;
using LogBouncer.Core.Storage;

namespace LogBouncer.Core.Control;

public enum ControlCommand
{
    Status, Bans, Unban, UnbanAll, Pause, Resume,
    Ban, GetSettings, SaveSettings, GetRules, SetEnforced, SaveRuleFile, DeleteRuleFile, RuleImpact,

    /// <summary>Forget stored DNS answers and look up the names of the never-ban list now.</summary>
    LookUpNames,
}

/// <summary>What a client asks the service, over the named pipe.</summary>
public sealed class ControlRequest
{
    public int Version { get; set; } = ControlProtocol.Version;
    public ControlCommand Command { get; set; }

    /// <summary>For <see cref="ControlCommand.Ban"/> and <see cref="ControlCommand.Unban"/>.</summary>
    public string? Ip { get; set; }

    /// <summary>For <see cref="ControlCommand.Bans"/>: what observing rules would have banned, instead of real bans.</summary>
    public bool Observed { get; set; }

    /// <summary>For <see cref="ControlCommand.Bans"/>: every ban that began since then, instead of those running now.</summary>
    public DateTime? SinceUtc { get; set; }

    public int Top { get; set; } = 100;

    /// <summary>For <see cref="ControlCommand.Ban"/>.</summary>
    public long Seconds { get; set; }

    /// <summary>For <see cref="ControlCommand.Ban"/>: why, in the administrator's words.</summary>
    public string? Note { get; set; }

    /// <summary>For <see cref="ControlCommand.SetEnforced"/> and <see cref="ControlCommand.RuleImpact"/>: the rule's id.</summary>
    public string? Rule { get; set; }

    /// <summary>For <see cref="ControlCommand.SetEnforced"/>: ban, instead of only observing.</summary>
    public bool Enforce { get; set; }

    /// <summary>For <see cref="ControlCommand.SaveSettings"/>: all of them, as they should be.</summary>
    public EditableSettings? Settings { get; set; }

    /// <summary>For <see cref="ControlCommand.SaveRuleFile"/> and <see cref="ControlCommand.DeleteRuleFile"/>.</summary>
    public string? FileName { get; set; }
    public string? FileText { get; set; }

    /// <summary>The <c>Revision</c> the change is based on. When the file differs from it by now, nothing is saved.</summary>
    public string? Revision { get; set; }
}

public sealed class ControlResponse
{
    /// <summary>Why the request failed, or null.</summary>
    public ServiceMessage? Error { get; set; }

    /// <summary>What was done, for commands that change something.</summary>
    public ServiceMessage? Message { get; set; }

    public ServiceStatus? Status { get; set; }
    public BanList? Bans { get; set; }
    public SettingsView? Settings { get; set; }
    public RulesView? Rules { get; set; }
    public RuleImpact? Impact { get; set; }
}

public sealed record ServiceStatus
{
    public required string Version { get; init; }
    public required DateTime StartedUtc { get; init; }

    /// <summary>What needs attention. Empty when all is well.</summary>
    public required IReadOnlyList<ServiceMessage> Problems { get; init; }

    public required DateTime? PausedSinceUtc { get; init; }
    public required ServiceMessage? PauseReason { get; init; }

    /// <summary>Off, KeepExploits or Full.</summary>
    public required string Brake { get; init; }

    public required IReadOnlyList<SiteStatus> Sites { get; init; }

    /// <summary>The Windows event logs that active rules read.</summary>
    public required IReadOnlyList<EventSourceStatus> EventSources { get; init; }

    /// <summary>Requests read since the service started.</summary>
    public required long Requests { get; init; }

    public required IReadOnlyList<string> EnforcedRules { get; init; }
    public required int ObservedRules { get; init; }
    public required long ActiveBans { get; init; }
    public required long BansToday { get; init; }
    public required long ObservedToday { get; init; }
    public required int WaitingBans { get; init; }
    public required IReadOnlyList<ProtectedName> ProtectedNames { get; init; }
    public required IReadOnlyList<SkippedBan> Skipped { get; init; }
}

/// <param name="Bindings">For the app only. The command line leaves them out, because its output gets passed on.</param>
public sealed record SiteStatus(string Site, string Path, DateTime? LastRequestUtc, IReadOnlyList<SiteBinding> Bindings);

/// <param name="Source">What rules write as "source": rdp.</param>
/// <param name="Events">Failed sign-ins read since the service started.</param>
/// <param name="NoAddress">How many of them don't say from where. They count for nobody.</param>
/// <param name="Error">Why the log can't be read, or null.</param>
public sealed record EventSourceStatus(string Source, string Log, EventLogState State, DateTime? LastEventUtc, long Events, long NoAddress, string? Error);

/// <summary>A DNS name on the never-ban list and whom it protects now.</summary>
public sealed record ProtectedName(string Name, IReadOnlyList<string> Addresses);

/// <param name="Enforced">False: only an observing rule's trigger, nothing was blocked.</param>
public sealed record BanEntry(string Ip, bool Enforced, string Rule, string Group, DateTime FromUtc, DateTime UntilUtc, string Site, string Evidence, DateTime? EndedUtc);

/// <summary>A trigger that a safeguard stopped, in the last 24 hours.</summary>
public sealed record SkippedBan(string Ip, string Rule, Skip Reason, DateTime LastUtc, long Count);

/// <summary>What can be changed over the pipe.</summary>
public sealed class EditableSettings
{
    public List<string> NeverBan { get; set; } = [];
    public List<string> Enforce { get; set; } = [];
    public BrakeSettings Brake { get; set; } = new();
    public bool OtherFirewall { get; set; }
    public int EvidenceDays { get; set; } = 90;
}

/// <param name="Settings">As they are in the file.</param>
/// <param name="Revision">Send it back with a change.</param>
/// <param name="Problems">What is wrong with the file. With <paramref name="CanSave"/> false it has to be corrected by hand first.</param>
/// <param name="AlwaysProtected">The server's own addresses, its gateways and DNS servers.</param>
public sealed record SettingsView(EditableSettings Settings, string Revision, bool CanSave, IReadOnlyList<ServiceMessage> Problems,
    IReadOnlyList<string> LogFolders, IReadOnlyList<string> AlwaysProtected, string Path);

public enum RuleOrigin
{
    BuiltIn,

    /// <summary>From a file in the rules folder.</summary>
    Own,

    /// <summary>From a file in the rules folder, in place of a built-in rule with the same id.</summary>
    Replaced,
}

/// <param name="File">The file it comes from, or null for a built-in rule.</param>
/// <param name="Source">The log it reads: iis, or a source of the Windows Event Log.</param>
/// <param name="Enabled">False: switched off in its file.</param>
/// <param name="EnforcedByFile">It bans because its own file says "mode": "enforce", whatever settings.json says.</param>
/// <param name="FirstBanSeconds">Length of an IP's first ban.</param>
public sealed record RuleView(string Id, string Group, string Description, RuleOrigin Origin, string? File, bool Enabled, bool Enforced, bool EnforcedByFile,
    int Count, long WindowSeconds, string? Distinct, double? Ratio, long FirstBanSeconds, IReadOnlyList<string> Sites, string Source);

public sealed record RuleFileView(string Name, string Text, string Revision);

/// <param name="Problems">What is wrong with the files. With <paramref name="Refused"/> the rules are the last good ones.</param>
public sealed record RulesView(IReadOnlyList<RuleView> Rules, IReadOnlyList<RuleFileView> Files, bool Refused, IReadOnlyList<ServiceMessage> Problems);

/// <summary>What a rule did while it only observed: whom it would have banned.</summary>
/// <param name="CompleteSinceUtc">Before this, triggers for IPs that another rule had already observed weren't recorded.</param>
/// <param name="Ips">How many IPs; <paramref name="Entries"/> may list fewer.</param>
/// <param name="ProtectedIps">How many of them a safeguard protects now.</param>
/// <param name="SharedIps">How many of those that aren't protected many people seem to share.</param>
/// <param name="SharedSinceUtc">Since when the service recognises such addresses. Null: it can't yet, because no IIS log held the browser.</param>
/// <param name="SharedCountsSinceUtc">Since when it counts visitors. For a day after that an address can lack its mark, because what was counted before is lost.</param>
public sealed record RuleImpact(string Rule, DateTime CompleteSinceUtc, long Ips, long ProtectedIps, IReadOnlyList<ImpactEntry> Entries, long SharedIps = 0, DateTime? SharedSinceUtc = null, DateTime? SharedCountsSinceUtc = null);

/// <param name="Count">How often it reached the rule's limit.</param>
/// <param name="Protected">On the never-ban list now, or one of the server's own addresses.</param>
/// <param name="Shared">Many people seem to share it. Only a hint: it changes no ban.</param>
public sealed record ImpactEntry(string Ip, DateTime FirstUtc, DateTime LastUtc, long Count, string Site, string Evidence, bool Protected, bool Shared = false);

/// <param name="Total">How many there are; <paramref name="Bans"/> may list fewer.</param>
public sealed record BanList(long Total, IReadOnlyList<BanEntry> Bans)
{
    /// <summary>A copy without IPs and identifying parts of paths, for sharing.</summary>
    public BanList Masked()
    {
        var masker = new IpMasker();
        return this with
        {
            Bans = [.. Bans.Select(b => b with { Ip = IpKey.TryParse(b.Ip, out var ip) ? masker.Mask(ip) : "?", Evidence = Evidence.Scrub(b.Evidence) })],
        };
    }

    public string ToJson() => JsonSerializer.Serialize(this, ControlJsonContext.Default.BanList);
}

/// <summary>One request and one response per connection, each as a length (4 bytes, little endian) and UTF-8 JSON.</summary>
public static class ControlProtocol
{
    public const int Version = 7;
    public const string PipeName = "LogBouncer";
    public const int MaxRequest = 1024 * 1024;
    public const int MaxResponse = 32 * 1024 * 1024;

    public static Task WriteAsync(Stream stream, ControlRequest request, CancellationToken cancellationToken) =>
        WriteAsync(stream, JsonSerializer.SerializeToUtf8Bytes(request, ControlJsonContext.Default.ControlRequest), cancellationToken);

    public static Task WriteAsync(Stream stream, ControlResponse response, CancellationToken cancellationToken) =>
        WriteAsync(stream, JsonSerializer.SerializeToUtf8Bytes(response, ControlJsonContext.Default.ControlResponse), cancellationToken);

    public static async Task<ControlRequest> ReadRequestAsync(Stream stream, CancellationToken cancellationToken) =>
        Parse(await ReadAsync(stream, MaxRequest, cancellationToken).ConfigureAwait(false), ControlJsonContext.Default.ControlRequest);

    public static async Task<ControlResponse> ReadResponseAsync(Stream stream, CancellationToken cancellationToken) =>
        Parse(await ReadAsync(stream, MaxResponse, cancellationToken).ConfigureAwait(false), ControlJsonContext.Default.ControlResponse);

    private static async Task WriteAsync(Stream stream, byte[] json, CancellationToken cancellationToken)
    {
        var message = new byte[json.Length + 4];
        BinaryPrimitives.WriteInt32LittleEndian(message, json.Length);
        json.CopyTo(message, 4);
        await stream.WriteAsync(message, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<byte[]> ReadAsync(Stream stream, int max, CancellationToken cancellationToken)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > max) throw new InvalidDataException("The message has an impossible length.");
        var json = new byte[length];
        await stream.ReadExactlyAsync(json, cancellationToken).ConfigureAwait(false);
        return json;
    }

    private static T Parse<T>(byte[] json, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> type)
    {
        try
        {
            return JsonSerializer.Deserialize(json, type) ?? throw new InvalidDataException("The message is empty.");
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("The message can't be read.", ex);
        }
    }
}

// Empty fields are written too: reading insists on every "required" property.
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true, UseStringEnumConverter = true)]
[JsonSerializable(typeof(ControlRequest))]
[JsonSerializable(typeof(ControlResponse))]
internal sealed partial class ControlJsonContext : JsonSerializerContext;
