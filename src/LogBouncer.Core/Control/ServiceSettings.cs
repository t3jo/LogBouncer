using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using LogBouncer.Core.Net;

namespace LogBouncer.Core.Control;

/// <summary>settings.json as it is written.</summary>
public sealed class SettingsFile
{
    /// <summary>Addresses, CIDR ranges and DNS names that are never banned.</summary>
    public List<string>? NeverBan { get; set; }

    /// <summary>Ids of the rules that ban. All others only observe.</summary>
    public List<string>? Enforce { get; set; }

    /// <summary>Read these folders instead of the ones in the IIS configuration.</summary>
    public List<string>? LogFolders { get; set; }

    public BrakeSettings? Brake { get; set; }

    /// <summary>Another security product applies the rules of Windows Firewall, which may itself be off.</summary>
    public bool OtherFirewall { get; set; }

    /// <summary>How long evidence is kept.</summary>
    public int EvidenceDays { get; set; } = 90;
}

/// <summary>Too many new bans in a short time more likely mean a bad rule than an attack.</summary>
public sealed class BrakeSettings
{
    /// <summary>This many bans within <see cref="Minutes"/> stop new bans, except from exploit and injection rules.</summary>
    public int Bans { get; set; } = 50;

    /// <summary>This many stop those rules too.</summary>
    public int ExploitBans { get; set; } = 500;

    public int Minutes { get; set; } = 10;
}

/// <summary>Checked settings.</summary>
public sealed record ServiceSettings
{
    /// <summary>The built-in ranges are included.</summary>
    public IReadOnlyList<IPNetwork> NeverBan { get; init; } = NeverBanList.Defaults;

    /// <summary>Whoever these DNS names point to is never banned either.</summary>
    public IReadOnlyList<string> NeverBanNames { get; init; } = [];

    public IReadOnlySet<string> Enforce { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public IReadOnlyList<string> LogFolders { get; init; } = [];
    public BrakeSettings Brake { get; init; } = new();
    public bool OtherFirewall { get; init; }
    public int EvidenceDays { get; init; } = 90;

    /// <summary>Null when the text has errors, which are added to <paramref name="problems"/>.</summary>
    public static ServiceSettings? Parse(string json, List<ServiceMessage> problems)
    {
        return ReadFile(json, problems) is { } file ? Check(file, problems) : null;
    }

    internal static SettingsFile? ReadFile(string json, List<ServiceMessage> problems)
    {
        SettingsFile? file;
        try
        {
            file = JsonSerializer.Deserialize(json, SettingsJsonContext.Default.SettingsFile);
        }
        catch (JsonException ex)
        {
            problems.Add(ex.LineNumber is { } line ? ServiceMessage.Of("Settings_JsonLine", $"{line + 1}", ex.Message) : ServiceMessage.Of("Settings_Json", ex.Message));
            return null;
        }
        if (file is null)
        {
            problems.Add(ServiceMessage.Of("Settings_Empty"));
        }
        return file;
    }

    private static ServiceSettings? Check(SettingsFile file, List<ServiceMessage> problems)
    {
        var before = problems.Count;
        var neverBan = NeverBanList.Defaults.ToList();
        var names = new List<string>();
        foreach (var text in file.NeverBan ?? [])
        {
            if (text is not null && NeverBanList.TryParse(text.Trim(), out var network)) neverBan.Add(network.Value);
            else if (text is not null && NeverBanList.IsDnsName(text.Trim())) names.Add(text.Trim());
            else problems.Add(ServiceMessage.Of("Settings_NeverBan", text ?? ""));
        }
        var brake = file.Brake ?? new BrakeSettings();
        if (brake.Bans is < 1 or > 100_000 || brake.ExploitBans < brake.Bans || brake.ExploitBans > 100_000)
            problems.Add(ServiceMessage.Of("Settings_BrakeBans"));
        if (brake.Minutes is < 1 or > 1440) problems.Add(ServiceMessage.Of("Settings_BrakeMinutes"));
        if (file.EvidenceDays is < 1 or > 3650) problems.Add(ServiceMessage.Of("Settings_EvidenceDays"));
        foreach (var folder in file.LogFolders ?? [])
            if (folder is null || !Path.IsPathFullyQualified(folder)) problems.Add(ServiceMessage.Of("Settings_LogFolder", folder ?? ""));
        if ((file.Enforce ?? []).Any(string.IsNullOrWhiteSpace)) problems.Add(ServiceMessage.Of("Settings_EnforceEmpty"));
        if (problems.Count > before) return null;

        return new ServiceSettings
        {
            NeverBan = neverBan,
            NeverBanNames = [.. names.Distinct(StringComparer.OrdinalIgnoreCase)],
            Enforce = (file.Enforce ?? []).Select(id => id.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase),
            LogFolders = file.LogFolders ?? [],
            Brake = brake,
            OtherFirewall = file.OtherFirewall,
            EvidenceDays = file.EvidenceDays,
        };
    }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    ReadCommentHandling = JsonCommentHandling.Skip,
    AllowTrailingCommas = true,
    WriteIndented = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(SettingsFile))]
[JsonSerializable(typeof(Dictionary<string, string>))]
internal sealed partial class SettingsJsonContext : JsonSerializerContext;
