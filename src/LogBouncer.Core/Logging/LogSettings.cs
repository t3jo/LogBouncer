using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;

namespace LogBouncer.Core.Logging;

/// <summary>
/// Settings > General's Logging card: stored as <c>AppSettings.Logging</c>. Properties use <c>set</c>, not
/// <c>init</c>: a key missing from an older settings file then keeps the default below instead of reading as 0.
/// </summary>
public sealed class LogSettings
{
    public const int DefaultRetentionDays = 14;
    public const int MinRetentionDays = 1;
    public const int MaxRetentionDays = 365;

    /// <summary>The levels Settings offers (Critical is always written while the log is on).</summary>
    public static IReadOnlyList<LogLevel> Offered { get; } = [LogLevel.Error, LogLevel.Warning, LogLevel.Information, LogLevel.Debug, LogLevel.Trace];

    /// <summary>"Write a log". Off stops every line except the crash handlers'.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>The level of every module left at "Use default".</summary>
    public LogLevel Default { get; set; } = LogLevel.Information;

    /// <summary>A level per module, by the module's enum name; a module not listed uses <see cref="Default"/>. Stored by
    /// name so a module added later reads as "Use default"; a name LogBouncer no longer knows is kept and ignored.</summary>
    public Dictionary<string, LogLevel> Modules
    {
        get => field ??= new(StringComparer.OrdinalIgnoreCase);
        set => field = value is null ? new(StringComparer.OrdinalIgnoreCase) : new(value, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>"Keep logs for N days": older files are deleted at startup.</summary>
    public int RetentionDays { get; set; } = DefaultRetentionDays;

    /// <summary>The level written for <paramref name="module"/> (its own, else the default); offered levels only.</summary>
    public LogLevel Effective(LogModule module) =>
        Modules.TryGetValue(module.ToString(), out var own) && IsOffered(own) ? own : IsOffered(Default) ? Default : LogLevel.Information;

    /// <summary>The module's own level, or null for "Use default".</summary>
    public LogLevel? Own(LogModule module) => Modules.TryGetValue(module.ToString(), out var own) && IsOffered(own) ? own : null;

    /// <summary>Whether the default or any shown module is at Debug or Trace (the card's caution).</summary>
    [JsonIgnore]
    public bool HasVerbose => IsVerbose(Default) || LogModules.Shown.Any(m => Own(m) is { } l && IsVerbose(l));

    /// <summary>The days kept, within 1 to 365.</summary>
    [JsonIgnore]
    public int EffectiveRetentionDays => Math.Clamp(RetentionDays, MinRetentionDays, MaxRetentionDays);

    /// <summary>Decision 4, applied at each start: Debug and Trace go back to "Use default", a Debug or Trace default to
    /// Information, so a forgotten Trace never keeps filling the disk. Returns a copy; this one is unchanged.</summary>
    public LogSettings WithoutVerbose()
    {
        var copy = Clone();
        if (IsVerbose(copy.Default)) copy.Default = LogLevel.Information;
        foreach (var key in copy.Modules.Where(p => IsVerbose(p.Value)).Select(p => p.Key).ToList())
            copy.Modules.Remove(key);
        return copy;
    }

    public LogSettings Clone() => new()
    {
        Enabled = Enabled,
        Default = Default,
        Modules = new(Modules, StringComparer.OrdinalIgnoreCase),
        RetentionDays = RetentionDays,
    };

    /// <summary>Same values (the card's and the start's "did anything change").</summary>
    public bool SameAs(LogSettings other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return Enabled == other.Enabled && Default == other.Default && RetentionDays == other.RetentionDays
            && Modules.Count == other.Modules.Count
            && Modules.All(p => other.Modules.TryGetValue(p.Key, out var l) && l == p.Value);
    }

    public static bool IsOffered(LogLevel level) => level is >= LogLevel.Trace and <= LogLevel.Error;

    public static bool IsVerbose(LogLevel level) => level is LogLevel.Debug or LogLevel.Trace;
}
