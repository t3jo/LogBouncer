using Microsoft.Extensions.Logging;

namespace LogBouncer.Core.Logging;

/// <summary>
/// The minimum level per module as one immutable array, indexed by <see cref="LogModule"/> with one more slot for the
/// crash category. The provider reads it with one volatile read per check and replaces it whole on Apply,
/// so a level check takes no lock and never sees half an update.
/// </summary>
public static class LogLevels
{
    /// <summary>The crash handlers' slot, after the modules.</summary>
    public static int CrashSlot => LogModules.Count;

    /// <summary>The Framework module's fixed level: .NET's HttpClient lines quote full
    /// URLs, which can carry a query or a job name, so they stay at Warning whatever the other levels are.</summary>
    public const LogLevel FrameworkLevel = LogLevel.Warning;

    /// <summary>The crash slot's level: Error, also while the log is off.</summary>
    public const LogLevel CrashLevel = LogLevel.Error;

    public static LogLevel[] From(LogSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var levels = new LogLevel[LogModules.Count + 1];
        foreach (var module in Enum.GetValues<LogModule>())
            levels[(int)module] = !settings.Enabled ? LogLevel.None
                : module == LogModule.Framework ? FrameworkLevel
                : settings.Effective(module);
        levels[CrashSlot] = CrashLevel;
        return levels;
    }
}
