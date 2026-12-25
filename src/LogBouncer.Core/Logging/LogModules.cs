namespace LogBouncer.Core.Logging;

/// <summary>
/// The parts of the app that have a log level of their own. <see cref="Framework"/>
/// (.NET's own HttpClient and Hosting lines) stays at Warning and stays last: levels are stored by name, so an older settings
/// file reads a new module as "Use default".
/// </summary>
public enum LogModule
{
    App,
    Logs,
    Bans,
    Settings,
    Framework,
}

/// <summary>
/// The modules' names and the category table. A logger's category is its class's full name (<c>ILogger&lt;T&gt;</c>). A
/// listed class wins, then the longest matching namespace prefix, then <see cref="LogModule.App"/>.
/// </summary>
public static class LogModules
{
    /// <summary>Every module, <see cref="LogModule.Framework"/> included.</summary>
    public static int Count { get; } = Enum.GetValues<LogModule>().Length;

    /// <summary>The modules Settings shows, in its order.</summary>
    public static IReadOnlyList<LogModule> Shown { get; } = [.. Enum.GetValues<LogModule>().Where(m => m != LogModule.Framework)];

    /// <summary>The name Settings shows.</summary>
    public static string Name(LogModule module) => module switch
    {
        LogModule.App => "Service and startup",
        LogModule.Logs => "Reading IIS logs",
        LogModule.Bans => "Bans and firewall",
        LogModule.Settings => "Settings",
        _ => module.ToString(),
    };

    /// <summary>The short tag a log line carries.</summary>
    public static string Tag(LogModule module) => module.ToString();

    private static readonly (string Prefix, LogModule Module)[] Prefixes =
    [
        ("LogBouncer.Core.Following.", LogModule.Logs),
        ("LogBouncer.Core.Detection.", LogModule.Bans),
        ("LogBouncer.Core.Blocking.", LogModule.Bans),
        ("LogBouncer.Core.Control.", LogModule.Settings),
        ("System.", LogModule.Framework),
        ("Microsoft.", LogModule.Framework),
    ];

    private static readonly Dictionary<string, LogModule> Classes = new(StringComparer.Ordinal)
    {
        [LogCategories.App] = LogModule.App,
        [LogCategories.Crash] = LogModule.App,
    };

    public static LogModule Of(string category)
    {
        ArgumentNullException.ThrowIfNull(category);
        if (Classes.TryGetValue(category, out var listed)) return listed;
        LogModule? best = null;
        int bestLength = 0;
        foreach (var (prefix, module) in Prefixes)
            if (prefix.Length > bestLength && category.StartsWith(prefix, StringComparison.Ordinal))
            {
                best = module;
                bestLength = prefix.Length;
            }
        return best ?? LogModule.App;
    }
}

public static class LogCategories
{
    /// <summary>The crash handlers' category: written from Error up even while the log is off.</summary>
    public const string Crash = "LogBouncer.Crash";

    /// <summary>The service's own startup lines.</summary>
    public const string App = "LogBouncer.Service";
}
