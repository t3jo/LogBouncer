using LogBouncer.Core.Blocking;
using LogBouncer.Core.Control;

namespace LogBouncer.Service;

/// <summary>How the program was started. Only a run in a console can use another folder, rule prefix or pipe.</summary>
internal sealed record ServiceOptions
{
    public const string ServiceName = "LogBouncer";

    public const string Usage = """
        The service of LogBouncer. Install it with Install.ps1; "logbouncer status" shows how it is doing.

        LogBouncer.Service --prepare         Make the data folder, for administrators only, and exit
        LogBouncer.Service --console         Run in this window instead of as a service
          --data <folder>                       Another data folder
          --prefix <text>                       Another name for the firewall rules
          --pipe <name>                         Another pipe name
        """;

    public bool Prepare { get; init; }
    public bool Console { get; init; }
    public string DataFolder { get; init; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LogBouncer");
    public string RulePrefix { get; init; } = FirewallBans.DefaultPrefix;
    public string PipeName { get; init; } = ControlProtocol.PipeName;

    /// <summary>Null when the arguments are wrong.</summary>
    public static ServiceOptions? Parse(string[] args)
    {
        var options = new ServiceOptions();
        for (var i = 0; i < args.Length; i++)
        {
            string? Value() => i + 1 < args.Length && args[i + 1].Length > 0 ? args[++i] : null;
            switch (args[i])
            {
                case "--prepare": options = options with { Prepare = true }; break;
                case "--console": options = options with { Console = true }; break;
                case "--data" when Value() is { } folder: options = options with { DataFolder = Path.GetFullPath(folder) }; break;
                case "--prefix" when Value() is { } prefix: options = options with { RulePrefix = prefix }; break;
                case "--pipe" when Value() is { } pipe: options = options with { PipeName = pipe }; break;
                default: return null;
            }
        }
        var changed = options with { Prepare = false, Console = false } != new ServiceOptions();
        return changed && !options.Console ? null : options;
    }
}
