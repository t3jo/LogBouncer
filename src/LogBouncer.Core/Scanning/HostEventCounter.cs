using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;

namespace LogBouncer.Core.Scanning;

/// <summary>What is counted about the server itself.</summary>
public enum HostCount
{
    InstalledBySystem, InstalledByOthers, InstallFailed,
    ServiceInUsualFolder, ServiceOfDefender, ServiceElsewhere, LogCleared,
    SecurityLogCleared, AddedToAdministrators, AddedToRemoteUsers,
    MalwareFound, MalwareActedOn, ProtectionOff, ExclusionAdded,
    ViewStateWrongKey, ViewStateRightKey, ViewStateOther,
    RdpConnection, RdpFailure,
    Ntlm4022, Ntlm4023,
}

/// <param name="Error">Why it couldn't be read, or null. The numbers are incomplete then.</param>
/// <param name="OldestUtc">How far back the log goes.</param>
/// <param name="Counts">All that this log can say, also what is 0. Empty when the log wasn't read.</param>
public sealed record HostEventReport(string Log, EventLogState State, string? Error, DateTime? OldestUtc, IReadOnlyList<(HostCount What, long Count)> Counts);

/// <summary>
/// Counts entries about the server itself, such as installations and new administrators, for <c>logbouncer events</c>. It shows
/// how many alarms to expect. Only numbers: no product, file, account or address, so it can be shared.
/// </summary>
/// <param name="usualFolders">Where the files of services normally are: Windows and Program Files.</param>
public sealed class HostEventCounter(IEventLogs logs, IReadOnlyList<string>? usualFolders = null)
{
    private const string System = "S-1-5-18", Administrators = "S-1-5-32-544", RemoteDesktopUsers = "S-1-5-32-555", RemoteManagementUsers = "S-1-5-32-580";

    private sealed record Source(string Log, int[] Ids, HostCount[] Counts, Func<RawEvent, HostCount?> Read);

    private readonly string[] _folders = [.. (usualFolders ?? [.. new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
        .Select(Environment.GetFolderPath)]).Where(f => f.Length > 0).Select(f => f.TrimEnd('\\') + "\\")];

    private Source[] Sources =>
    [
        new("Application", [1033, 1316], [HostCount.InstalledBySystem, HostCount.InstalledByOthers, HostCount.InstallFailed, HostCount.ViewStateWrongKey, HostCount.ViewStateRightKey, HostCount.ViewStateOther],
            e => e.Id == 1033 ? Installed(e) : ViewState(e)),
        new("System", [104, 7045], [HostCount.ServiceInUsualFolder, HostCount.ServiceOfDefender, HostCount.ServiceElsewhere, HostCount.LogCleared],
            e => e.Id == 7045 ? Service(e) : e.Provider == "Microsoft-Windows-Eventlog" ? HostCount.LogCleared : null),
        new("Security", [1102, 4732], [HostCount.AddedToAdministrators, HostCount.AddedToRemoteUsers, HostCount.SecurityLogCleared],
            e => e.Id == 1102 ? HostCount.SecurityLogCleared : e.Get("TargetSid") switch
            {
                Administrators => HostCount.AddedToAdministrators,
                RemoteDesktopUsers or RemoteManagementUsers => HostCount.AddedToRemoteUsers,
                _ => null,
            }),
        new("Microsoft-Windows-Windows Defender/Operational", [1116, 1117, 5001, 5007], [HostCount.MalwareFound, HostCount.MalwareActedOn, HostCount.ProtectionOff, HostCount.ExclusionAdded],
            e => e.Id switch
            {
                1116 => HostCount.MalwareFound,
                1117 => HostCount.MalwareActedOn,
                5001 => HostCount.ProtectionOff,
                // Written for every changed setting.
                _ => e.Get("New Value")?.Contains(@"\Exclusions\", StringComparison.OrdinalIgnoreCase) == true ? HostCount.ExclusionAdded : null,
            }),
        // 131 is written for good connections too, so it is no failure.
        new("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", [131, 140], [HostCount.RdpConnection, HostCount.RdpFailure], e => e.Id == 131 ? HostCount.RdpConnection : HostCount.RdpFailure),
        new("Microsoft-Windows-NTLM/Operational", [4022, 4023], [HostCount.Ntlm4022, HostCount.Ntlm4023], e => e.Id == 4022 ? HostCount.Ntlm4022 : HostCount.Ntlm4023),
    ];

    public IReadOnlyList<HostEventReport> Count(DateTime? sinceUtc, CancellationToken cancellationToken = default) => [.. Sources.Select(s => Count(s, sinceUtc, cancellationToken))];

    private HostEventReport Count(Source source, DateTime? sinceUtc, CancellationToken cancellationToken)
    {
        var counts = source.Counts.ToDictionary(c => c, _ => 0L);
        var state = EventLogState.Ready;
        DateTime? oldest = null;
        try
        {
            var info = logs.Look(source.Log);
            state = info.State;
            if (state != EventLogState.Ready) return new HostEventReport(source.Log, state, null, null, []);
            if (info.Newest >= info.Oldest)
            {
                oldest = logs.TimeOf(source.Log, info.Oldest);
                foreach (var e in logs.Read(source.Log, source.Ids, 0, sinceUtc))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (e.TimeUtc >= (sinceUtc ?? DateTime.MinValue) && source.Ids.Contains(e.Id) && source.Read(e) is { } what) counts[what]++;
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new HostEventReport(source.Log, state, ex.Message, oldest, []); // no numbers that nobody can trust
        }
        return new HostEventReport(source.Log, state, null, oldest, [.. source.Counts.Select(c => (c, counts[c]))]);
    }

    /// <summary>Product, version, language, status, manufacturer. Who installed it is only in the entry's header.</summary>
    private static HostCount? Installed(RawEvent e)
    {
        if (e.Provider != "MsiInstaller" || e.Values.Count < 5) return null;
        // 1641 and 3010: installed, but Windows has to restart.
        if (e.Values[3].Value is not ("0" or "1641" or "3010")) return HostCount.InstallFailed;
        return e.UserSid == System ? HostCount.InstalledBySystem : HostCount.InstalledByOthers;
    }

    /// <summary>An audit entry of ASP.NET: the first value is its code, the eighth the detail. 4009 is a ViewState that was refused.</summary>
    private static HostCount? ViewState(RawEvent e)
    {
        if (!e.Provider.StartsWith("ASP.NET", StringComparison.Ordinal) || e.Values.Count < 8 || e.Values[0].Value != "4009") return null;
        return e.Values[7].Value switch { "50203" => HostCount.ViewStateWrongKey, "50204" => HostCount.ViewStateRightKey, _ => HostCount.ViewStateOther };
    }

    private HostCount? Service(RawEvent e)
    {
        if (e.Provider != "Service Control Manager" || e.Get("ImagePath") is not { } image) return null;
        var path = FullPath(image);
        if (path.Contains(@"\..\", StringComparison.Ordinal)) return HostCount.ServiceElsewhere;
        if (_folders.Any(f => path.StartsWith(f, StringComparison.OrdinalIgnoreCase))) return HostCount.ServiceInUsualFolder;
        return path.Contains(@":\ProgramData\Microsoft\Windows Defender\", StringComparison.OrdinalIgnoreCase) ? HostCount.ServiceOfDefender : HostCount.ServiceElsewhere;
    }

    /// <summary>Drivers have relative paths, or begin with the names that Windows uses inside. What stands behind the file doesn't matter here.</summary>
    private string FullPath(string image)
    {
        var path = image.Trim().TrimStart('"').Replace('/', '\\');
        if (path.StartsWith(@"\??\", StringComparison.Ordinal)) path = path[4..];
        foreach (var (name, folder) in new[] { (@"\SystemRoot\", 0), (@"%SystemRoot%\", 0), (@"%windir%\", 0), (@"%ProgramFiles%\", 1), (@"%ProgramFiles(x86)%\", 2) })
            if (path.StartsWith(name, StringComparison.OrdinalIgnoreCase) && folder < _folders.Length) return _folders[folder] + path[name.Length..];
        return path.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) && _folders.Length > 0 ? _folders[0] + path : path;
    }
}
