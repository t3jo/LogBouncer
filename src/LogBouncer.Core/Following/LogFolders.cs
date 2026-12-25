using LogBouncer.Core.Control;
using LogBouncer.Core.Watching;

namespace LogBouncer.Core.Following;

/// <summary>Finds the sites in folders given in settings.json.</summary>
public static class LogFolders
{
    /// <summary>A folder is one site's folder (W3SVC1), or holds several of those, such as C:\inetpub\logs\LogFiles.</summary>
    public static SiteList Expand(IReadOnlyList<string> folders)
    {
        var result = new List<LogFolder>();
        var warnings = new List<ServiceMessage>();
        foreach (var folder in folders)
        {
            var path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
            if (!Directory.Exists(path))
            {
                warnings.Add(ServiceMessage.Of("Problem_LogFolderMissing", path));
                continue;
            }
            var sites = Directory.GetDirectories(path, "W3SVC*").Order(StringComparer.OrdinalIgnoreCase).ToArray();
            foreach (var site in sites.Length > 0 ? sites : [path]) result.Add(new LogFolder(Path.GetFileName(site), site));
        }
        return new SiteList(result, warnings);
    }
}
