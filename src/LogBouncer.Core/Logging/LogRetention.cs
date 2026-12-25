using System.Globalization;

namespace LogBouncer.Core.Logging;

/// <summary>
/// Which log files go: files dated more than N days before today, then the oldest until the folder
/// is under its cap. Today's files (every <c>-N</c> part) are never listed, and only <c>prefix-yyyyMMdd[-N].log</c> files
/// are ever looked at. Pruned at startup in the background, and by Tools > Storage cleanup's log row.
/// </summary>
public static class LogRetention
{
    /// <summary>The whole log folder's cap.</summary>
    public const long DefaultCapBytes = 500L * 1024 * 1024;

    /// <summary><c>app-20261213.log</c> for the first part, <c>app-20261213-2.log</c> after it.</summary>
    public static string FileName(string prefix, DateOnly day, int part) =>
        prefix + day.ToString("yyyyMMdd", CultureInfo.InvariantCulture) + (part > 1 ? "-" + part.ToString(CultureInfo.InvariantCulture) : "") + ".log";

    /// <summary>Reads a log file's day and part from its name (part 1 when it has no <c>-N</c>).</summary>
    public static bool TryParse(string fileName, string prefix, out DateOnly day, out int part)
    {
        day = default;
        part = 0;
        if (!fileName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || !fileName.EndsWith(".log", StringComparison.OrdinalIgnoreCase))
            return false;
        var middle = fileName.AsSpan(prefix.Length, fileName.Length - prefix.Length - 4);
        if (middle.Length < 8 || !DateOnly.TryParseExact(middle[..8], "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out day))
            return false;
        var rest = middle[8..];
        if (rest.Length == 0)
        {
            part = 1;
            return true;
        }
        if (rest.Length < 2 || rest[0] != '-' || rest[1..].ContainsAnyExceptInRange('0', '9')) return false;
        return int.TryParse(rest[1..], NumberStyles.None, CultureInfo.InvariantCulture, out part) && part >= 2;
    }

    /// <summary>The files to delete, oldest first: dated before <paramref name="today"/> minus <paramref name="days"/>, then
    /// the oldest others until the folder's log files total at most <paramref name="capBytes"/>.</summary>
    public static IReadOnlyList<string> Plan(string folder, string prefix, DateOnly today, int days, long capBytes = DefaultCapBytes)
    {
        ArgumentException.ThrowIfNullOrEmpty(folder);
        if (!Directory.Exists(folder)) return [];
        var cutoff = today.AddDays(-Math.Max(0, days));
        var files = new List<(string Path, DateOnly Day, int Part, long Size)>();
        foreach (var path in Directory.EnumerateFiles(folder, prefix + "*.log"))
        {
            if (!TryParse(Path.GetFileName(path), prefix, out var day, out var part)) continue;
            long size;
            try
            {
                size = new FileInfo(path).Length;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                size = 0;
            }
            files.Add((path, day, part, size));
        }
        files.Sort((a, b) => a.Day != b.Day ? a.Day.CompareTo(b.Day) : a.Part.CompareTo(b.Part));
        var plan = new List<string>();
        long total = files.Sum(f => f.Size);
        foreach (var f in files)
        {
            if (f.Day >= today) break; // today's (and a clock set back's) files stay
            if (f.Day < cutoff || total > capBytes)
            {
                plan.Add(f.Path);
                total -= f.Size;
            }
        }
        return plan;
    }

    /// <summary>Deletes what <see cref="Plan"/> lists; a file in use is left. Returns how many went and how many stayed.</summary>
    public static (int Deleted, int Failed) Prune(string folder, string prefix, DateOnly today, int days, long capBytes = DefaultCapBytes)
    {
        int deleted = 0, failed = 0;
        IReadOnlyList<string> plan;
        try
        {
            plan = Plan(folder, prefix, today, days, capBytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (0, 0);
        }
        foreach (var path in plan)
        {
            try
            {
                File.Delete(path);
                deleted++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failed++;
            }
        }
        return (deleted, failed);
    }
}
