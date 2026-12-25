using LogBouncer.Core.Logs;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Scanning;

/// <summary>
/// Reads the requests of many log files together in time order, because one address can spread its requests over several sites,
/// whose logs are separate files. Files are only read.
/// </summary>
/// <param name="iisRules">Files that lack a column these rules read get a warning.</param>
internal sealed class MergedLogs(IReadOnlyList<Rule> iisRules, DateTime? sinceUtc)
{
    private readonly HashSet<string> _columnWarnings = [];

    /// <summary>They can hold names of files and sites.</summary>
    public List<string> Warnings { get; } = [];

    /// <summary>Files with at least one request in the time asked for.</summary>
    public int Files { get; private set; }

    /// <summary>Files that couldn't be read, or not to their end.</summary>
    public int Failed { get; private set; }

    public int ColumnWarnings => _columnWarnings.Count;
    public long Malformed { get; private set; }
    public long TooLong { get; private set; }

    public IEnumerable<IisLogEvent> Read(IReadOnlyList<string> paths, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        var queue = new PriorityQueue<LogFileCursor, DateTime>();
        foreach (var file in FilesOf(paths, sinceUtc))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var cursor = new LogFileCursor(file);
            if (Advance(cursor)) { queue.Enqueue(cursor, cursor.Current!.TimeUtc); Files++; }
            cursor.Pause();
        }

        var done = 0;
        var requests = 0L;
        while (queue.TryPeek(out var cursor, out _))
        {
            yield return cursor.Current!;
            if (++requests % 50_000 == 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                progress?.Report(new ScanProgress(done, Files, requests));
            }
            if (Advance(cursor)) queue.DequeueEnqueue(cursor, cursor.Current!.TimeUtc);
            else
            {
                queue.Dequeue();
                cursor.Dispose();
                done++;
            }
        }
    }

    /// <summary>The files themselves, and every .log file below the folders. Leaves out those that can't hold a request since then.</summary>
    internal static IEnumerable<string> FilesOf(IEnumerable<string> paths, DateTime? sinceUtc) => paths
        .SelectMany(path => Directory.Exists(path) ? Directory.GetFiles(path, "*.log", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }) : [path])
        .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)
        // The file can't hold newer requests than its last write. A day of margin covers copies with an odd clock.
        .Where(file => sinceUtc is not { } since || File.GetLastWriteTimeUtc(file) >= since.AddDays(-1));

    private bool Advance(LogFileCursor cursor)
    {
        var columnsBefore = cursor.Columns;
        try
        {
            while (cursor.MoveNext())
            {
                if (!ReferenceEquals(columnsBefore, cursor.Columns)) { CheckColumns(cursor); columnsBefore = cursor.Columns; }
                if (sinceUtc is null || cursor.Current!.TimeUtc >= sinceUtc) return true;
            }
            if (cursor.HasForeignColumns) Warnings.Add(Texts.Get("Scan_NotW3c", Path.GetFileName(cursor.Path)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Warnings.Add(Texts.Get("Scan_ReadFailed", Path.GetFileName(cursor.Path), ex.Message));
            Failed++;
        }
        Malformed += cursor.Malformed;
        TooLong += cursor.TooLong;
        return false;
    }

    private void CheckColumns(LogFileCursor cursor)
    {
        if (cursor.Columns.Count == 0 || cursor.HasForeignColumns) return;
        if (LogColumns.Missing(iisRules, Path.GetFileName(Path.GetDirectoryName(Path.GetFullPath(cursor.Path))) ?? "", cursor.Columns)?.ToString() is not { } text) return;
        if (_columnWarnings.Add(text)) Warnings.Add(text);
    }
}
