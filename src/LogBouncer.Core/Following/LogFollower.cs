using LogBouncer.Core.Logs;

namespace LogBouncer.Core.Following;

/// <summary>The log folder of a site.</summary>
/// <param name="Site">The name rules and reports use: W3SVC1.</param>
public sealed record LogFolder(string Site, string Path)
{
    /// <summary>Empty when nobody knows them: the folder is from settings.json, or holds one log for all sites.</summary>
    public IReadOnlyList<SiteBinding> Bindings { get; init; } = [];
}

/// <summary>One way to reach a site, from the configuration of IIS.</summary>
/// <param name="Host">The host name, or the address if only that is set. Null: any name.</param>
public sealed record SiteBinding(string Protocol, string? Host, int Port);

/// <param name="replay">The request was handled before a restart. It only fills the counters again.</param>
public delegate void FollowedEvent(IisLogEvent e, bool replay);

/// <param name="Events">Requests handed over, replayed ones included.</param>
/// <param name="More">The limit was reached and there is more to read now.</param>
public readonly record struct PollResult(int Events, bool More);

/// <param name="Error">Why the folder or a file in it couldn't be read, or null.</param>
/// <param name="Unusable">The newest log has no time, c-ip or cs-uri-stem column.</param>
public sealed record SiteProgress(string Site, string Path, IReadOnlyList<SiteBinding> Bindings, DateTime? LastEventUtc, long Malformed, IReadOnlySet<string> Columns, bool Unusable, string? Error);

/// <summary>
/// Reads new requests from the logs of all sites, in time order, as IIS writes them. Together with the saved checkpoints, a
/// restart neither misses a request nor handles one twice. Not thread-safe.
/// </summary>
/// <param name="sinceUtc">Requests before this are ignored: the start of the day the app was first run.</param>
/// <param name="warmUp">The longest window of the rules.</param>
public sealed class LogFollower(DateTime sinceUtc, TimeSpan warmUp, TimeProvider time) : IDisposable
{
    /// <summary>An older file that hasn't grown for this long is opened only now and then.</summary>
    private static readonly TimeSpan QuietAfter = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan KeepMissing = TimeSpan.FromHours(1);
    private static readonly TimeSpan OldFile = TimeSpan.FromDays(3);

    private readonly Dictionary<string, FollowedFile> _files = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _errors = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, FollowedFile> _newest = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _deleted = [];
    private IReadOnlyList<LogFolder> _folders = [];

    public LogFollower(DateTime sinceUtc, TimeSpan warmUp, TimeProvider time, IReadOnlyCollection<Checkpoint> saved) : this(sinceUtc, warmUp, time)
    {
        var newest = saved.Max(c => c.LastEventUtc) ?? DateTime.MinValue;
        foreach (var checkpoint in saved) _files[checkpoint.Path] = new FollowedFile(checkpoint, sinceUtc, warmUp, newest);
    }

    public void Follow(IReadOnlyList<LogFolder> folders) => _folders = [.. folders.DistinctBy(f => f.Path, StringComparer.OrdinalIgnoreCase)];

    /// <summary>Hands over what is new. Files that can't be read now are tried again next time.</summary>
    public PollResult Poll(FollowedEvent handle, int maxEvents = 50_000, CancellationToken cancellationToken = default)
    {
        _errors.Clear();
        var queue = new PriorityQueue<FollowedFile, DateTime>();
        try
        {
            foreach (var folder in _folders)
                foreach (var file in FilesToRead(folder))
                    if (Try(folder.Path, file, file.Open)) queue.Enqueue(file, file.Current!.TimeUtc);

            var events = 0;
            while (queue.TryPeek(out var file, out _))
            {
                if (events == maxEvents || cancellationToken.IsCancellationRequested) return new PollResult(events, true);
                handle(file.Current!, file.IsReplay);
                file.Handled();
                file.LastGrowth = time.GetUtcNow();
                events++;
                if (Try(System.IO.Path.GetDirectoryName(file.Path)!, file, file.MoveNext)) queue.DequeueEnqueue(file, file.Current!.TimeUtc);
                else queue.Dequeue();
            }
            return new PollResult(events, false);
        }
        finally
        {
            foreach (var (file, _) in queue.UnorderedItems) file.Close();
        }
    }

    /// <summary>What changed since the last call. Save it together with what the requests led to.</summary>
    public CheckpointChanges TakeChanges()
    {
        var save = new List<Checkpoint>();
        foreach (var file in _files.Values)
        {
            if (!file.Changed) continue;
            file.Changed = false;
            save.Add(file.ToCheckpoint());
        }
        var changes = new CheckpointChanges(save, [.. _deleted]);
        _deleted.Clear();
        return changes;
    }

    public IReadOnlyList<SiteProgress> Progress() =>
    [
        .. _folders.Select(folder =>
        {
            var files = _files.Values.Where(f => IsIn(f, folder.Path)).ToArray();
            var newest = _newest.GetValueOrDefault(folder.Path);
            return new SiteProgress(folder.Site, folder.Path, folder.Bindings, files.Max(f => f.LastEventUtc), files.Sum(f => f.Malformed + f.TooLong),
                newest?.Columns ?? new HashSet<string>(), newest?.Unusable ?? false, _errors.GetValueOrDefault(folder.Path));
        }),
    ];

    public void Dispose()
    {
        foreach (var file in _files.Values) file.Dispose();
    }

    private List<FollowedFile> FilesToRead(LogFolder folder)
    {
        var result = new List<FollowedFile>();
        FileInfo[] listing;
        try
        {
            listing = new DirectoryInfo(folder.Path).GetFiles("*.log");
        }
        catch (DirectoryNotFoundException)
        {
            return result; // IIS creates the folder with the site's first request
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _errors[folder.Path] = ex.Message;
            return result;
        }
        if (listing.Length == 0) return result;

        var now = time.GetUtcNow();
        var names = listing.Select(f => f.FullName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var missing = _files.Values.Where(f => IsIn(f, folder.Path) && !names.Contains(f.Path)).ToList();
        var newest = listing.MaxBy(f => (f.CreationTimeUtc, f.Name))!;
        foreach (var info in listing.OrderBy(f => f.CreationTimeUtc))
        {
            if (!_files.TryGetValue(info.FullName, out var file))
            {
                // Times in a folder listing lag behind while a file is being written, so the newest file always counts.
                if (info != newest && info.CreationTimeUtc < sinceUtc && info.LastWriteTimeUtc < sinceUtc) continue;
                if (missing.FirstOrDefault(m => IsSame(m, info.FullName)) is { } renamed)
                {
                    missing.Remove(renamed);
                    _files.Remove(renamed.Path);
                    _deleted.Add(renamed.Path);
                    renamed.Rename(info.FullName);
                    file = renamed;
                }
                else file = new FollowedFile(info.FullName, folder.Site, sinceUtc, warmUp) { LastGrowth = now };
                _files[info.FullName] = file;
            }
            file.MissingSince = null;
            if (info == newest) _newest[folder.Path] = file;

            var quiet = info != newest && now - file.LastGrowth > QuietAfter && info.Length == file.Length;
            if (quiet && (now - file.LastOpened < QuietAfter || file.LastEventUtc is null || now.UtcDateTime - file.LastEventUtc > OldFile)) continue;
            file.LastOpened = now;
            result.Add(file);
        }
        foreach (var file in missing)
        {
            file.MissingSince ??= now;
            if (now - file.MissingSince < KeepMissing) continue;
            _files.Remove(file.Path);
            _deleted.Add(file.Path);
        }
        return result;
    }

    private static bool IsSame(FollowedFile known, string path)
    {
        try
        {
            return known.HasHeadOf(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private bool Try(string folder, FollowedFile file, Func<bool> read)
    {
        try
        {
            return read();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            file.Close();
            if (ex is not FileNotFoundException) _errors[folder] = ex.Message;
            return false;
        }
    }

    private static bool IsIn(FollowedFile file, string folder) =>
        string.Equals(System.IO.Path.GetDirectoryName(file.Path), System.IO.Path.TrimEndingDirectorySeparator(folder), StringComparison.OrdinalIgnoreCase);
}
