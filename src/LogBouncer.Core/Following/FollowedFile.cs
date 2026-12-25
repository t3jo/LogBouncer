using System.Security.Cryptography;
using LogBouncer.Core.Logs;

namespace LogBouncer.Core.Following;

/// <summary>
/// One log file that IIS may still be writing. It is opened anew for each read: IIS can end a file in NUL bytes and fill them
/// in later, so nothing after the last complete line may stay in a buffer.
/// </summary>
internal sealed class FollowedFile : IDisposable
{
    private const int HeadBytes = 512;
    private static readonly TimeSpan MarkEvery = TimeSpan.FromMinutes(1);

    private readonly DateTime _sinceUtc;
    private readonly TimeSpan _warmUp;
    private readonly Queue<(FileMark Mark, DateTime TimeUtc)> _marks = new();
    private DateTime _lastMark;
    private FileMark _read;       // where reading goes on
    private FileMark _next;       // after Current
    private FileMark _handled;    // the saved place, while the lines before it are read again
    private string _headHash = "";
    private int _headLength;
    private FileStream? _stream;
    private LogLineReader? _reader;
    private W3cLogParser? _parser;
    private bool _checkedHead;

    public FollowedFile(string path, string site, DateTime sinceUtc, TimeSpan warmUp)
    {
        (Path, Site, _sinceUtc, _warmUp) = (path, site, sinceUtc, warmUp);
    }

    /// <param name="newestUtc">The newest request of all files. An older file whose requests have left every window isn't read again.</param>
    public FollowedFile(Checkpoint saved, DateTime sinceUtc, TimeSpan warmUp, DateTime newestUtc) : this(saved.Path, saved.Site, sinceUtc, warmUp)
    {
        _handled = saved.At;
        _read = saved.LastEventUtc > newestUtc - warmUp ? saved.Warm : saved.At;
        (_headHash, _headLength, LastEventUtc) = (saved.HeadHash, saved.HeadLength, saved.LastEventUtc);
    }

    public string Path { get; private set; }
    public string Site { get; }
    public IisLogEvent? Current { get; private set; }

    /// <summary><see cref="Current"/> was handled before the restart and only fills the counters again.</summary>
    public bool IsReplay => _next.Offset <= _handled.Offset;

    public DateTime? LastEventUtc { get; private set; }

    /// <summary>The file's size when it was last opened; -1 before that.</summary>
    public long Length { get; private set; } = -1;

    /// <summary>When the file last grew.</summary>
    public DateTimeOffset LastGrowth { get; set; }
    public DateTimeOffset LastOpened { get; set; }
    public DateTimeOffset? MissingSince { get; set; }

    public bool Changed { get; set; }
    public long Malformed { get; private set; }
    public long TooLong { get; private set; }
    public IReadOnlySet<string> Columns { get; private set; } = new HashSet<string>();

    /// <summary>The log's fields don't include what a web request needs.</summary>
    public bool Unusable { get; private set; }

    public Checkpoint ToCheckpoint()
    {
        var at = _read.Offset < _handled.Offset ? _handled : _read;
        return new Checkpoint(Path, Site, at, _marks.TryPeek(out var warm) ? warm.Mark : at, _headHash, _headLength, LastEventUtc);
    }

    public void Rename(string path)
    {
        Path = path;
        MissingSince = null;
        Changed = true;
    }

    /// <summary>The file at <paramref name="path"/> begins with what this one began with.</summary>
    public bool HasHeadOf(string path)
    {
        if (_headLength == 0) return false;
        using var stream = OpenShared(path);
        return stream.Length >= _headLength && Head(stream, _headLength) == _headHash;
    }

    /// <summary>Opens the file and moves to its first new request. False when there is none.</summary>
    public bool Open()
    {
        _stream = OpenShared(Path);
        var length = _stream.Length;
        if (length != Length || !_checkedHead)
        {
            var replaced = _headLength > 0 && (length < _headLength || Head(_stream, _headLength) != _headHash);
            if (replaced || length < Math.Max(_read.Offset, _handled.Offset)) StartOver();
            _checkedHead = true;
            Length = length;
        }
        if (length <= _read.Offset)
        {
            Close();
            return false;
        }
        _stream.Position = _read.Offset;
        _reader = new LogLineReader(_stream);
        _parser = new W3cLogParser(Site, _read.FieldsLine, _read.HeaderDate);
        return MoveNext();
    }

    /// <summary>The next request. The one before must have been marked with <see cref="Handled"/>.</summary>
    public bool MoveNext()
    {
        Current = null;
        while (_reader!.ReadLine() is { } line)
        {
            var kind = _parser!.Parse(line, out var e);
            if (kind == LineKind.Malformed && _parser.IsUsable && !IsReplayAt(_reader.Position)) Malformed++;
            if (e is null || e.TimeUtc < _sinceUtc) continue;
            _next = Here();
            Current = e;
            return true;
        }
        MoveTo(Here());
        Close();
        return false;
    }

    /// <summary><see cref="Current"/> was dealt with: a restart goes on after it.</summary>
    public void Handled()
    {
        var time = Current!.TimeUtc;
        if (_marks.Count == 0 || time - _lastMark >= MarkEvery)
        {
            _marks.Enqueue((_read, time));
            _lastMark = time;
            // Keep the last mark that lies before the window, and drop those before it.
            while (_marks.Count > 1 && _marks.ElementAt(1).TimeUtc <= time - _warmUp) _marks.Dequeue();
        }
        if (LastEventUtc is null || time > LastEventUtc) LastEventUtc = time;
        MoveTo(_next);
    }

    /// <summary>Closes the file. A request that wasn't handled is read again next time.</summary>
    public void Close()
    {
        Current = null;
        if (_parser is not null)
        {
            Columns = _parser.Columns;
            Unusable = _parser.Columns.Count > 0 && !_parser.IsUsable;
        }
        TooLong += _reader?.TooLong ?? 0;
        if (_stream is not null)
        {
            var head = (int)Math.Min(HeadBytes, _read.Offset);
            if (head > _headLength) (_headHash, _headLength) = (Head(_stream, head), head);
            _stream.Dispose();
        }
        (_stream, _reader, _parser) = (null, null, null);
    }

    public void Dispose()
    {
        _stream?.Dispose();
        (_stream, _reader, _parser) = (null, null, null);
    }

    private bool IsReplayAt(long offset) => offset <= _handled.Offset;

    private FileMark Here() => new(_reader!.Position, _parser!.FieldsLine, _parser.HeaderDate);

    private void MoveTo(FileMark mark)
    {
        if (mark == _read) return;
        _read = mark;
        if (_read.Offset > _handled.Offset) Changed = true;
    }

    private void StartOver()
    {
        (_read, _handled, _headHash, _headLength) = (default, default, "", 0);
        _marks.Clear();
        Changed = true;
    }

    private static FileStream OpenShared(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);

    private static string Head(FileStream stream, int length)
    {
        var bytes = new byte[length];
        stream.Position = 0;
        var read = stream.ReadAtLeast(bytes, length, throwOnEndOfStream: false);
        return Convert.ToHexString(SHA256.HashData(bytes.AsSpan(0, read)));
    }
}
