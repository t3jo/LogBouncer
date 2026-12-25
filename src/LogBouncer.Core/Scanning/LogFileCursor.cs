using LogBouncer.Core.Logs;

namespace LogBouncer.Core.Scanning;

/// <summary>Reads the requests of one log file, one at a time.</summary>
internal sealed class LogFileCursor(string path) : IDisposable
{
    /// <summary>When many files are read side by side, a mechanical disk has to move between them for every read, so a read must be worth it.</summary>
    private const int ReadAhead = 1024 * 1024;

    private readonly W3cLogParser _parser = new(System.IO.Path.GetFileName(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))) ?? "");
    private FileStream? _stream;
    private LogLineReader? _reader;
    private bool _ended;
    private long _position;
    private int _tooLong;

    public string Path { get; } = path;
    public IisLogEvent? Current { get; private set; }
    public long Malformed { get; private set; }
    public int TooLong => _tooLong + (_reader?.TooLong ?? 0);

    /// <summary>A "#Fields:" line was found that isn't from a web site's log.</summary>
    public bool HasForeignColumns => _parser.Columns.Count > 0 && !_parser.IsUsable;

    public IReadOnlySet<string> Columns => _parser.Columns;

    public bool MoveNext()
    {
        Current = null;
        if (_ended) return false;
        if (_reader is null)
        {
            // IIS keeps writing to today's file, and may rename or delete it. The first read of a file that then has to wait stays small.
            _stream = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, _position > 0 ? ReadAhead : 1);
            _stream.Position = _position;
            _reader = new LogLineReader(_stream);
        }
        while (!_ended)
        {
            var line = _reader.ReadLine();
            if (line is null)
            {
                // A copied file can lack its last line break. A half-written line has too few columns and is dropped quietly.
                _ended = true;
                if (_reader.Unterminated is { } last && _parser.Parse(last, out var lastEvent) == LineKind.Event) Current = lastEvent;
                return Current is not null;
            }
            switch (_parser.Parse(line, out var e))
            {
                case LineKind.Event: Current = e; return true;
                case LineKind.Malformed when HasForeignColumns: _ended = true; return false;
                case LineKind.Malformed: Malformed++; break;
            }
        }
        return false;
    }

    /// <summary>Closes the file and frees the buffer. The next <see cref="MoveNext"/> goes on where this left off, so many
    /// files can wait their turn.</summary>
    public void Pause()
    {
        if (_reader is null) return;
        _position = _reader.Position;
        _tooLong += _reader.TooLong;
        _reader = null;
        _stream!.Dispose();
        _stream = null;
    }

    public void Dispose() => Pause();
}
