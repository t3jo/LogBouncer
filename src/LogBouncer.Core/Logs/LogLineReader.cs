using System.Text;

namespace LogBouncer.Core.Logs;

/// <summary>
/// Reads complete lines and knows the byte position after the last one, so reading can go on from there later. IIS writes in
/// blocks: the last line can be half written, and the file can end in NUL bytes that are filled in afterwards.
/// </summary>
public sealed class LogLineReader(Stream stream, int maxLineBytes = 256 * 1024)
{
    private readonly byte[] _buffer = new byte[maxLineBytes];
    private int _start, _end, _scanned;
    private bool _skipping;

    /// <summary>The offset in the stream after the last complete line.</summary>
    public long Position { get; private set; } = stream.CanSeek ? stream.Position : 0;

    /// <summary>Lines longer than the limit; they are left out.</summary>
    public int TooLong { get; private set; }

    /// <summary>The text after the last line break, once <see cref="ReadLine"/> has returned null. Null when there is none.</summary>
    public string? Unterminated => _skipping ? null : Text(_start, _end) is { Length: > 0 } text ? text : null;

    private long _bufferStart = stream.CanSeek ? stream.Position : 0; // stream offset of _buffer[0]

    /// <summary>The next complete line, or null at the end of what has been written so far.</summary>
    public string? ReadLine()
    {
        while (true)
        {
            var newline = _buffer.AsSpan(_scanned, _end - _scanned).IndexOf((byte)'\n');
            if (newline >= 0)
            {
                var lineEnd = _scanned + newline;
                var line = _skipping ? null : Text(_start, lineEnd);
                _start = _scanned = lineEnd + 1;
                Position = _bufferStart + _start;
                if (line is not null) return line;
                _skipping = false;
                continue;
            }
            _scanned = _end;
            if (!Fill()) return null;
        }
    }

    private bool Fill()
    {
        if (_start > 0)
        {
            _buffer.AsSpan(_start, _end - _start).CopyTo(_buffer);
            _bufferStart += _start;
            _end -= _start;
            _scanned -= _start;
            _start = 0;
        }
        if (_end == _buffer.Length)
        {
            // A run of NULs is not a long line: text can follow it.
            if (!_skipping && _buffer.AsSpan().ContainsAnyExcept((byte)0))
            {
                _skipping = true;
                TooLong++;
            }
            _bufferStart += _end;
            _end = _scanned = 0;
        }
        var read = stream.Read(_buffer, _end, _buffer.Length - _end);
        _end += read;
        return read > 0;
    }

    private string Text(int start, int end)
    {
        var bytes = _buffer.AsSpan(start, end - start).Trim((byte)0);
        if (bytes.Length > 0 && bytes[^1] == (byte)'\r') bytes = bytes[..^1];
        if (bytes.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF])) bytes = bytes[3..];
        return Encoding.UTF8.GetString(bytes);
    }
}
