using System.Buffers;
using System.Globalization;
using System.Text;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;

namespace LogBouncer.Core.Logging;

/// <summary>
/// One line handed from a caller to the writer. The exception's text is built on the writer's thread: in full when
/// <paramref name="FullException"/> is set, else without its messages (<see cref="LogExceptionText.WithoutMessages"/>).
/// </summary>
public readonly record struct LogEntry(long UtcTicks, LogLevel Level, LogModule Module, string Category, string Message, Exception? Exception,
    bool FullException = true);

/// <summary>The writer's settings.</summary>
public sealed record LogWriterOptions(string Folder)
{
    /// <summary>The file name's start: <c>app-</c>.</summary>
    public string Prefix { get; init; } = "app-";

    /// <summary>Lines held in memory; when full, new lines are dropped and counted, never waited for.</summary>
    public int Capacity { get; init; } = 20_000;

    /// <summary>A daily file's cap: further lines go to <c>app-yyyyMMdd-2.log</c>, <c>-3</c>, …</summary>
    public long MaxFileBytes { get; init; } = 50L * 1024 * 1024;

    /// <summary>How often written lines are flushed (Error and Critical are flushed at once).</summary>
    public TimeSpan FlushInterval { get; init; } = TimeSpan.FromSeconds(1);

    public TimeProvider Time { get; init; } = TimeProvider.System;
}

/// <summary>
/// LogBouncer's log file writer. Callers only queue a small entry in a bounded channel and
/// return: no formatting of other lines, no disk, no file lock on their thread. One background task holds the day's file
/// open (shared for reading and deleting, so Notepad can read it and retention can remove yesterday's), writes lines in
/// batches, flushes every second (Error and Critical at once), rolls at midnight and at the file cap, and writes
/// "[N lines dropped]" when lines were lost to a full buffer or a disk error. IO errors never escape: logging never takes
/// LogBouncer down; the file is opened again on the next batch.
/// </summary>
public sealed class LogFileWriter : IAsyncDisposable, IDisposable
{
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);
    private const int MaxBatch = 512;

    private readonly LogWriterOptions _options;
    private readonly Channel<LogEntry> _channel;
    private readonly Func<CancellationToken, Task>? _beforeBatch;
    private readonly StringBuilder _line = new(256);
    private readonly Task _consumer;
    // Flush requests wait beside the channel, never in it: a full channel would drop them. The writer answers a request
    // after a drain to empty that started after the request was made, so every line queued before it is written.
    private readonly System.Collections.Concurrent.ConcurrentQueue<TaskCompletionSource<bool>> _flushes = new();
    private readonly SemaphoreSlim _wake = new(0);
    private volatile bool _finished;
    private long _dropped;
    private int _disposed;

    // The writer's own state: touched by the consumer task only.
    private FileStream? _stream;
    private DateOnly _day;
    private int _part;
    private long _size;
    private bool _dirty;
    private long _lastFlush;
    private byte[] _bytes = new byte[4096];

    public LogFileWriter(LogWriterOptions options) : this(options, null) { }

    /// <summary>Tests only: <paramref name="beforeBatch"/> runs on the writer's task before each batch (a gate).</summary>
    internal LogFileWriter(LogWriterOptions options, Func<CancellationToken, Task>? beforeBatch)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.Folder);
        _options = options;
        _beforeBatch = beforeBatch;
        _channel = Channel.CreateBounded<LogEntry>(new BoundedChannelOptions(Math.Max(1, options.Capacity))
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.DropWrite,
            AllowSynchronousContinuations = false,
        }, OnDropped);
        _lastFlush = options.Time.GetTimestamp();
        _consumer = Task.Run(RunAsync);
    }

    public string Folder => _options.Folder;

    /// <summary>The file lines go to now (null until the first line was written).</summary>
    public string? CurrentPath { get; private set; }

    /// <summary>Lines dropped since the last "[N lines dropped]" line.</summary>
    public long PendingDropped => Interlocked.Read(ref _dropped);

    /// <summary>Queues a line; never blocks, never touches the disk. False once the writer is disposed.</summary>
    public bool TryWrite(in LogEntry entry) => _channel.Writer.TryWrite(entry);

    /// <summary>Waits until every line queued before this call is written and flushed, at most <paramref name="timeout"/>.
    /// False when the time ran out.</summary>
    public async Task<bool> FlushAsync(TimeSpan timeout)
    {
        if (_finished) return true;
        var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        _flushes.Enqueue(done);
        // The writer may have finished between the check and the queueing: then nothing is left to write.
        if (_finished) AnswerFlushes(int.MaxValue);
        else _wake.Release();
        try
        {
            return await done.Task.WaitAsync(timeout).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    /// <summary>Writes what is queued (at most <paramref name="timeout"/>) and closes the file.</summary>
    public async Task<bool> DisposeAsync(TimeSpan timeout)
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return _consumer.IsCompleted;
        _channel.Writer.TryComplete();
        try
        {
            await _consumer.WaitAsync(timeout).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    public async ValueTask DisposeAsync() => await DisposeAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);

    // The consumer runs on the pool without a synchronization context, so blocking here can't deadlock on it.
    public void Dispose() => DisposeAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();

    // Called by the channel (on the caller's thread) for a line that found the buffer full: only counted.
    private void OnDropped(LogEntry entry) => Interlocked.Increment(ref _dropped);

    // Answers the first `count` flush requests (those made before the drain that just ended began).
    private void AnswerFlushes(int count)
    {
        for (int i = 0; i < count && _flushes.TryDequeue(out var flush); i++) flush.TrySetResult(true);
    }

    private async Task RunAsync()
    {
        var reader = _channel.Reader;
        Task<bool>? waiting = null;
        Task? woken = null;
        try
        {
            while (true)
            {
                if (_beforeBatch is not null) await _beforeBatch(CancellationToken.None).ConfigureAwait(false);
                // The requests made before this drain began; answered only if the drain empties the channel.
                int requested = _flushes.Count;
                bool urgent = false;
                int count = 0;
                while (count < MaxBatch && reader.TryRead(out var entry))
                {
                    count++;
                    Write(entry);
                    if (entry.Level >= LogLevel.Error) urgent = true;
                }
                if (count == MaxBatch) continue; // more is waiting: drain it before answering or waiting
                WriteDropped();
                var now = _options.Time.GetTimestamp();
                if (_dirty && (urgent || requested > 0 || _options.Time.GetElapsedTime(_lastFlush, now) >= _options.FlushInterval))
                    Flush(now);
                if (requested > 0) AnswerFlushes(requested);

                waiting ??= reader.WaitToReadAsync().AsTask();
                woken ??= _wake.WaitAsync();
                var remaining = _dirty ? _options.FlushInterval - _options.Time.GetElapsedTime(_lastFlush) : Timeout.InfiniteTimeSpan;
                if (remaining == Timeout.InfiniteTimeSpan) await Task.WhenAny(waiting, woken).ConfigureAwait(false);
                else if (remaining > TimeSpan.Zero) await Task.WhenAny(waiting, woken, Task.Delay(remaining, _options.Time)).ConfigureAwait(false);
                if (woken.IsCompleted) woken = null;
                if (!waiting.IsCompleted) continue;
                bool more = await waiting.ConfigureAwait(false);
                waiting = null;
                if (!more) break;
            }
            // Completed: everything queued was read above; write the last count of dropped lines and close the file.
            WriteDropped();
            if (_dirty) Flush(_options.Time.GetTimestamp());
            CloseFile();
        }
        finally
        {
            _finished = true;
            AnswerFlushes(int.MaxValue);
        }
    }

    private void Write(in LogEntry entry)
    {
        var local = Local(entry.UtcTicks);
        _line.Clear();
        AppendHead(local, entry.Level, entry.Module, entry.Category);
        _line.Append(entry.Message);
        _line.Append(Environment.NewLine);
        if (entry.Exception is { } exception)
        {
            string text;
            try
            {
                text = entry.FullException ? exception.ToString() : LogExceptionText.WithoutMessages(exception);
            }
            catch (Exception ex)
            {
                // An exception whose ToString throws (a broken override) is written by its type alone.
                text = exception.GetType().FullName + " (its details could not be read: " + ex.GetType().Name + ")";
            }
            _line.Append(text).Append(Environment.NewLine);
        }
        Commit(DateOnly.FromDateTime(local.DateTime), 1);
    }

    private void WriteDropped()
    {
        long dropped = Interlocked.Exchange(ref _dropped, 0);
        if (dropped == 0) return;
        var local = Local(_options.Time.GetUtcNow().UtcTicks);
        _line.Clear();
        AppendHead(local, LogLevel.Warning, LogModule.App, "Logging");
        if (dropped == 1) _line.Append("[1 line dropped]");
        else _line.Append(CultureInfo.InvariantCulture, $"[{dropped:N0} lines dropped]");
        _line.Append(Environment.NewLine);
        Commit(DateOnly.FromDateTime(local.DateTime), dropped);
    }

    private void AppendHead(DateTimeOffset local, LogLevel level, LogModule module, string category)
    {
        _line.Append(CultureInfo.InvariantCulture, $"{local.DateTime:yyyy-MM-dd HH:mm:ss.fff}")
            .Append(" [").Append(LevelName(level)).Append("] ")
            .Append(LogModules.Tag(module)).Append(' ')
            .Append(category).Append(": ");
    }

    // Encodes the built line and writes it to the day's file. A failure counts the line (or lines) as dropped and closes
    // the file, which is opened again with the next line.
    private void Commit(DateOnly day, long lines)
    {
        int chars = _line.Length;
        int max = Utf8.GetMaxByteCount(chars);
        if (_bytes.Length < max) _bytes = new byte[Math.Max(max, _bytes.Length * 2)];
        int length = 0;
        foreach (var chunk in _line.GetChunks())
            length += Utf8.GetBytes(chunk.Span, _bytes.AsSpan(length));
        try
        {
            EnsureFile(day, length);
            _stream!.Write(_bytes, 0, length);
            _size += length;
            _dirty = true;
        }
        catch (Exception ex) when (IsIoFailure(ex))
        {
            Interlocked.Add(ref _dropped, lines);
            CloseFile();
        }
        if (_bytes.Length > 1 << 20) _bytes = new byte[4096]; // a huge exception text doesn't keep a megabyte alive
    }

    private void EnsureFile(DateOnly day, int nextLength)
    {
        if (_stream is not null && day == _day && (_size == 0 || _size + nextLength <= _options.MaxFileBytes)) return;
        int part;
        if (_stream is not null && day == _day)
        {
            part = _part + 1; // the cap: the next part
        }
        else
        {
            part = LastPart(day);
        }
        CloseFile();
        Directory.CreateDirectory(_options.Folder);
        // A part already at its cap (from an earlier run) is skipped.
        while (true)
        {
            var path = PathFor(day, part);
            var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete, 64 * 1024);
            if (stream.Length == 0 || stream.Length + nextLength <= _options.MaxFileBytes)
            {
                _stream = stream;
                _size = stream.Length;
                _day = day;
                _part = part;
                CurrentPath = path;
                return;
            }
            stream.Dispose();
            part++;
        }
    }

    // The highest part of the day already on disk (1 when there is none).
    private int LastPart(DateOnly day)
    {
        if (!Directory.Exists(_options.Folder)) return 1;
        int last = 1;
        foreach (var file in Directory.EnumerateFiles(_options.Folder, _options.Prefix + day.ToString("yyyyMMdd", CultureInfo.InvariantCulture) + "*.log"))
            if (LogRetention.TryParse(Path.GetFileName(file), _options.Prefix, out var d, out var p) && d == day && p > last)
                last = p;
        return last;
    }

    public string PathFor(DateOnly day, int part) => Path.Combine(_options.Folder, LogRetention.FileName(_options.Prefix, day, part));

    private void Flush(long now)
    {
        _lastFlush = now;
        _dirty = false;
        try
        {
            _stream?.Flush(flushToDisk: false);
        }
        catch (Exception ex) when (IsIoFailure(ex))
        {
            CloseFile();
        }
    }

    private void CloseFile()
    {
        var stream = _stream;
        _stream = null;
        _dirty = false;
        if (stream is null) return;
        try
        {
            stream.Dispose();
        }
        catch (Exception ex) when (IsIoFailure(ex)) { }
    }

    private DateTimeOffset Local(long utcTicks) =>
        TimeZoneInfo.ConvertTime(new DateTimeOffset(utcTicks, TimeSpan.Zero), _options.Time.LocalTimeZone);

    private static bool IsIoFailure(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException or ArgumentException;

    internal static string LevelName(LogLevel level) => level switch
    {
        LogLevel.Trace => "Trace",
        LogLevel.Debug => "Debug",
        LogLevel.Information => "Information",
        LogLevel.Warning => "Warning",
        LogLevel.Error => "Error",
        LogLevel.Critical => "Critical",
        _ => "None",
    };
}
