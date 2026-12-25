using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace LogBouncer.Core.Logging;

/// <summary>
/// LogBouncer's logger provider. A logger is made once per category and keeps its module's slot; a level check is
/// one volatile array read (<see cref="Apply"/> swaps the whole array, so Save takes effect without a
/// restart). A line that is off costs that check and nothing else; a line that is on is formatted on the caller's thread
/// by the template's own formatter and handed to <see cref="LogFileWriter"/>, which writes it on its own task.
/// MEL's global minimum must be Trace, so this provider decides.
/// </summary>
public sealed class FileLoggerProvider : ILoggerProvider
{
    private readonly ConcurrentDictionary<string, ModuleLogger> _loggers = new(StringComparer.Ordinal);
    private readonly TimeProvider _time;
    private LogLevel[] _levels;
    private int _disposed;

    public FileLoggerProvider(LogFileWriter writer, LogSettings? settings = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(writer);
        Writer = writer;
        _time = time ?? TimeProvider.System;
        _levels = LogLevels.From(settings ?? new LogSettings());
    }

    public LogFileWriter Writer { get; }

    public ILogger CreateLogger(string categoryName) =>
        _loggers.GetOrAdd(categoryName ?? "", static (c, owner) => new ModuleLogger(owner, c), this);

    /// <summary>Takes the card's levels; loggers already made follow at once.</summary>
    public void Apply(LogSettings settings) => Volatile.Write(ref _levels, LogLevels.From(settings));

    /// <summary>The level in effect for a category (tests and the card).</summary>
    public LogLevel MinimumFor(string category) => Volatile.Read(ref _levels)[SlotOf(category)];

    public Task<bool> FlushAsync(TimeSpan timeout) => Writer.FlushAsync(timeout);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0) Writer.Dispose();
    }

    private static int SlotOf(string category) =>
        string.Equals(category, LogCategories.Crash, StringComparison.Ordinal) ? LogLevels.CrashSlot : (int)LogModules.Of(category);

    // The class name alone for LogBouncer's categories ("LogBouncer.Service.Services.ComfyService" → "ComfyService"), the full
    // category for .NET's (their last part, such as "LogicalHandler", says nothing).
    private static string ShortName(string category, LogModule module)
    {
        if (string.Equals(category, LogCategories.Crash, StringComparison.Ordinal)) return "Crash";
        if (module == LogModule.Framework) return category;
        int dot = category.LastIndexOf('.');
        return dot >= 0 && dot < category.Length - 1 ? category[(dot + 1)..] : category;
    }

    private sealed class ModuleLogger(FileLoggerProvider owner, string category) : ILogger
    {
        private readonly int _slot = SlotOf(category);
        private readonly LogModule _module = LogModules.Of(category);
        private readonly string _name = ShortName(category, LogModules.Of(category));

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None && logLevel >= Volatile.Read(ref owner._levels)[_slot];

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            var levels = Volatile.Read(ref owner._levels);
            if (logLevel == LogLevel.None || logLevel < levels[_slot]) return;
            ArgumentNullException.ThrowIfNull(formatter);
            string message;
            try
            {
                message = formatter(state, exception) ?? "";
            }
            catch (FormatException)
            {
                message = "(the message could not be formatted)";
            }
            // An exception's message often names a file: written only while this module is at
            // Debug or Trace, which the card's caution covers; the crash handlers' lines always keep it.
            bool full = exception is null || _slot == LogLevels.CrashSlot || levels[_slot] <= LogLevel.Debug;
            owner.Writer.TryWrite(new LogEntry(owner._time.GetUtcNow().UtcTicks, logLevel, _module, _name, message, exception, full));
        }
    }
}
