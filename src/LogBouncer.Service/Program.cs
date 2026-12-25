using LogBouncer.Core.Logging;
using LogBouncer.Service;
using LogBouncer.Windows;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.EventLog;

if (ServiceOptions.Parse(args) is not { } options || (!options.Prepare && !options.Console && !WindowsServiceHelpers.IsWindowsService()))
{
    Console.Error.WriteLine(ServiceOptions.Usage);
    return 2;
}

try
{
    // Before the log is opened, because it is written there too.
    SecureFolder.Ensure(options.DataFolder);
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or PlatformNotSupportedException)
{
    Console.Error.WriteLine(ex.Message);
    if (WindowsServiceHelpers.IsWindowsService())
    {
        try { System.Diagnostics.EventLog.WriteEntry(ServiceOptions.ServiceName, ex.Message, System.Diagnostics.EventLogEntryType.Error); }
        catch (Exception) { } // nowhere left to report to
    }
    return 1;
}
if (options.Prepare) return 0;

var logFolder = Path.Combine(options.DataFolder, "logs");
LogRetention.Prune(logFolder, "service-", DateOnly.FromDateTime(DateTime.Now), LogSettings.DefaultRetentionDays);
using var log = new FileLoggerProvider(new LogFileWriter(new LogWriterOptions(logFolder) { Prefix = "service-" }));

// No default configuration: nothing outside the data folder should change how the service works.
var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings { ApplicationName = ServiceOptions.ServiceName, ContentRootPath = AppContext.BaseDirectory });
builder.Logging.SetMinimumLevel(LogLevel.Trace).AddProvider(log);
if (options.Console) builder.Logging.AddProvider(new ConsoleLog());
else
{
    builder.Services.AddWindowsService(o => o.ServiceName = ServiceOptions.ServiceName);
    builder.Logging.AddFilter<EventLogLoggerProvider>((category, level) =>
        level >= LogLevel.Warning || (level == LogLevel.Information && category == LogCategories.App));
}
builder.Services.AddSingleton(options);
builder.Services.AddSingleton(log);
builder.Services.AddHostedService<WatcherService>();
await builder.Build().RunAsync();
return Environment.ExitCode;

namespace LogBouncer.Service
{
    /// <summary>Prints the log for a run in a console.</summary>
    internal sealed class ConsoleLog : ILoggerProvider, ILogger
    {
        public ILogger CreateLogger(string categoryName) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel)) Console.WriteLine($"{DateTime.Now:HH:mm:ss} {logLevel}: {formatter(state, exception)}{(exception is null ? "" : " " + exception.Message)}");
        }

        public void Dispose() { }
    }
}
