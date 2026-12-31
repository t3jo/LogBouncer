using LogBouncer.Core.Logging;
using LogBouncer.Core.Watching;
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
    // When that fails too, there is nowhere left to report to.
    if (WindowsServiceHelpers.IsWindowsService()) new ServiceEvents(new ServiceEventLog(ServiceOptions.ServiceName), TimeProvider.System).Failed(ex.Message);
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
    // Only entries with a fixed number go there: ServiceEvents.
    builder.Logging.AddFilter<EventLogLoggerProvider>((_, _) => false);
}
builder.Services.AddSingleton(options);
builder.Services.AddSingleton(log);
builder.Services.AddSingleton(services => new ServiceEvents(options.Console ? new ConsoleEvents() : new ServiceEventLog(ServiceOptions.ServiceName), TimeProvider.System,
    error => services.GetRequiredService<ILoggerFactory>().CreateLogger<ServiceEvents>().LogWarning("The Windows Event Log can't be written: {Error}", error)));
builder.Services.AddHostedService<WatcherService>();
await builder.Build().RunAsync();
return Environment.ExitCode;

namespace LogBouncer.Service
{
    /// <summary>A run in a console leaves the Windows Event Log alone and only shows what it would write.</summary>
    internal sealed class ConsoleEvents : IServiceEventLog
    {
        public void Write(ServiceEvent id, ServiceEventLevel level, string text) => Console.WriteLine($"{DateTime.Now:HH:mm:ss} Event {(int)id}, {level}: {text}");
    }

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
