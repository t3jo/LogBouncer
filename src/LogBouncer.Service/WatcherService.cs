using LogBouncer.Core.Logging;
using LogBouncer.Core.Watching;
using LogBouncer.Windows;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LogBouncer.Service;

/// <summary>Runs the watcher and the pipe until the service stops.</summary>
internal sealed class WatcherService(ServiceOptions options, ILoggerFactory loggers, FileLoggerProvider log, ServiceEvents report, IHostApplicationLifetime lifetime) : BackgroundService
{
    private readonly ILogger _logger = loggers.CreateLogger(LogCategories.App);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Reading the database can take a moment; Windows waits for the start only so long.
        await Task.Yield();
        try
        {
            SecureFolder.Ensure(options.DataFolder);
            using var watcher = new Watcher(new WatcherOptions(options.DataFolder) { RulePrefix = options.RulePrefix },
                new MachineServices(new ComFirewall(options.RulePrefix), new TcpConnections(), new IisSites(), new NetworkAddresses(), new RdpAdmins(), new DnsLookup(), new EventLogs()), TimeProvider.System, loggers, report);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            var version = typeof(WatcherService).Assembly.GetName().Version?.ToString(3) ?? "";
            _logger.LogInformation("Started, version {Version}", version);
            report.Started(version);
            var pipe = new ControlPipeServer(options.PipeName, watcher.AskAsync, loggers.CreateLogger<ControlPipeServer>()).RunAsync(stop.Token);
            var watch = watcher.RunAsync(stop.Token);
            await Task.WhenAny(pipe, watch);
            await stop.CancelAsync();
            await watch;
            await pipe;
            if (!stoppingToken.IsCancellationRequested) throw new InvalidOperationException("The service ended by itself.");
            report.Stopped();
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { report.Stopped(); }
        catch (Exception ex)
        {
            _logger.LogCritical(ex, "The service can't go on: {Message}", ex.Message);
            report.Failed(ex.Message);
            // Windows restarts a service only when its process ends without reporting an orderly stop.
            if (!options.Console)
            {
                await log.FlushAsync(TimeSpan.FromSeconds(2));
                Environment.Exit(1);
            }
            Environment.ExitCode = 1;
        }
        lifetime.StopApplication();
    }
}
