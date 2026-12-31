using System.Windows;
using System.Windows.Threading;
using LogBouncer.App.Services;
using LogBouncer.App.ViewModels;
using LogBouncer.App.Views;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logging;
using LogBouncer.Windows;
using Microsoft.Extensions.Logging;

namespace LogBouncer.App;

public partial class App : Application
{
    private SingleInstance? _instance;
    private FileLoggerProvider? _log;
#if DEBUG
    private DemoService? _demo;
#endif

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var options = StartOptions.Parse(e.Args);
        _instance = SingleInstance.TryAcquire(SingleInstance.DefaultName + (options.Demo is null ? "" : ".demo"));
        if (_instance is null)
        {
            NativeMethods.AllowSetForegroundWindow(-1);
            await SingleInstance.SendAsync("");
            Shutdown();
            return;
        }
        StartLog();
        DispatcherUnhandledException += OnDispatcherUnhandledException;

        T.Pseudo = options.Pseudo;
        IServiceClient client = new PipeServiceClient(new ControlPipeClient());
        ISettingsStore settings = new SettingsStore(SettingsStore.DefaultFolder);
        IEventLogs eventLogs = new EventLogs();
#if DEBUG
        if (options.Demo is { } state)
        {
            _demo = await DemoService.StartAsync(state);
            (client, settings, eventLogs) = (_demo, new SettingsStore(_demo.Folder), _demo);
        }
#endif
        var viewModel = new MainViewModel(new AppServices(client, new DialogService(), new ClipboardService(), new FilePickerService(), settings, eventLogs));
        ThemeService.Apply(options.Theme ?? viewModel.Settings.Theme);
        ThemeService.FollowWindows();
        viewModel.SettingsPage.ThemeChanged += (_, _) => ThemeService.Apply(viewModel.Settings.Theme);
        var window = new MainWindow(viewModel);
        MainWindow = window;
        window.Show();
        _instance.Listen(_ => Dispatcher.InvokeAsync(window.ComeForward).Task);
        await viewModel.RunAsync();
    }

    protected override void OnExit(ExitEventArgs e)
    {
#if DEBUG
        _demo?.Dispose();
#endif
        _log?.Dispose();
        _instance?.Dispose();
        base.OnExit(e);
    }

    /// <summary>Only crashes are written. The service keeps the log that matters.</summary>
    private void StartLog()
    {
        try
        {
            var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LogBouncer", "logs");
            Directory.CreateDirectory(folder);
            LogRetention.Prune(folder, "app-", DateOnly.FromDateTime(DateTime.Now), LogSettings.DefaultRetentionDays);
            _log = new FileLoggerProvider(new LogFileWriter(new LogWriterOptions(folder) { Prefix = "app-" }));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // the app works without it
        }
        AppDomain.CurrentDomain.UnhandledException += (_, args) => Crashed(args.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, args) => { Crashed(args.Exception); args.SetObserved(); };
    }

    private void Crashed(Exception? ex)
    {
        if (_log is null) return;
        _log.CreateLogger(LogCategories.Crash).LogCritical(ex, "Unexpected error");
        _log.FlushAsync(TimeSpan.FromSeconds(2)).Wait(TimeSpan.FromSeconds(3));
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        e.Handled = true;
        Crashed(e.Exception);
        try
        {
            MessageDialog.Show(T.Get("Crash_Title"), T.Get("Crash_Text", e.Exception.Message), MessageKind.Error, T.Get("Common_Ok"), null);
        }
        catch (Exception)
        {
            MessageBox.Show(e.Exception.Message, "LogBouncer", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}

/// <summary>Debug builds only: --demo [state], --pseudo, --light and --dark. A release build ignores them.</summary>
internal sealed record StartOptions(string? Demo, bool Pseudo, AppTheme? Theme)
{
    public static StartOptions Parse(string[] args)
    {
#if DEBUG
        var demo = Array.IndexOf(args, "--demo");
        return new StartOptions(demo < 0 ? null : demo + 1 < args.Length && !args[demo + 1].StartsWith('-') ? args[demo + 1] : "running",
            args.Contains("--pseudo"), args.Contains("--dark") ? AppTheme.Dark : args.Contains("--light") ? AppTheme.Light : null);
#else
        return new StartOptions(null, false, null);
#endif
    }
}

internal static partial class NativeMethods
{
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    internal static extern bool AllowSetForegroundWindow(int processId);
}
