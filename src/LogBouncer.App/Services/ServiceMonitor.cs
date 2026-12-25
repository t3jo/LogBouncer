using CommunityToolkit.Mvvm.ComponentModel;
using LogBouncer.Core.Control;
using LogBouncer.Windows;

namespace LogBouncer.App.Services;

public enum ServiceState
{
    Connecting,
    Well,

    /// <summary>It runs and reports problems.</summary>
    Attention,

    /// <summary>It runs but is late with its answer, for example while it reads a large log. What it said last still shows.</summary>
    Busy,
    NotRunning,
    NoRights,
    OtherVersion,

    /// <summary>Any other reason: see <see cref="ServiceMonitor.Detail"/>.</summary>
    Unreachable,
}

/// <summary>Asks the service how it is, every few seconds while the window can be seen. One question at a time.</summary>
public sealed partial class ServiceMonitor(IServiceClient client) : ObservableObject
{
    public static readonly TimeSpan Every = TimeSpan.FromSeconds(5);

    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>After this long without an answer the service counts as busy.</summary>
    internal TimeSpan BusyAfter { get; init; } = TimeSpan.FromSeconds(4);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsConnected))]
    public partial ServiceState State { get; private set; }

    /// <summary>The service's last answer. It stays when the service is late or gone.</summary>
    [ObservableProperty]
    public partial ServiceStatus? Status { get; private set; }

    [ObservableProperty]
    public partial DateTime? StatusReadUtc { get; private set; }

    /// <summary>Why the service can't be reached.</summary>
    [ObservableProperty]
    public partial string Detail { get; private set; } = "";

    /// <summary>Commands make sense.</summary>
    public bool IsConnected => State is ServiceState.Well or ServiceState.Attention or ServiceState.Busy;

    /// <summary>False while the window is minimised: nobody looks, so nothing is asked.</summary>
    public bool IsWatched { get; set; } = true;

    /// <summary>After every answer.</summary>
    public event EventHandler? Updated;

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(Every);
        try
        {
            do
            {
                if (IsWatched && _gate.CurrentCount > 0) await RefreshAsync(cancellationToken);
            }
            while (await timer.WaitForNextTickAsync(cancellationToken));
        }
        catch (OperationCanceledException) { }
    }

    /// <summary>Asks now. The answer is newer than this call.</summary>
    public async Task RefreshAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var question = client.AskAsync(new ControlRequest { Command = ControlCommand.Status }, cancellationToken);
            using (var late = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                if (await Task.WhenAny(question, Task.Delay(BusyAfter, late.Token)) != question && !cancellationToken.IsCancellationRequested) State = ServiceState.Busy;
                await late.CancelAsync();
            }
            var answer = await question;
            if (answer.Status is not { } status)
            {
                var error = answer.Error ?? ServiceMessage.Of("Error_UnknownCommand");
                (Detail, State) = (T.Of(error), error.Code == "Error_Version" ? ServiceState.OtherVersion : ServiceState.Unreachable);
                return;
            }
            (Status, StatusReadUtc, Detail) = (status, DateTime.UtcNow, "");
            State = status.Problems.Count == 0 ? ServiceState.Well : ServiceState.Attention;
            Updated?.Invoke(this, EventArgs.Empty);
        }
        catch (ServiceUnavailableException ex)
        {
            (Detail, State) = (T.Of(ex), ex.Reason switch
            {
                Unavailable.NotRunning => ServiceState.NotRunning,
                Unavailable.NoRights => ServiceState.NoRights,
                Unavailable.OtherVersion => ServiceState.OtherVersion,
                _ => ServiceState.Unreachable,
            });
        }
        finally
        {
            _gate.Release();
        }
    }
}
