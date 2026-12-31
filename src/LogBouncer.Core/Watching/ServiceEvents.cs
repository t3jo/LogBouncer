using LogBouncer.Core.Control;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Watching;

/// <summary>
/// The numbers of LogBouncer's entries in the Windows Event Log. Scheduled tasks and other programs react to them, so a number
/// never changes its meaning. 3000 to 3999 are kept for bans, 4000 to 4999 for alarms about the server.
/// </summary>
public enum ServiceEvent
{
    Started = 1000,
    Stopped = 1001,

    /// <summary>The service can't run.</summary>
    Failed = 1002,
    Problem = 2000,
    Solved = 2001,
    Brake = 2100,
    Paused = 2101,

    /// <summary>New bans again, after the brake or a pause.</summary>
    Resumed = 2102,

    /// <summary>Too many entries in an hour. The next problems aren't written.</summary>
    LeftOut = 2900,
}

public enum ServiceEventLevel { Information, Warning, Error }

public interface IServiceEventLog
{
    /// <summary>Throws when it can't be written.</summary>
    void Write(ServiceEvent id, ServiceEventLevel level, string text);
}

/// <summary>Decides what is written to the Windows Event Log, and when. Not being able to write never stops the service.</summary>
/// <param name="failed">Told why an entry couldn't be written, when the reason is new.</param>
public sealed class ServiceEvents(IServiceEventLog log, TimeProvider time, Action<string>? failed = null)
{
    /// <summary>Shorter problems aren't worth a message, such as a log that is locked for a moment.</summary>
    public static readonly TimeSpan ProblemAfter = TimeSpan.FromMinutes(5);

    /// <summary>For problems only. Nobody may fill the event log by causing one again and again.</summary>
    public const int MostPerHour = 20;

    private const int LongestText = 1000;

    private readonly Dictionary<ServiceMessage, DateTimeOffset> _since = [];
    private readonly HashSet<ServiceMessage> _written = [];
    private readonly Queue<DateTimeOffset> _lastHour = [];
    private bool _isLeavingOut, _wasPaused;
    private BrakeLevel _brake;
    private string? _error;

    public void Started(string version) => Write(ServiceEvent.Started, ServiceMessage.Of("Event_Started", version));
    public void Stopped() => Write(ServiceEvent.Stopped, ServiceMessage.Of("Event_Stopped"));
    public void Failed(string reason) => Write(ServiceEvent.Failed, ServiceMessage.Of("Event_Failed", reason));

    /// <summary>Written at once. The brake is no reason to hold back: whoever caused it may cause problems too.</summary>
    public void Bans(BrakeLevel brake, bool isPaused)
    {
        if (brake > _brake) Write(ServiceEvent.Brake, ServiceMessage.Of("Problem_Brake" + brake));
        if (isPaused && !_wasPaused) Write(ServiceEvent.Paused, ServiceMessage.Of("Problem_Paused"));
        if (brake == BrakeLevel.Off && !isPaused && (_brake != BrakeLevel.Off || _wasPaused)) Write(ServiceEvent.Resumed, ServiceMessage.Of("Event_Resumed"));
        (_brake, _wasPaused) = (brake, isPaused);
    }

    /// <summary>What is wrong now. Each problem is written once, and again when it is solved.</summary>
    public void Problems(IReadOnlyCollection<ServiceMessage> problems)
    {
        var now = time.GetUtcNow();
        foreach (var solved in _since.Keys.Except(problems).ToArray())
        {
            // When its entry has to wait, the problem stays on the list until there is room.
            if (_written.Contains(solved) && !WriteLimited(ServiceEvent.Solved, ServiceMessage.Of("Event_Solved") with { Inner = solved })) continue;
            _written.Remove(solved);
            _since.Remove(solved);
        }
        foreach (var problem in problems)
        {
            // They have numbers of their own.
            if (problem.Code is "Problem_Paused" or "Problem_BrakeKeepExploits" or "Problem_BrakeFull") continue;
            _since.TryAdd(problem, now);
            if (now - _since[problem] >= ProblemAfter && !_written.Contains(problem) && WriteLimited(ServiceEvent.Problem, problem)) _written.Add(problem);
        }
    }

    private bool WriteLimited(ServiceEvent id, ServiceMessage message)
    {
        var now = time.GetUtcNow();
        while (_lastHour.TryPeek(out var first) && now - first >= TimeSpan.FromHours(1)) _lastHour.Dequeue();
        if (_lastHour.Count >= MostPerHour)
        {
            if (!_isLeavingOut) Write(ServiceEvent.LeftOut, ServiceMessage.Of("Event_LeftOut", $"{MostPerHour}"));
            _isLeavingOut = true;
            return false;
        }
        _isLeavingOut = false;
        _lastHour.Enqueue(now);
        Write(id, message);
        return true;
    }

    private void Write(ServiceEvent id, ServiceMessage message)
    {
        try
        {
            log.Write(id, LevelOf(id), Printable.Clean(message.ToString(), LongestText));
            _error = null;
        }
        catch (Exception ex)
        {
            if (_error != ex.Message) failed?.Invoke(ex.Message);
            _error = ex.Message;
        }
    }

    internal static ServiceEventLevel LevelOf(ServiceEvent id) => id switch
    {
        ServiceEvent.Failed or ServiceEvent.Brake => ServiceEventLevel.Error,
        ServiceEvent.Problem or ServiceEvent.Paused or ServiceEvent.LeftOut => ServiceEventLevel.Warning,
        _ => ServiceEventLevel.Information,
    };
}
