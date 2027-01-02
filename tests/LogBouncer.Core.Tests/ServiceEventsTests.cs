using LogBouncer.Core.Control;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Watching;
using Microsoft.Extensions.Time.Testing;

namespace LogBouncer.Core.Tests;

/// <summary>What the service writes to the Windows Event Log.</summary>
public sealed class ServiceEventsTests
{
    private sealed class FakeLog : IServiceEventLog
    {
        public readonly List<(int Id, ServiceEventLevel Level, string Text)> Entries = [];
        public string? Fails;

        public void Write(ServiceEvent id, ServiceEventLevel level, string text)
        {
            if (Fails is not null) throw new InvalidOperationException(Fails);
            Entries.Add(((int)id, level, text));
        }

        /// <summary>The numbers since the last call.</summary>
        public int[] Take()
        {
            var ids = Entries.Select(e => e.Id).ToArray();
            Entries.Clear();
            return ids;
        }
    }

    private static readonly ServiceMessage Paused = ServiceMessage.Of("Problem_Paused"), Off = ServiceMessage.Of("Problem_FirewallOff", "Public"), NoSites = ServiceMessage.Of("Problem_NoSites");
    private readonly FakeLog _log = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(TestLog.Start));
    private readonly List<string> _failed = [];
    private readonly ServiceEvents _events;

    public ServiceEventsTests() => _events = new ServiceEvents(_log, _time, _failed.Add);

    /// <summary>Scheduled tasks of administrators wait for these numbers.</summary>
    [Fact]
    public void The_numbers_never_change() => Assert.Equal(
        ["Started 1000 Information", "Stopped 1001 Information", "Failed 1002 Error", "Problem 2000 Warning", "Solved 2001 Information", "Brake 2100 Error", "Paused 2101 Warning", "Resumed 2102 Information", "LeftOut 2900 Warning"],
        Enum.GetValues<ServiceEvent>().Select(e => $"{e} {(int)e} {ServiceEvents.LevelOf(e)}"));

    [Fact]
    public void A_problem_is_written_after_five_minutes_and_once()
    {
        _events.Problems([Off]);
        _time.Advance(TimeSpan.FromMinutes(4));
        _events.Problems([Off]);
        Assert.Empty(_log.Entries);
        _time.Advance(TimeSpan.FromMinutes(1));
        _events.Problems([Off]);
        Assert.Contains("profile Public", Assert.Single(_log.Entries).Text);
        _time.Advance(TimeSpan.FromHours(30));
        _events.Problems([Off, NoSites]);
        _events.Problems([NoSites]);
        Assert.StartsWith("Solved: Windows Firewall is off for the profile Public", _log.Entries[1].Text);
        Assert.Equal([2000, 2001], _log.Take());
    }

    [Fact]
    public void A_short_problem_is_not_written_and_neither_is_its_end()
    {
        for (var i = 0; i < 10; i++)
        {
            _events.Problems([Off]);
            _time.Advance(TimeSpan.FromMinutes(4));
            _events.Problems([]);
            _time.Advance(TimeSpan.FromMinutes(4));
        }
        Assert.Empty(_log.Entries);
    }

    [Fact]
    public void The_brake_and_a_pause_are_written_at_once_and_only_with_their_own_numbers()
    {
        _events.Bans(BrakeLevel.Off, false);
        Assert.Empty(_log.Entries);
        _events.Bans(BrakeLevel.KeepExploits, false);
        _events.Bans(BrakeLevel.KeepExploits, false);
        Assert.Equal([2100], _log.Take());
        _events.Bans(BrakeLevel.Full, false);
        _events.Bans(BrakeLevel.Full, true);
        Assert.Equal([2100, 2101], _log.Take());
        _events.Bans(BrakeLevel.Off, true);
        Assert.Empty(_log.Entries); // still nobody is banned
        _events.Bans(BrakeLevel.Off, false);
        Assert.Equal([2102], _log.Take());

        _events.Problems([Paused, ServiceMessage.Of("Problem_BrakeFull"), ServiceMessage.Of("Problem_BrakeKeepExploits")]);
        _time.Advance(TimeSpan.FromHours(1));
        _events.Problems([Paused, ServiceMessage.Of("Problem_BrakeFull"), ServiceMessage.Of("Problem_BrakeKeepExploits")]);
        _events.Problems([]);
        Assert.Empty(_log.Entries);
    }

    [Fact]
    public void Nobody_can_fill_the_event_log()
    {
        ServiceMessage[] Many(int from) => [.. Enumerable.Range(from, 100).Select(i => ServiceMessage.Of("Problem_Site", $"W3SVC{i}", "x"))];
        _events.Problems(Many(0));
        _time.Advance(TimeSpan.FromMinutes(5));
        _events.Problems(Many(0));
        _events.Problems(Many(0));
        Assert.Equal([.. Enumerable.Repeat(2000, 20), 2900], _log.Take());
        _events.Bans(BrakeLevel.Full, false);
        Assert.Equal([2100], _log.Take()); // the brake isn't held back
        _events.Problems([]); // those 20 are solved, but there is no room yet
        Assert.Empty(_log.Entries);
        _time.Advance(TimeSpan.FromHours(1));
        _events.Problems([]);
        Assert.Equal(Enumerable.Repeat(2001, 20), _log.Take()); // none of the 80 that nobody heard of
        _events.Problems([]);
        Assert.Empty(_log.Entries);
    }

    /// <summary>A path or a message from Windows can be long and hold anything.</summary>
    [Fact]
    public void Texts_are_cleaned_and_short()
    {
        _events.Failed("a\r\nb\u202Ec\u001b[2J" + new string('x', 5000));
        var text = Assert.Single(_log.Entries).Text;
        Assert.StartsWith("The service can't run: a??b?c?[2J", text);
        Assert.InRange(text.Length, 100, 1000);
        Assert.DoesNotContain("Event_", text);
    }

    [Fact]
    public void An_event_log_that_fails_stops_nothing_and_is_reported_once()
    {
        _log.Fails = "denied";
        _events.Started("1.2.3");
        _events.Bans(BrakeLevel.Off, true);
        Assert.Equal(["denied"], _failed);
        _log.Fails = null;
        _events.Stopped();
        Assert.Equal([1001], _log.Take());
        _log.Fails = "denied";
        _events.Stopped();
        Assert.Equal(["denied", "denied"], _failed);
    }

    /// <summary>A scheduled task that waits for these numbers must not miss a pause because it was short.</summary>
    [Fact]
    public void A_pause_shorter_than_a_step_is_written_too()
    {
        using var h = new WatcherHarness();
        h.Report = _ => new ServiceEvents(_log, h.Time);
        h.Run();
        h.Ask(ControlCommand.Pause);
        Assert.Equal([2101], _log.Take());
        h.Ask(ControlCommand.Pause);
        Assert.Empty(_log.Entries); // it was paused already
        h.Ask(ControlCommand.Resume);
        Assert.Equal([2102], _log.Take());
        h.Run();
        Assert.Empty(_log.Entries); // nothing twice
    }

    [Fact]
    public void The_service_writes_what_happens()
    {
        using var h = new WatcherHarness();
        h.Report = _ => new ServiceEvents(_log, h.Time);
        h.Run();
        h.Ask(ControlCommand.Pause);
        h.Run();
        Assert.Equal([2101], _log.Take());
        h.Restart();
        h.Run();
        Assert.Equal([2101], _log.Take()); // still paused: whoever starts the server should know
        h.Ask(ControlCommand.Resume);
        h.Run();
        Assert.Equal([2102], _log.Take());
        h.Firewall.State = [Off];
        for (var i = 0; i < 12; i++) h.Run(TimeSpan.FromSeconds(31));
        Assert.Equal([2000], _log.Take());
        h.Firewall.State = [];
        h.Run(TimeSpan.FromSeconds(31));
        Assert.Equal([2001], _log.Take());
    }
}
