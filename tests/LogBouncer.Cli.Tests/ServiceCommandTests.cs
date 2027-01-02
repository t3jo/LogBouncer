using LogBouncer.Core.Control;
using LogBouncer.Core.Following;
using LogBouncer.Core.Storage;
using LogBouncer.Windows;

namespace LogBouncer.Cli.Tests;

/// <summary>One class, so its tests don't run at the same time: they share the replaced service.</summary>
public sealed class ServiceCommandTests : IDisposable
{
    private readonly Func<ControlRequest, CancellationToken, ControlResponse> _real = CommandLine.Service;
    private ControlRequest? _asked;

    public void Dispose() => CommandLine.Service = _real;

    private (int Code, string Out, string Error) Run(ControlResponse answer, params string[] args)
    {
        CommandLine.Service = (request, _) => { _asked = request; return answer; };
        var (output, error) = (new StringWriter(), new StringWriter());
        var code = CommandLine.Run(args, output, error);
        return (code, output.ToString(), error.ToString());
    }

    private static readonly DateTime Start = new(2026, 12, 9, 10, 0, 0, DateTimeKind.Utc);
    private static readonly ControlResponse Bans = new()
    {
        Bans = new BanList(3, [new BanEntry("203.0.113.7", false, "nemesiis-strong", "exploit", Start, Start.AddHours(24), "W3SVC1", "GET /order/1234567/WinSxS -> 404", null)]),
    };

    [Fact]
    public void Status_shows_problems_and_counts()
    {
        var status = new ServiceStatus
        {
            Version = "0.2.0", StartedUtc = Start, Problems = [ServiceMessage.Plain("Windows Firewall is off.")], PausedSinceUtc = null, PauseReason = null, Brake = "Off",
            Sites = [new SiteStatus("W3SVC1", @"C:\logs\W3SVC1", Start, [new SiteBinding("https", "shop.example.net", 443)])], Requests = 1234567, EnforcedRules = [], ObservedRules = 19, ActiveBans = 0, BansToday = 0,
            EventSources = [new EventSourceStatus("rdp", "Rdp/Operational", EventLogState.Ready, Start, 4321, 7, null), new EventSourceStatus("ssh", "OpenSSH/Operational", EventLogState.Missing, null, 0, 0, null),
                new EventSourceStatus("sql", "Application", EventLogState.Ready, null, 0, 0, "denied")],
            ObservedToday = 12, WaitingBans = 0, ProtectedNames = [new ProtectedName("office.example.com", ["203.0.113.7"])], Skipped = [new SkippedBan("10.0.0.5", "flood-burst", Skip.OwnAddress, Start, 40)],
        };
        var (code, output, _) = Run(new ControlResponse { Status = status }, "status");
        Assert.Equal(CommandLine.Ok, code);
        Assert.Contains("- Windows Firewall is off.", output);
        Assert.Contains("Rules that ban:   none", output);
        Assert.Contains("1,234,567", output);
        Assert.Contains("office.example.com (203.0.113.7)", output);
        Assert.Contains("the server's own address", output);
        Assert.DoesNotContain("shop.example.net", output); // this output gets passed on
        Assert.Matches(@"rdp +2026-12-09 10:00:00 +4,321 +7 +Rdp/Operational", output);
        Assert.Contains("OpenSSH/Operational (not on this computer)", output);
        Assert.Contains("Application (can't be read)", output);
        Assert.Contains("All is well", Run(new ControlResponse { Status = status with { Problems = [] } }, "status").Out);
    }

    [Fact]
    public void Bans_pass_on_the_options_and_can_be_masked()
    {
        var (code, output, _) = Run(Bans, "bans", "--observed", "--since", "2026-12-09", "--top", "1");
        Assert.Equal(CommandLine.Ok, code);
        Assert.Equal((true, Start.Date, 1), (_asked!.Observed, _asked.SinceUtc, _asked.Top));
        Assert.Contains("203.0.113.7", output);
        Assert.Contains("1 of 3", output);
        foreach (var masked in new[] { Run(Bans, "bans", "--mask").Out, Run(Bans, "bans", "--mask", "--json").Out })
        {
            Assert.DoesNotContain("203.0.113.7", masked);
            Assert.DoesNotContain("1234567", masked);
            Assert.Contains("nemesiis-strong", masked);
        }
    }

    [Fact]
    public void Changes_are_sent_and_answered()
    {
        Assert.Equal((CommandLine.Ok, "done" + Environment.NewLine, ""), Run(new ControlResponse { Message = ServiceMessage.Plain("done") }, "unban", "203.0.113.7"));
        Assert.Equal((ControlCommand.Unban, "203.0.113.7"), (_asked!.Command, _asked.Ip));
        Run(new ControlResponse { Message = ServiceMessage.Plain("done") }, "unban", "--all");
        Assert.Equal(ControlCommand.UnbanAll, _asked.Command);
        Run(new ControlResponse { Message = ServiceMessage.Plain("done") }, "pause");
        Assert.Equal(ControlCommand.Pause, _asked.Command);
        Run(new ControlResponse { Message = ServiceMessage.Plain("done") }, "resume");
        Assert.Equal(ControlCommand.Resume, _asked.Command);
    }

    [Fact]
    public void Ban_passes_on_length_and_note()
    {
        var done = new ControlResponse { Message = ServiceMessage.Of("Done_Banned", "203.0.113.7", "7d") };
        Assert.Contains("203.0.113.7 is banned for 7d.", Run(done, "ban", "203.0.113.7", "--for", "7d", "--note", "calls all day").Out);
        Assert.Equal((ControlCommand.Ban, "203.0.113.7", 7L * 86400, "calls all day"), (_asked!.Command, _asked.Ip, _asked.Seconds, _asked.Note));
        Run(done, "ban", "203.0.113.7");
        Assert.Equal(86400, _asked.Seconds);
        _asked = null;
        foreach (var args in new string[][] { ["ban"], ["ban", "nonsense"], ["ban", "203.0.113.7", "--for", "2y"], ["ban", "203.0.113.7", "--for", "366d"], ["ban", "203.0.113.7", "--for", "30s"], ["ban", "--for", "1h"] })
            Assert.Equal(CommandLine.Usage, Run(done, args).Code);
        Assert.Null(_asked);
    }

    [Fact]
    public void Failures_and_wrong_usage()
    {
        Assert.Equal((CommandLine.Failed, "", "broken" + Environment.NewLine), Run(new ControlResponse { Error = ServiceMessage.Plain("broken") }, "status"));
        _asked = null;
        foreach (var args in new string[][] { ["unban"], ["unban", "nonsense"], ["unban", "--al"], ["bans", "--what"], ["bans", "--top", "0"], ["status", "now"] })
            Assert.Equal(CommandLine.Usage, Run(new ControlResponse(), args).Code);
        Assert.Null(_asked);
        CommandLine.Service = (_, _) => throw new ServiceUnavailableException(Unavailable.NotRunning);
        var error = new StringWriter();
        Assert.Equal(CommandLine.Failed, CommandLine.Run(["status"], new StringWriter(), error));
        Assert.Contains("isn't running", error.ToString());
    }
}
