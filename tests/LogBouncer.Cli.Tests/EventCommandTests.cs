using System.Text.RegularExpressions;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;

namespace LogBouncer.Cli.Tests;

public sealed partial class EventCommandTests : IDisposable
{
    private readonly IEventLogs _real = CommandLine.EventLogs;

    public void Dispose() => CommandLine.EventLogs = _real;

    private sealed class Logs : IEventLogs
    {
        public string? Fails;

        public EventLogInfo Look(string log) => Fails is not null ? throw new UnauthorizedAccessException(Fails)
            : log switch { "Security" => new(EventLogState.Ready, 1, 50), "OpenSSH/Operational" => new(EventLogState.Missing), "Application" => new(EventLogState.Off), _ => new(EventLogState.Ready, 1, 0) };

        public IEnumerable<RawEvent> Read(string log, IReadOnlyList<int> ids, long after, DateTime? sinceUtc) => Enumerable.Range(1, 50).Select(i =>
            new RawEvent(i, DateTime.UtcNow.AddMinutes(-5), 4625, "x", [new("TargetUserName", "secret"), new("SubStatus", "0xc0000064"), new("LogonType", "3"), new("IpAddress", i == 50 ? "-" : "203.0.113.7")]));

        public DateTime? TimeOf(string log, long record) => DateTime.UtcNow.AddDays(-2);
    }

    private static (int Code, string Out, string Error) Run(params string[] args)
    {
        var (output, error) = (new StringWriter(), new StringWriter());
        return (CommandLine.Run(args, output, error), output.ToString(), error.ToString());
    }

    [Fact]
    public void Events_shows_numbers_without_addresses_and_names()
    {
        CommandLine.EventLogs = new Logs();
        var (code, output, _) = Run("events");
        Assert.Equal(CommandLine.Ok, code);
        Assert.Matches(@"Failed sign-ins +50", output);
        Assert.Contains("entries with 4 values: 1", output);
        Assert.Contains("unknown-user: 49", output);
        Assert.Matches(@"logon-guess +49 +1 +1 +1", output);
        Assert.Contains("doesn't exist here", output);
        Assert.Contains("switched off", output);
        Assert.DoesNotContain("secret", output);
        Assert.DoesNotMatch(Address(), output);
    }

    [Fact]
    public void Events_says_what_it_could_not_read()
    {
        CommandLine.EventLogs = new Logs { Fails = "Access is denied." };
        var (code, output, _) = Run("events", "--since", "7d");
        Assert.Equal(CommandLine.Failed, code);
        Assert.Contains("Could not be read, or not all of it: Access is denied.", output);
        Assert.DoesNotContain("Failed sign-ins  ", output); // no zero that nobody counted
        Assert.Equal(CommandLine.Usage, Run("events", "--what").Code);
        Assert.Equal(CommandLine.Usage, Run("events", "--since").Code);
    }

    [GeneratedRegex(@"\d+\.\d+\.\d+\.\d+")]
    private static partial Regex Address();
}
