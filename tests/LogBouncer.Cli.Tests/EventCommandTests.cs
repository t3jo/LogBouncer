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

    /// <summary>Whoever installs, attacks or is made an administrator chooses these texts, and paths hold names of people.</summary>
    private sealed class Planted : IEventLogs
    {
        private static readonly string[] Names = ["TargetSid", "MemberSid", "MemberName", "ServiceName", "ImagePath", "New Value", "Threat Name", "Path", "Detection User", "Process Name", "ClientIP", "IPString", "IpAddress", "TargetUserName"];

        public EventLogInfo Look(string log) => new(EventLogState.Ready, 1, 100);
        public DateTime? TimeOf(string log, long record) => DateTime.UtcNow.AddDays(-2);

        public IEnumerable<RawEvent> Read(string log, IReadOnlyList<int> ids, long after, DateTime? sinceUtc) => ids.Select((id, i) => new RawEvent(i + 1, DateTime.UtcNow.AddMinutes(-5), id,
            id switch { 1033 => "MsiInstaller", 1316 => "ASP.NET 4.0.30319.0", 7045 => "Service Control Manager", 18456 => "MSSQLSERVER", _ => "Microsoft-Windows-Eventlog" },
            id switch
            {
                1033 => [.. new[] { "secret 203.0.113.7", "secret", "secret", "0", "secret" }.Select(v => KeyValuePair.Create("", v))],
                1316 => [.. new[] { "4009", "secret", "secret", "secret", "secret", "secret", "secret", "50204", "secret 203.0.113.7" }.Select(v => KeyValuePair.Create("", v))],
                _ => [.. Names.Select(n => KeyValuePair.Create(n, n == "TargetSid" ? "S-1-5-32-544" : @"C:\Users\secret\Exclusions\203.0.113.7"))],
            }) { UserSid = "S-1-5-21-secret" });
    }

    [Fact]
    public void The_report_names_nobody()
    {
        CommandLine.EventLogs = new Planted();
        var (code, output, _) = Run("events");
        Assert.Equal(CommandLine.Ok, code);
        Assert.Matches(@"Software installed by other accounts \(MSI\) +1\r?\n", output);
        Assert.Matches(@"New services in other folders +1\r?\n", output);
        Assert.Matches(@"Accounts added to Administrators +1\r?\n", output);
        Assert.Matches(@"key was probably right +1\r?\n", output);
        Assert.Matches(@"Exclusions added +1\r?\n", output);
        Assert.DoesNotContain("secret", output);
        Assert.DoesNotContain("S-1-5", output);
        Assert.DoesNotContain("Users", output);
        Assert.DoesNotMatch(Address(), output);
    }

    [Fact]
    public void Everything_that_is_counted_has_a_text() =>
        Assert.Equal(Enum.GetValues<LogBouncer.Core.Scanning.HostCount>().Length, Enum.GetValues<LogBouncer.Core.Scanning.HostCount>().Select(CommandLine.TextOf).Distinct().Count());

    [Fact]
    public void Events_says_what_it_could_not_read()
    {
        CommandLine.EventLogs = new Logs { Fails = "Access is denied." };
        var (code, output, _) = Run("events", "--since", "7d");
        Assert.Equal(CommandLine.Failed, code);
        Assert.Contains("Could not be read, or not all of it: Access is denied.", output);
        Assert.DoesNotContain("Failed sign-ins  ", output); // no zero that nobody counted
        Assert.Contains("Could not be read: Access is denied.", output);
        Assert.DoesNotContain("Software installed", output);
        Assert.Equal(CommandLine.Usage, Run("events", "--what").Code);
        Assert.Equal(CommandLine.Usage, Run("events", "--since").Code);
    }

    [GeneratedRegex(@"\d+\.\d+\.\d+\.\d+")]
    private static partial Regex Address();
}
