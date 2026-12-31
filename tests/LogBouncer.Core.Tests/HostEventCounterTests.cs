using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Scanning;

namespace LogBouncer.Core.Tests;

/// <summary>Counting what happens to the server itself. The entries are made up, with values in the places that Windows uses.</summary>
public sealed class HostEventCounterTests
{
    private const string Defender = "Microsoft-Windows-Windows Defender/Operational", System = "S-1-5-18", Person = "S-1-5-21-1-2-3-1001";

    private readonly FakeEventLogs _logs = new();

    private void Add(string log, int id, string provider, string? sid = null, params (string Name, string Value)[] values)
    {
        if (!_logs.Logs.TryGetValue(log, out var entries)) _logs.Logs[log] = entries = [];
        entries.Add(new RawEvent(entries.Count + 1, TestLog.Start.AddMinutes(entries.Count), id, provider, [.. values.Select(v => KeyValuePair.Create(v.Name, v.Value))]) { UserSid = sid });
    }

    private void Install(string status, string? sid, string provider = "MsiInstaller") => Add("Application", 1033, provider, sid, ("", "Tool"), ("", "1.0"), ("", "1033"), ("", status), ("", "Maker"));
    private void Service(string path, string provider = "Service Control Manager") => Add("System", 7045, provider, System, ("ServiceName", "x"), ("ImagePath", path));

    private Dictionary<HostCount, long> Count(DateTime? since = null) => new HostEventCounter(_logs, [@"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)"]).Count(since)
        .SelectMany(r => r.Counts).Where(c => c.Count > 0).ToDictionary(c => c.What, c => c.Count);

    [Fact]
    public void Installations_are_told_apart_by_the_account_in_the_header()
    {
        Install("0", System);
        Install("3010", System); // Windows has to restart
        Install("0", Person);
        Install("0", null);
        Install("1603", System);
        Install("0", System, "Somebody else");
        Add("Application", 1033, "MsiInstaller", System, ("", "too few values"));
        Assert.Equal(new() { [HostCount.InstalledBySystem] = 2, [HostCount.InstalledByOthers] = 2, [HostCount.InstallFailed] = 1 }, Count());
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\svc.exe -k x", HostCount.ServiceInUsualFolder)]
    [InlineData(@"""C:\Program Files\Tool\tool.exe"" --run", HostCount.ServiceInUsualFolder)]
    [InlineData(@"c:\program files (x86)\tool\tool.exe", HostCount.ServiceInUsualFolder)]
    [InlineData(@"system32\drivers\wd\KslD.sys", HostCount.ServiceInUsualFolder)]
    [InlineData(@"\SystemRoot\System32\drivers\x.sys", HostCount.ServiceInUsualFolder)]
    [InlineData(@"\??\C:\Windows\x.sys", HostCount.ServiceInUsualFolder)]
    [InlineData(@"%SystemRoot%\x.exe", HostCount.ServiceInUsualFolder)]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MpDefenderCoreService.exe", HostCount.ServiceOfDefender)]
    [InlineData(@"C:\ProgramData\x.exe", HostCount.ServiceElsewhere)]
    [InlineData(@"C:\Users\Public\x.exe", HostCount.ServiceElsewhere)]
    [InlineData(@"C:\Windows2\x.exe", HostCount.ServiceElsewhere)]
    [InlineData(@"C:\Windows\..\Users\Public\x.exe", HostCount.ServiceElsewhere)]
    [InlineData(@"x.exe C:\Windows\System32\y.exe", HostCount.ServiceElsewhere)]
    [InlineData("", HostCount.ServiceElsewhere)]
    public void Services_are_told_apart_by_their_folder(string path, HostCount expected)
    {
        Service(path);
        Service(path, "Somebody else");
        Assert.Equal(new() { [expected] = 1 }, Count());
    }

    [Fact]
    public void Accounts_logs_and_Defender()
    {
        foreach (var group in new[] { "S-1-5-32-544", "S-1-5-32-555", "S-1-5-32-580", "S-1-5-32-545" }) Add("Security", 4732, "x", null, ("TargetSid", group));
        Add("Security", 1102, "Microsoft-Windows-Eventlog");
        Add("System", 104, "Microsoft-Windows-Eventlog");
        Add("System", 104, "Somebody else");
        foreach (var id in new[] { 1116, 1117, 5001 }) Add(Defender, id, "x");
        Add(Defender, 5007, "x", null, ("New Value", @"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0"));
        Add(Defender, 5007, "x", null, ("Old Value", @"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0"), ("New Value", "")); // removed
        Add(Defender, 5007, "x", null, ("New Value", "Default\\SpyNetReporting = 0x2"));
        Assert.Equal(new()
        {
            [HostCount.AddedToAdministrators] = 1, [HostCount.AddedToRemoteUsers] = 2, [HostCount.SecurityLogCleared] = 1, [HostCount.LogCleared] = 1,
            [HostCount.MalwareFound] = 1, [HostCount.MalwareActedOn] = 1, [HostCount.ProtectionOff] = 1, [HostCount.ExclusionAdded] = 1,
        }, Count());
    }

    [Theory]
    [InlineData("4009", "50203", HostCount.ViewStateWrongKey)]
    [InlineData("4009", "50204", HostCount.ViewStateRightKey)]
    [InlineData("4009", "50202", HostCount.ViewStateOther)]
    [InlineData("4005", "50203", null)] // a ticket of a sign-in form, no ViewState
    public void Refused_ViewState_by_its_detail(string code, string detail, HostCount? expected)
    {
        Add("Application", 1316, "ASP.NET 4.0.30319.0", null, [("", code), .. Enumerable.Repeat(("", "x"), 6), ("", detail), ("", "x")]);
        Add("Application", 1316, "Somebody else", null, [("", code), .. Enumerable.Repeat(("", "x"), 6), ("", detail), ("", "x")]);
        Assert.Equal(expected is { } what ? new() { [what] = 1 } : [], Count());
    }

    [Fact]
    public void Only_since_the_given_time()
    {
        for (var i = 0; i < 5; i++) Install("0", System);
        _logs.StartsTooEarly = true;
        Assert.Equal(2, Count(TestLog.Start.AddMinutes(3))[HostCount.InstalledBySystem]);
    }

    /// <summary>A zero means that the log was read and holds nothing.</summary>
    [Fact]
    public void A_log_that_was_not_read_has_no_numbers()
    {
        Install("0", System);
        _logs.States[Defender] = EventLogState.Off;
        _logs.Fails["Security"] = "denied";
        var reports = new HostEventCounter(_logs).Count(null).ToDictionary(r => r.Log);
        Assert.Equal((EventLogState.Off, 0), (reports[Defender].State, reports[Defender].Counts.Count));
        Assert.Equal(("denied", 0), (reports["Security"].Error, reports["Security"].Counts.Count));
        Assert.Equal(6, reports["Application"].Counts.Count);
        Assert.Equal(TestLog.Start, reports["Application"].OldestUtc);
    }

    [Fact]
    public void Everything_is_counted_in_exactly_one_log()
    {
        var all = new HostEventCounter(_logs).Count(null).SelectMany(r => r.Counts).Select(c => c.What).ToArray();
        Assert.Equal(Enum.GetValues<HostCount>().Order(), all.Order());
    }
}
