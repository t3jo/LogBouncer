using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Xml.Linq;
using LogBouncer.Core.Control;
using LogBouncer.Core.Following;
using LogBouncer.Core.Net;
using Microsoft.Extensions.Logging.Abstractions;

namespace LogBouncer.Windows.Tests;

public sealed class WindowsTests : IDisposable
{
    private readonly TempFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    // --- IIS

    private static (string[] Folders, List<string> Warnings) Sites(string inner)
    {
        var list = IisSites.Parse(XDocument.Parse($"<configuration><system.applicationHost>{inner}</system.applicationHost></configuration>"), []);
        return ([.. list.Folders.Select(f => f.Site + "=" + f.Path)], [.. list.Warnings.Select(w => w.ToString())]);
    }

    private static string Site(int id, string logFile = "", string protocol = "http") =>
        $"<site name=\"Site {id}\" id=\"{id}\">{logFile}<bindings><binding protocol=\"{protocol}\" bindingInformation=\"*:80:\" /></bindings></site>";

    [Fact]
    public void Finds_log_folders_with_defaults_and_overrides()
    {
        var (folders, warnings) = Sites("<sites>" + Site(1) + Site(2, """<logFile directory="D:\logs" />""") + Site(3, protocol: "ftp")
            + """<siteDefaults><logFile logFormat="W3C" directory="%SystemDrive%\weblogs" /></siteDefaults></sites>""");
        var drive = Environment.GetEnvironmentVariable("SystemDrive");
        Assert.Equal([$@"W3SVC1={drive}\weblogs\W3SVC1", @"W3SVC2=D:\logs\W3SVC2"], folders);
        Assert.Empty(warnings);
    }

    [Fact]
    public void Finds_the_names_of_a_site()
    {
        static string Binding(string protocol, string information) => $"<binding protocol=\"{protocol}\" bindingInformation=\"{information}\" />";
        var config = XDocument.Parse("<configuration><system.applicationHost><sites><site name=\"Shop\" id=\"1\"><bindings>" + Binding("http", "*:80:www.example.com")
            + Binding("https", "192.0.2.5:443:www.example.com") + Binding("http", "*:8080:") + Binding("http", ":81:") + Binding("https", "192.0.2.5:443:") + Binding("http", "[2001:db8::5]:80:")
            + Binding("ftp", "*:21:files.example.com") + Binding("net.tcp", "808:*") + Binding("http", "nonsense") + Binding("http", "*:x:www.example.com")
            + "</bindings></site></sites></system.applicationHost></configuration>");
        Assert.Equal([new("http", "www.example.com", 80), new("https", "www.example.com", 443), new("http", null, 8080), new("http", null, 81), new("https", "192.0.2.5", 443), new("http", "[2001:db8::5]", 80)],
            Assert.Single(IisSites.Parse(config, []).Folders).Bindings);
    }

    [Fact]
    public void Warns_about_sites_whose_log_cant_be_read()
    {
        var (folders, warnings) = Sites("<sites>" + Site(1, """<logFile enabled="false" />""") + Site(2, """<logFile logFormat="IIS" />""")
            + Site(3, """<logFile logTargetW3C="ETW" />""") + Site(4, """<logFile logTargetW3C="File,ETW" />""") + "</sites>");
        Assert.Single(folders);
        Assert.Equal(3, warnings.Count);
        Assert.Contains("Site 1 (W3SVC1) writes no log", warnings[0]);
    }

    [Theory]
    [InlineData("""<globalModules><add name="StaticFileModule" /></globalModules>""", 1)]
    [InlineData("""<globalModules><add name="HttpLoggingModule" /><add name="StaticFileModule" /></globalModules>""", 0)]
    [InlineData("", 0)]
    public void Warns_when_IIS_has_no_logging_installed(string modules, int warnings)
    {
        var config = XDocument.Parse($"<configuration><system.applicationHost><sites>{Site(1)}</sites></system.applicationHost><system.webServer>{modules}</system.webServer></configuration>");
        var list = IisSites.Parse(config, []);
        Assert.Single(list.Folders);
        Assert.Equal(warnings, list.Warnings.Count(w => w.ToString().Contains("HTTP Logging")));
    }

    [Fact]
    public void One_log_for_all_sites()
    {
        Assert.Equal([@"W3SVC=D:\all\W3SVC"], Sites("""<log centralLogFileMode="CentralW3C"><centralW3CLogFile enabled="true" directory="D:\all" /></log>""").Folders);
        Assert.Single(Sites("""<log centralLogFileMode="CentralBinary" />""").Warnings);
    }

    [Fact]
    public void Shared_configuration_and_missing_IIS_are_reported()
    {
        Assert.Contains("isn't installed", Assert.Single(new IisSites(_folder.Dir).Read().Warnings).ToString());
        File.WriteAllText(_folder.Path("applicationHost.config"), "<configuration />");
        File.WriteAllText(_folder.Path("redirection.config"), """<configuration><configurationRedirection enabled="true" path="\\server\share" /></configuration>""");
        Assert.Contains("shared configuration", Assert.Single(new IisSites(_folder.Dir).Read().Warnings).ToString());
    }

    // --- addresses and administrators

    [Fact]
    public void Own_addresses_include_loopback()
    {
        var read = new NetworkAddresses().Read();
        Assert.Contains(IPAddress.Loopback, read.Own);
        Assert.DoesNotContain(IPAddress.Any, read.Infrastructure);
    }

    [Fact]
    public void Rdp_address_comes_from_the_address_field_only()
    {
        static string Event(string address, string user) => $"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>21</EventID></System>
            <UserData><EventXML xmlns="Event_NS"><User>{user}</User><SessionID>2</SessionID><Address>{address}</Address></EventXML></UserData></Event>
            """;
        Assert.Equal(IPAddress.Parse("203.0.113.7"), RdpAdmins.AddressIn(Event("203.0.113.7", @"PC\198.51.100.9")));
        Assert.Null(RdpAdmins.AddressIn(Event("LOCAL", @"PC\198.51.100.9")));
    }

    [Fact]
    public async Task Names_are_looked_up_through_windows()
    {
        Assert.Contains(await new DnsLookup().LookupAsync("localhost", default), IPAddress.IsLoopback);
        await Assert.ThrowsAnyAsync<Exception>(() => new DnsLookup().LookupAsync("does-not-exist.invalid", default));
    }

    [Fact]
    public Task The_dns_cache_of_windows_can_be_cleared() => new DnsLookup().ForgetAsync(default);

    // --- folder

    [Fact]
    public void Only_administrators_and_system_may_enter_the_folder()
    {
        var security = SecureFolder.Security();
        Assert.True(SecureFolder.IsClosed(security));
        var sids = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Select(r => r.IdentityReference.Value).Order();
        Assert.Equal(["S-1-5-18", "S-1-5-32-544"], sids);
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.Read, AccessControlType.Allow));
        Assert.False(SecureFolder.IsClosed(security));
    }

    [Fact]
    public void A_folder_somebody_else_prepared_is_refused()
    {
        if (IsElevated) return; // then the folder's owner is Administrators
        Assert.Throws<UnauthorizedAccessException>(() => SecureFolder.Ensure(_folder.Dir));
    }

    /// <summary>Permissions that work without administrator rights: only this user, nothing inherited.</summary>
    private static DirectorySecurity OnlyMe()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(Me, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    /// <summary>Whom the folder lets in. Not its text form: Windows can add the mark "AI" to that, which changes nobody's rights.</summary>
    private static string[] Access(DirectoryInfo folder) => [.. folder.GetAccessControl(AccessControlSections.Access).GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
        .Select(r => $"{r.AccessControlType} {r.IdentityReference} {r.FileSystemRights} {r.InheritanceFlags} {r.PropagationFlags} {r.IsInherited}")];

    [Fact]
    public void A_folder_with_trusted_content_is_closed()
    {
        var folder = new DirectoryInfo(_folder.Dir);
        File.WriteAllText(_folder.Path("settings.json"), "{ }");
        SecureFolder.Close(folder, OnlyMe(), _ => true);
        Assert.True(folder.GetAccessControl(AccessControlSections.Access).AreAccessRulesProtected);
    }

    [Fact]
    public void What_is_added_while_the_folder_is_being_closed_is_refused_also_the_next_time()
    {
        var folder = new DirectoryInfo(_folder.Dir);
        File.WriteAllText(_folder.Path("settings.json"), "{ }");
        var before = Access(folder);
        var isPlanted = false; // the owner of the planted file is this user as well, so the test says when to distrust
        Assert.Throws<UnauthorizedAccessException>(() => SecureFolder.Close(folder, OnlyMe(), _ => !isPlanted, () =>
        {
            File.WriteAllText(_folder.Path("planted.json"), "{ }");
            isPlanted = true;
        }));
        Assert.Equal(before, Access(folder));
        Assert.False(folder.GetAccessControl(AccessControlSections.Access).AreAccessRulesProtected);
        Assert.Throws<UnauthorizedAccessException>(() => SecureFolder.Close(folder, OnlyMe(), _ => !isPlanted));
        Assert.Equal(before, Access(folder));
    }

    // --- pipe

    private static SecurityIdentifier Me => WindowsIdentity.GetCurrent().User!;
    private static bool IsElevated => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    private static string PipeName() => "logbouncer-test-" + Guid.NewGuid().ToString("N");

    private static ControlPipeServer Server(string name) => new(name, (r, _) => Task.FromResult(new ControlResponse { Message = ServiceMessage.Plain($"{r.Command} {r.Ip}") }), NullLogger.Instance) { AlsoAllow = Me };

    [Fact]
    public void The_pipe_lets_in_administrators_and_system_but_nobody_over_the_network()
    {
        var rules = ControlPipeServer.Security().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToArray();
        Assert.Equal(["S-1-5-18", "S-1-5-32-544"], rules.Where(r => r.AccessControlType == AccessControlType.Allow).Select(r => r.IdentityReference.Value).Order());
        Assert.Equal("S-1-5-2", Assert.Single(rules, r => r.AccessControlType == AccessControlType.Deny).IdentityReference.Value);
    }

    [Fact]
    public async Task Requests_are_answered_also_after_a_client_sent_rubbish()
    {
        // A client that waits to connect keeps a thread of the pool. Here the server shares the pool with 8 of them,
        // and on a machine with few cores they would leave it none. The real service is a process of its own.
        ThreadPool.GetMinThreads(out var workers, out var ports);
        Assert.True(ThreadPool.SetMinThreads(Math.Max(workers, 32), ports));
        var name = PipeName();
        using var stop = new CancellationTokenSource();
        var run = Server(name).RunAsync(stop.Token);
        for (var i = 0; i < 200; i++) // often enough for one to hang up before the server waits for it
        {
            using var rubbish = new NamedPipeClientStream(".", name, PipeDirection.InOut);
            rubbish.Connect(5000);
            if (i % 2 != 0) continue;
            // The service hangs up after the first 4 bytes.
            try { rubbish.Write(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\n\r\n")); }
            catch (IOException) { }
        }
        var client = new ControlPipeClient(name) { AlsoTrust = Me };
        var answers = await Task.WhenAll(Enumerable.Range(0, 8).Select(i => client.AskAsync(new ControlRequest { Command = ControlCommand.Unban, Ip = $"203.0.113.{i}" }, default)));
        Assert.Equal(Enumerable.Range(0, 8).Select(i => $"Unban 203.0.113.{i}"), answers.Select(a => a.Message!.ToString()));
        await stop.CancelAsync();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task A_program_posing_as_the_service_gets_nothing()
    {
        if (IsElevated) return; // then the pipe's owner may be Administrators
        var name = PipeName();
        using var stop = new CancellationTokenSource();
        var run = Server(name).RunAsync(stop.Token);
        var error = await Assert.ThrowsAsync<ServiceUnavailableException>(() => new ControlPipeClient(name).AskAsync(new ControlRequest(), default));
        Assert.Contains("Another program", error.Message);
        await stop.CancelAsync();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task Says_when_the_service_isnt_running()
    {
        var error = await Assert.ThrowsAsync<ServiceUnavailableException>(() => new ControlPipeClient(PipeName()).AskAsync(new ControlRequest(), default));
        Assert.Contains("isn't running", error.Message);
    }

    // --- firewall, reading only

    [Theory]
    [InlineData("203.0.113.7/255.255.255.255,2001:db8:1:2::/64", "203.0.113.7 2001:db8:1:2::/64")]
    [InlineData("203.0.113.7,203.0.113.8/32", "203.0.113.7 203.0.113.8")]
    [InlineData("*", "*")]
    [InlineData("", "*")]
    [InlineData(null, "*")]
    [InlineData("203.0.113.0/255.255.255.0,LocalSubnet", "203.0.113.0/255.255.255.0 LocalSubnet")]
    public void Address_lists_are_read_the_way_windows_writes_them(string? list, string expected)
    {
        var split = ComFirewall.Split(list);
        Assert.Equal(expected, string.Join(' ', split));
        Assert.Equal(!expected.Contains('*') && !expected.Contains("Local"), split.All(a => IpKey.TryParse(a, out var ip) && ip.ToString() == a));
    }

    [Fact]
    public void Refuses_to_write_a_rule_for_everyone_or_a_rule_of_others()
    {
        var firewall = new ComFirewall("LogBouncer test");
        Assert.Throws<ArgumentException>(() => firewall.Write("LogBouncer test 001", []));
        foreach (var everyone in new[] { "*", "", "0.0.0.0/0", "LocalSubnet" })
            Assert.Throws<ArgumentException>(() => firewall.Write("LogBouncer test 001", ["203.0.113.7", everyone]));
        Assert.Throws<ArgumentException>(() => firewall.Write("Remote Desktop", ["203.0.113.7"]));
        Assert.Throws<ArgumentException>(() => firewall.Remove("Remote Desktop"));
    }

    [Fact]
    public void Reads_the_real_firewall()
    {
        var firewall = new ComFirewall("Core Networking");
        Assert.NotNull(firewall.Read());
        new ComFirewall("LogBouncer test").Remove("LogBouncer test 999"); // isn't there: nothing happens
        Assert.NotNull(firewall.Problems(otherFirewall: false));
    }
}
