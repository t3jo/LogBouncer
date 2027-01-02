#if DEBUG
using System.Globalization;
using System.Net;
using System.Text;
using LogBouncer.Core.Blocking;
using LogBouncer.Core.Control;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Storage;
using LogBouncer.Core.Watching;
using LogBouncer.Windows;
using Microsoft.Extensions.Logging.Abstractions;

namespace LogBouncer.App.Services;

/// <summary>
/// For trying the app without administrator rights: the real watcher on made-up logs in a temporary folder, with a firewall
/// that only remembers. All addresses are from the documentation ranges. Other states (stopped, rights, version, busy) show what the
/// app says when the service can't be reached.
/// </summary>
internal sealed class DemoService : IServiceClient, IDisposable, IFirewall, IConnections, ISiteSource, IMachineAddresses, IActiveAdmins, INameLookup, IEventLogs
{
    private readonly CancellationTokenSource _stop = new();
    private readonly Dictionary<string, FirewallRule> _rules = [];

    /// <summary>By the log's name. Made before the watcher starts and never changed.</summary>
    private readonly Dictionary<string, RawEvent[]> _events = [];
    private readonly string _state;

    /// <summary>The kiosk's name points to another address once the DNS cache was cleared.</summary>
    private volatile bool _moved;
    private Watcher _watcher = null!;
    private Task _run = Task.CompletedTask;

    private DemoService(string state) => _state = state;

    public string Folder { get; } = Directory.CreateTempSubdirectory("logbouncer-demo-").FullName;
    private string Logs(string site) => Path.Combine(Folder, "LogFiles", site);

    public static async Task<DemoService> StartAsync(string state)
    {
        var demo = new DemoService(state);
        if (state is "running" or "busy" or "empty") await Task.Run(demo.Prepare);
        return demo;
    }

    private void Prepare()
    {
        var data = Directory.CreateDirectory(Path.Combine(Folder, "data")).FullName;
        var now = DateTime.UtcNow;
        using (var store = new Store(Path.Combine(data, Watcher.DatabaseName))) store.SetTime("follow_since", now.AddDays(-2));
        File.WriteAllText(Path.Combine(data, SettingsSource.FileName), _state == "empty" ? "{ }" : """
            {
              // Never banned: addresses, ranges and DNS names.
              "neverBan": [
                "192.0.2.10",         // office
                "198.51.100.64/27",   // payment provider
                "kiosk.example.com"
              ],
              "enforce": [ "nemesiis-strong", "scan-secrets", "ssh-guess" ]
            }
            """);
        if (_state != "empty")
        {
            Directory.CreateDirectory(Path.Combine(data, SettingsSource.RulesFolder));
            File.WriteAllText(Path.Combine(data, SettingsSource.RulesFolder, "shop.json"), """
                { "version": 1, "rules": [
                  { "id": "robot-trap", "group": "shop", "description": "A page only robots open", "match": { "field": "uri", "equals": "/offers/free" }, "trigger": { "count": 1, "window": "5m" } },
                  { "id": "login-post", "group": "login", "description": "Many POSTs to our login page", "match": { "all": [ { "field": "method", "equals": "POST" }, { "field": "uri", "startsWith": "/account/login" } ] }, "trigger": { "count": 15, "window": "10m" } }
                ] }
                """);
            WriteLogs(now);
            WriteEvents(now);
        }
        _watcher = new Watcher(new WatcherOptions(data) { RulePrefix = "demo", PollEvery = TimeSpan.FromSeconds(1) }, new MachineServices(this, this, this, this, this, this, this), TimeProvider.System, NullLoggerFactory.Instance);
        _run = Task.Run(() => _watcher.RunAsync(_stop.Token));
        if (_state == "empty") return;
        Ask(new ControlRequest { Command = ControlCommand.Status });
        Ask(new ControlRequest { Command = ControlCommand.Ban, Ip = "203.0.113.200", Seconds = 7 * 86400, Note = "Calls the order page all day, asked by support" });
        Ask(new ControlRequest { Command = ControlCommand.Ban, Ip = "2001:db8:44:5::12", Seconds = 3600 });
        Ask(new ControlRequest { Command = ControlCommand.Unban, Ip = "2001:db8:44:5::12" });
    }

    /// <summary>Bans wait until the DNS name on the never-ban list was looked up.</summary>
    private void Ask(ControlRequest request)
    {
        for (var i = 0; i < 20 && _watcher.AskAsync(request, _stop.Token).GetAwaiter().GetResult().Error?.Code == "Error_BanNamesPending"; i++) Thread.Sleep(250);
    }

    private void WriteLogs(DateTime now)
    {
        var random = new Random(4);
        var lines = new List<(DateTime Time, string Site, string Line)>();
        void Add(double minutesAgo, string site, string ip, string uri, string query = "-", int status = 200, string method = "GET", string agent = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+Chrome/143.0.0.0")
        {
            var time = now.AddMinutes(-minutesAgo);
            lines.Add((time, site, string.Create(CultureInfo.InvariantCulture, $"{time:yyyy-MM-dd HH:mm:ss} 192.0.2.1 {method} {uri} {query} 443 - {ip} {agent} - {status} 0 0 {random.Next(5, 400)}")));
        }
        string[] pages = ["/", "/products", "/products/list.aspx", "/cart/items", "/api/sessions", "/img/banner.jpg", "/css/site.css"];
        for (var i = 0; i < 6000; i++) Add(random.NextDouble() * 1430, random.Next(3) == 0 ? "W3SVC2" : "W3SVC1", $"203.0.113.{random.Next(100, 190)}", pages[random.Next(pages.Length)]);
        // Steady callers: a kiosk, one without a user agent, and one that a rule would ban.
        for (var i = 0; i < 1400; i++)
        {
            Add(i + 1, "W3SVC2", "192.0.2.10", "/api/kiosk/heartbeat", "device=17&token=abc", agent: "KioskPlayer/4.2");
            if (i % 2 == 0) Add(i + 1.5, "W3SVC6", "198.51.100.7", "/api/orders/status", "since=1", agent: "-", method: "POST");
            if (i % 4 == 0) Add(i + 2, "W3SVC1", "198.51.100.21", i % 400 == 0 ? "/export/report.php" : "/export/feed.xml", agent: "PartnerSync/1.0");
        }
        for (var i = 0; i < 6; i++) Add(300 - i, "W3SVC1", "198.51.100.21", $"/export/{i}.php", status: 404, agent: "PartnerSync/1.0");
        // A mobile provider: many phones behind one address all day, and one of them looks for PHP pages.
        for (var i = 0; i < 700; i++) Add(i * 2 + 1, "W3SVC1", "198.51.100.150", pages[random.Next(pages.Length)], agent: $"Mozilla/5.0+(Linux;+Android+{10 + i % 6};+Phone+{i % 23})+Chrome/143.0.0.0+Mobile");
        for (var i = 0; i < 5; i++) Add(400 - i * 0.2, "W3SVC1", "198.51.100.150", $"/old/{i}.php", status: 404, agent: "Mozilla/5.0+(Linux;+Android+12;+Phone+7)+Chrome/143.0.0.0+Mobile");
        // Attackers, over the day and in the last minutes.
        for (var i = 1; i <= 24; i++)
        {
            var at = random.NextDouble() * 1300 + 70;
            var ip = $"203.0.113.{i}";
            if (i % 3 == 0) for (var n = 0; n < 5; n++) Add(at - n * 0.05, "W3SVC1", ip, $"/wp-{n}/admin.php", status: 404, agent: "python-requests/2.31");
            else if (i % 3 == 1) for (var n = 0; n < 3; n++) Add(at - n * 0.05, "W3SVC1", ip, new[] { "/.env", "/.git/config", "/backup/.env" }[n], status: 404, agent: "curl/8.0");
            else Add(at, "W3SVC2", ip, "/products", "id=1%27%20UNION%20SELECT%20password%20FROM%20users--", 500, agent: "sqlmap/1.8");
        }
        Add(42, "W3SVC1", "203.0.113.31", "/.../.../.../.../WinSxS/x.aspx", status: 404);
        Add(23, "W3SVC1", "203.0.113.32", "/.env", status: 404, agent: "curl/8.0");
        for (var n = 0; n < 5; n++) Add(23 - n * 0.1, "W3SVC1", "203.0.113.32", $"/{n}.php", status: 404, agent: "curl/8.0");
        Add(12, "W3SVC2", "2001:db8:7:9::4a", "/.../.../.../x.aspx", status: 404);
        Add(9, "W3SVC1", "198.51.100.70", "/.env", status: 404);
        Add(6, "W3SVC1", "192.0.2.99", "/.../.../.../x.aspx", status: 404);
        for (var i = 0; i < 20; i++) Add(200 - i * 0.2, "W3SVC1", "203.0.113.60", "/account/login", method: "POST", status: 200);
        foreach (var file in lines.Where(l => l.Time <= now).OrderBy(l => l.Time).GroupBy(l => (l.Site, Day: l.Time.Date)))
        {
            Directory.CreateDirectory(Logs(file.Key.Site));
            File.WriteAllText(Path.Combine(Logs(file.Key.Site), $"u_ex{file.Key.Day:yyMMdd}.log"), new StringBuilder("#Software: Microsoft Internet Information Services 10.0\r\n")
                .Append("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\r\n")
                .AppendJoin("", file.Select(l => l.Line + "\r\n")).ToString());
        }
    }

    /// <summary>Failed sign-ins. OpenSSH isn't installed, file sharing has an empty log, and the log of Remote Desktop goes back only a few hours.</summary>
    private void WriteEvents(DateTime now)
    {
        var random = new Random(7);
        var events = new List<(DateTime Time, string Source, KeyValuePair<string, string>[] Values)>();
        void Logon(double minutesAgo, string ip, string user, string reason = "0xc000006a") => events.Add((now.AddMinutes(-minutesAgo), EventSources.WindowsLogon,
            [new("TargetUserName", user), new("Status", "0xc000006d"), new("SubStatus", reason), new("LogonType", "3"), new("ProcessName", "-"), new("IpAddress", ip)]));
        void Sql(double minutesAgo, string ip, string user) => events.Add((now.AddMinutes(-minutesAgo), EventSources.Sql, [new("", user), new("", " Reason: made up."), new("", $" [CLIENT: {ip}]")]));

        // An office whose program still has the old password: it tries every few seconds for some minutes, all day long.
        for (var hour = 0; hour < 23; hour++)
            for (var i = 0; i < 36; i++) Logon(hour * 60 + 20 + i * 0.2, "198.51.100.40", "backup");
        // Password guessing: one name, many names, and somebody who tries SQL Server as well.
        for (var i = 0; i < 90; i++) Logon(610 + i * 0.05, "203.0.113.71", "administrator");
        for (var i = 0; i < 25; i++) Logon(330 + i * 0.5, "203.0.113.72", "user" + i, "0xc0000064");
        for (var i = 0; i < 60; i++) Logon(180 + i * 0.1, "203.0.113.73", "admin", "0xc0000064");
        for (var i = 0; i < 45; i++) Sql(178 + i * 0.1, "203.0.113.73", "sa");
        for (var i = 0; i < 40; i++) Sql(95 + i * 0.1, "2001:db8:7:11::9", "sa");
        Logon(4 * 1440, "203.0.113.150", "somebody"); // the log goes back further than the usual period
        // People who mistyped, the payment provider, and entries without an address.
        for (var i = 0; i < 30; i++) Logon(random.NextDouble() * 1400, $"203.0.113.{random.Next(100, 190)}", "somebody");
        for (var i = 0; i < 40; i++) Logon(500 + i * 0.1, "198.51.100.70", "payments");
        for (var i = 0; i < 12; i++) Logon(random.NextDouble() * 1400, "-", "service");
        for (var i = 0; i < 6; i++) events.Add((now.AddMinutes(-250 + i * 40), EventSources.Rdp, [new("IPString", $"203.0.113.{random.Next(100, 190)}")]));

        foreach (var log in events.OrderBy(e => e.Time).GroupBy(e => EventSources.Find(e.Source)!))
            _events[log.Key.Log] = [.. log.Select((e, i) => new RawEvent(i + 1, e.Time, log.Key.EventIds[0], e.Source == EventSources.Sql ? "MSSQLSERVER" : "demo", e.Values))];
    }

    public async Task<ControlResponse> AskAsync(ControlRequest request, CancellationToken cancellationToken)
    {
        await Task.Delay(_state == "busy" ? 60_000 : 60, cancellationToken);
        switch (_state)
        {
            case "stopped": throw new ServiceUnavailableException(Unavailable.NotRunning);
            case "rights": throw new ServiceUnavailableException(Unavailable.NoRights);
            case "version": return new ControlResponse { Error = ServiceMessage.Of("Error_Version") };
        }
        return await _watcher.AskAsync(request, cancellationToken);
    }

    public void Dispose()
    {
        _stop.Cancel();
        try { _run.Wait(TimeSpan.FromSeconds(5)); }
        catch (AggregateException) { }
        _watcher?.Dispose();
        try { Directory.Delete(Folder, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    // --- the machine

    EventLogInfo IEventLogs.Look(string log) => log == EventSources.Find(EventSources.Ssh)!.Log ? new(EventLogState.Missing)
        : _events.TryGetValue(log, out var events) ? new(EventLogState.Ready, 1, events.Length) : new(EventLogState.Ready, 1, 0);
    IEnumerable<RawEvent> IEventLogs.Read(string log, IReadOnlyList<int> ids, long after, DateTime? sinceUtc) =>
        _events.GetValueOrDefault(log, []).Where(e => e.Record > after && ids.Contains(e.Id) && (sinceUtc is null || e.TimeUtc >= sinceUtc));
    DateTime? IEventLogs.TimeOf(string log, long record) => record >= 1 && _events.TryGetValue(log, out var events) && record <= events.Length ? events[record - 1].TimeUtc : null;

    IReadOnlyList<FirewallRule> IFirewall.Read() => [.. _rules.Values];
    void IFirewall.Write(string name, IReadOnlyList<string> addresses) => _rules[name] = new FirewallRule(name, [.. addresses], true);
    void IFirewall.Remove(string name) => _rules.Remove(name);
    IReadOnlyList<ServiceMessage> IFirewall.Problems(bool otherFirewall) => otherFirewall || _state == "empty" ? [] : [ServiceMessage.Of("Problem_FirewallOff", "Public")];
    CloseResult IConnections.Close(IReadOnlyCollection<IpKey> ips) => new(0, 0, null);
    SiteList ISiteSource.Read() => new(
    [
        new LogFolder("W3SVC1", Logs("W3SVC1")) { Bindings = [new("http", "www.example.com", 80), new("https", "www.example.com", 443), new("https", "shop.example.com", 443)] },
        new LogFolder("W3SVC2", Logs("W3SVC2")) { Bindings = [new("https", "api.example.com", 8443)] },
        new LogFolder("W3SVC6", Logs("W3SVC6")) { Bindings = [new("http", null, 80)] },
    ], []);
    MachineAddresses IMachineAddresses.Read() => new([IPAddress.Parse("192.0.2.1")], [IPAddress.Parse("192.0.2.254")]);
    IReadOnlyCollection<IPAddress> IActiveAdmins.Read() => [IPAddress.Parse("192.0.2.99")];
    Task<IReadOnlyList<IPAddress>> INameLookup.LookupAsync(string name, CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<IPAddress>>([IPAddress.Parse(_moved ? "198.51.100.31" : "198.51.100.30")]);
    Task INameLookup.ForgetAsync(CancellationToken cancellationToken)
    {
        _moved = true;
        return Task.CompletedTask;
    }
}
#endif
