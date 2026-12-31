using System.Net;
using LogBouncer.Core.Blocking;
using LogBouncer.Core.Control;
using LogBouncer.Core.Following;
using LogBouncer.Core.Net;
using LogBouncer.Core.Watching;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;

namespace LogBouncer.Core.Tests;

internal sealed class FakeFirewall : IFirewall
{
    public readonly SortedDictionary<string, FirewallRule> Rules = new(StringComparer.Ordinal);
    public readonly List<string> Writes = [];
    public string? Fails;
    public List<ServiceMessage> State = [];

    public IReadOnlyList<FirewallRule> Read() => Fails is null ? [.. Rules.Values] : throw new InvalidOperationException(Fails);

    public void Write(string name, IReadOnlyList<string> addresses)
    {
        if (Fails is not null) throw new InvalidOperationException(Fails);
        Assert.NotEmpty(addresses); // an empty list would block everyone
        Writes.Add(name);
        Rules[name] = new FirewallRule(name, [.. addresses], true);
    }

    public void Remove(string name)
    {
        if (Fails is not null) throw new InvalidOperationException(Fails);
        Rules.Remove(name);
    }

    public IReadOnlyList<ServiceMessage> Problems(bool otherFirewall) => otherFirewall ? [] : State;
    public IEnumerable<string> Blocked => Rules.Values.SelectMany(r => r.Addresses).Order(StringComparer.Ordinal);
}

internal sealed class FakeConnections : IConnections
{
    public readonly List<string> Open = [];
    public string? Fails;

    public CloseResult Close(IReadOnlyCollection<IpKey> ips)
    {
        var banned = Open.Where(o => ips.Any(ip => ip.ToString() == o)).ToArray();
        if (Fails is not null) return new CloseResult(0, banned.Length, banned.Length > 0 ? Fails : null);
        return new CloseResult(Open.RemoveAll(banned.Contains), 0, null);
    }
}

internal sealed class FakeNames : INameLookup
{
    public readonly Dictionary<string, string[]> Dns = [];
    public TaskCompletionSource? Blocks;

    /// <summary>What Windows remembers. It answers before <see cref="Dns"/> until it is forgotten.</summary>
    public readonly Dictionary<string, string[]> Cache = [];
    public Exception? ForgetFails;

    public Task ForgetAsync(CancellationToken cancellationToken)
    {
        if (ForgetFails is not null) return Task.FromException(ForgetFails);
        Cache.Clear();
        return Task.CompletedTask;
    }

    public async Task<IReadOnlyList<IPAddress>> LookupAsync(string name, CancellationToken cancellationToken)
    {
        var cached = Cache.GetValueOrDefault(name);
        if (Blocks is not null) await Blocks.Task;
        if (cached is not null) return [.. cached.Select(IPAddress.Parse)];
        return Dns.TryGetValue(name, out var found) ? [.. found.Select(IPAddress.Parse)] : throw new System.Net.Sockets.SocketException(11001);
    }
}

internal sealed class FakeMachine : IMachineAddresses, IActiveAdmins, ISiteSource
{
    public List<string> Own = ["10.0.0.5"];
    public List<string> Infrastructure = ["10.0.0.1"];
    public List<string> Admins = [];
    public bool AddressesFail, AdminsFail;
    public SiteList Sites = new([], []);

    MachineAddresses IMachineAddresses.Read() => AddressesFail ? throw new InvalidOperationException("no addresses")
        : new MachineAddresses([.. Own.Select(IPAddress.Parse)], [.. Infrastructure.Select(IPAddress.Parse)]);

    IReadOnlyCollection<IPAddress> IActiveAdmins.Read() => AdminsFail ? throw new InvalidOperationException("no admins") : [.. Admins.Select(IPAddress.Parse)];
    SiteList ISiteSource.Read() => Sites;
}

/// <summary>A watcher with a fake machine and clock. Logs are real files in a temporary folder.</summary>
internal sealed class WatcherHarness : IDisposable
{
    public readonly TempFolder Folder = new();
    public readonly FakeFirewall Firewall = new();
    public readonly FakeMachine Machine = new();
    public readonly FakeConnections Connections = new();
    public readonly FakeNames Names = new();
    public readonly FakeEventLogs Events = new();
    public readonly FakeTimeProvider Time = new(new DateTimeOffset(TestLog.Start.AddMinutes(1)));
    public int BatchSize = 50_000;
    public int EventBatchSize = 5_000;
    public int AddressesPerRule = 1000;
    public Func<WatcherHarness, ServiceEvents>? Report;
    private Watcher? _watcher;

    public WatcherHarness(string? settings = null, params string[] sites)
    {
        Directory.CreateDirectory(Data);
        if (settings is not null) Settings(settings);
        Machine.Sites = new SiteList([.. (sites.Length == 0 ? ["W3SVC1"] : sites).Select(s => new LogFolder(s, Folder.Path(s)))], []);
    }

    public string Data => Folder.Path("data");

    public Watcher Watcher => _watcher ??= new Watcher(new WatcherOptions(Data) { BatchSize = BatchSize, EventBatchSize = EventBatchSize, AddressesPerRule = AddressesPerRule },
        new MachineServices(Firewall, Connections, Machine, Machine, Machine, Names, Events), Time, NullLoggerFactory.Instance, Report?.Invoke(this));

    public void Settings(string json) => File.WriteAllText(Path.Combine(Data, SettingsSource.FileName), json);

    public string LogPath(string site = "W3SVC1", string name = "u_ex261209.log") => Path.Combine(Folder.Path(site), name);

    /// <summary>Adds lines to a log the way IIS does; the first call makes the file with its header.</summary>
    public void AppendTo(string site, string name, params IEnumerable<string> lines)
    {
        Directory.CreateDirectory(Folder.Path(site));
        var path = LogPath(site, name);
        File.AppendAllText(path, File.Exists(path) ? string.Concat(lines.Select(l => l + "\r\n")) : TestLog.File(lines));
    }

    public void Append(params IEnumerable<string> lines) => AppendTo("W3SVC1", "u_ex261209.log", lines);

    /// <summary>Lets time pass, then reads all that is new.</summary>
    public void Run(TimeSpan? after = null)
    {
        Time.Advance(after ?? TimeSpan.FromSeconds(10));
        while (Watcher.Step()) { }
    }

    public void Restart()
    {
        _watcher?.Dispose();
        _watcher = null;
    }

    public ControlResponse Ask(ControlCommand command, string? ip = null) => Watcher.Answer(new ControlRequest { Command = command, Ip = ip });

    public IReadOnlyList<BanEntry> Bans(bool observed = false, bool all = false) => Watcher.Answer(new ControlRequest
    {
        Command = ControlCommand.Bans, Observed = observed, Top = 10_000, SinceUtc = all ? DateTime.MinValue : null,
    }).Bans!.Bans;

    public ServiceStatus Status() => Ask(ControlCommand.Status).Status!;

    public void Dispose()
    {
        _watcher?.Dispose();
        Folder.Dispose();
    }
}
