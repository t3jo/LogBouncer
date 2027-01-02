using System.Net;
using System.Reflection;
using System.Threading.Channels;
using LogBouncer.Core.Blocking;
using LogBouncer.Core.Control;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Following;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Storage;
using LogBouncer.Core.Text;
using Microsoft.Extensions.Logging;

namespace LogBouncer.Core.Watching;

/// <param name="DataFolder">Holds settings.json, the rules folder and the database.</param>
public sealed record WatcherOptions(string DataFolder)
{
    public string RulePrefix { get; init; } = FirewallBans.DefaultPrefix;
    public TimeSpan PollEvery { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Requests per step; between steps, bans are applied and commands answered.</summary>
    public int BatchSize { get; init; } = 50_000;

    /// <summary>The same for each event log. Reading an event takes longer than a line of a file.</summary>
    public int EventBatchSize { get; init; } = 5_000;

    public int AddressesPerRule { get; init; } = 1000;
}

public sealed record MachineServices(IFirewall Firewall, IConnections Connections, ISiteSource Sites, IMachineAddresses Addresses, IActiveAdmins Admins, INameLookup Names, IEventLogs EventLogs);

/// <summary>
/// The service's work: read the logs, apply the rules, ban, keep the firewall in line. One loop owns all state, and commands
/// are answered in that loop too, so nothing here needs a lock.
/// </summary>
public sealed class Watcher : IDisposable
{
    public const string DatabaseName = "logbouncer.db";

    /// <summary>Remove-AllBans.ps1 leaves this file. The service lifts all bans, pauses, and deletes it.</summary>
    public const string EmergencyMarker = "remove-all-bans";

    private const string SinceKey = "follow_since", SharedKey = "shared_addresses";
    private static readonly TimeSpan SettingsEvery = TimeSpan.FromSeconds(10), SitesEvery = TimeSpan.FromMinutes(1), HealthEvery = TimeSpan.FromSeconds(30), SharedEvery = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan BehindAfter = TimeSpan.FromMinutes(5), ErrorPause = TimeSpan.FromSeconds(10), ShowLost = TimeSpan.FromHours(1);

    private readonly WatcherOptions _options;
    private readonly MachineServices _machine;
    private readonly TimeProvider _time;
    private readonly ILoggerFactory _loggers;
    private readonly ILogger<Watcher> _logger;
    private readonly ServiceEvents? _report;
    private readonly Store _store;
    private readonly SettingsSource _settings;
    private readonly FirewallBans _firewall;
    private readonly NeverBanNames _names;
    private readonly RuleHistory _history;
    private readonly DateTime _startedUtc;
    private readonly DateTime _sinceUtc;
    private readonly Channel<(ControlRequest Request, TaskCompletionSource<ControlResponse> Answer)> _commands = Channel.CreateBounded<(ControlRequest, TaskCompletionSource<ControlResponse>)>(32);
    private readonly List<RuleHit> _hits = [];

    private BanManager _bans;
    private RuleEngine _engine;
    private LogFollower _follower;
    private SharedAddresses _shared;
    private DateTime _sharedCountsSinceUtc;
    private EventFollower _events;
    private SiteList _sites = new([], []);
    private DateTimeOffset? _settingsRead, _sitesRead, _healthRead, _sharedSaved;
    private DateOnly _cleaned;
    private string _lastServerIp = "";
    private long _requests;

    /// <summary>What <see cref="_events"/> read up to the last complete step, and by source, what those before it read.</summary>
    private IReadOnlyList<EventProgress> _eventsRead = [];
    private readonly Dictionary<string, (long Events, long NoAddress)> _eventsReadBefore = [];
    private DateTime? _newest;
    private bool _more;
    private string? _error, _connectionError;
    private IReadOnlyList<ServiceMessage> _problems = [];

    /// <param name="report">Entries in the Windows Event Log. A run in a console and the demo have none.</param>
    public Watcher(WatcherOptions options, MachineServices machine, TimeProvider time, ILoggerFactory loggers, ServiceEvents? report = null)
    {
        _report = report;
        (_options, _machine, _time, _loggers, _logger) = (options, machine, time, loggers, loggers.CreateLogger<Watcher>());
        _startedUtc = Now;
        _store = new Store(Path.Combine(options.DataFolder, DatabaseName));
        try
        {
            _sinceUtc = _store.GetTime(SinceKey) ?? _startedUtc.Date;
            _store.SetTime(SinceKey, _sinceUtc);
            _settings = new SettingsSource(options.DataFolder, _store, loggers.CreateLogger<SettingsSource>());
            _settings.Refresh();
            _settingsRead = time.GetUtcNow();
            _firewall = new FirewallBans(machine.Firewall, options.RulePrefix, time, loggers.CreateLogger<FirewallBans>(), options.AddressesPerRule);
            _names = new NeverBanNames(machine.Names, _store, time, loggers.CreateLogger<NeverBanNames>());
            _history = new RuleHistory(_store);
            _shared = LoadShared();
            (_bans, _engine, _follower, _events) = Load();
        }
        catch
        {
            _store.Dispose();
            throw;
        }
    }

    private DateTime Now => _time.GetUtcNow().UtcDateTime;

    public void Dispose()
    {
        _follower.Dispose();
        _store.Dispose();
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("Following logs since {Since:u}", _sinceUtc);
        while (!cancellationToken.IsCancellationRequested)
        {
            var wait = TimeSpan.Zero;
            try
            {
                if (!Step(cancellationToken)) wait = _options.PollEvery;
                _error = null;
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                if (_error != ex.Message) _logger.LogError(ex, "Reading the logs failed; trying again");
                _error = ex.Message;
                Recover();
                wait = ErrorPause;
            }
            AnswerCommands();
            if (wait == TimeSpan.Zero) continue;
            using var delay = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            delay.CancelAfter(wait);
            try
            {
                while (await _commands.Reader.WaitToReadAsync(delay.Token).ConfigureAwait(false)) AnswerCommands();
            }
            catch (OperationCanceledException) { }
        }
        _logger.LogInformation("Stopped");
    }

    /// <summary>Asks the loop. Safe to call from any thread.</summary>
    public async Task<ControlResponse> AskAsync(ControlRequest request, CancellationToken cancellationToken)
    {
        var answer = new TaskCompletionSource<ControlResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        await _commands.Writer.WriteAsync((request, answer), cancellationToken).ConfigureAwait(false);
        return await answer.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads what is new and acts on it. True when there is more to read right away.</summary>
    internal bool Step(CancellationToken cancellationToken = default)
    {
        CheckEmergency();
        if (IsDue(ref _settingsRead, SettingsEvery)) RefreshSettings();
        if (IsDue(ref _sitesRead, SitesEvery)) ReadSites();

        RefreshNames();

        // Requests, events, bans and positions are saved together: a crash can't lose or repeat a request.
        _store.InTransaction(() =>
        {
            _more = _follower.Poll(Handle, _options.BatchSize, cancellationToken).More;
            _store.Save(_follower.TakeChanges());
            _more |= _events.Poll((e, replay) => Count(e, replay), _options.EventBatchSize, cancellationToken).More;
            _store.Save(_events.TakeChanges());
            _bans.Tick();
            if (IsDue(ref _sharedSaved, SharedEvery)) _store.SetState(SharedKey, _shared.Save(Now, Now.AddDays(-_settings.Current.Settings.EvidenceDays)));
        });
        _eventsRead = _events.Progress();
        _firewall.Sync(_bans.Banned);
        CloseConnections();

        if (DateOnly.FromDateTime(Now) is var today && today != _cleaned)
        {
            _bans.Clean();
            _store.DeleteLimitsBefore(Now - 2 * RuleLoader.MaxWindow);
            _cleaned = today;
        }
        _report?.Bans(_bans.Brake, _bans.PausedSince is not null);
        if (IsDue(ref _healthRead, HealthEvery)) CheckHealth();
        return _more;
    }

    /// <summary>
    /// A block rule leaves open connections alone, and an attacker can keep one busy. Done in every step, and only after the
    /// rules were written: another firewall can need a moment to take over a new rule.
    /// </summary>
    private void CloseConnections()
    {
        _connectionError = null;
        if (_firewall.Error is not null || _bans.Banned.Count == 0) return;
        try
        {
            var result = _machine.Connections.Close(_bans.Banned);
            if (result.Closed > 0) _logger.LogInformation("Closed {Count} open connections of banned IPs", result.Closed);
            if (result.Failed > 0) _connectionError = result.Reason;
        }
        catch (Exception ex)
        {
            _connectionError = ex.Message; // the bans hold all the same
        }
    }

    private void Handle(IisLogEvent e, bool replay)
    {
        if (!e.ServerIp.SequenceEqual(_lastServerIp))
        {
            _lastServerIp = e.ServerIp.ToString();
            if (IPAddress.TryParse(_lastServerIp, out var own)) _bans.SeenAsServer(own);
        }
        if (_newest is null || e.TimeUtc > _newest) _newest = e.TimeUtc;
        if (!Count(e, replay)) return;
        _requests++;
        _shared.Add(e, IpKey.From(e.ClientIp), _hits);
    }

    /// <summary>False when it only filled the counters, or doesn't count any more.</summary>
    private bool Count(ILogEvent e, bool replay)
    {
        var ip = IpKey.From(e.ClientIp);
        if (_bans.IsForgotten(ip, e.TimeUtc)) return false;
        _engine.Process(e, ip, _hits, replay);
        if (replay) return false;

        _bans.Saw(ip, e.TimeUtc);
        foreach (var (rule, triggered) in _hits)
        {
            if (!triggered) continue;
            if (RuleEngine.MustRemember(rule)) _store.Save(new LimitMark(rule.Id, rule.Fingerprint, ip, e.TimeUtc));
            _bans.Handle(e, ip, rule);
        }
        return true;
    }

    /// <summary>Everything that is built from the database. The counters fill again from the logs.</summary>
    private (BanManager, RuleEngine, LogFollower, EventFollower) Load()
    {
        var rules = _settings.Current.Rules;
        _history.Update(rules, Now);
        var bans = new BanManager(_store, _machine.Addresses, _machine.Admins, _time, _loggers.CreateLogger<BanManager>());
        bans.Configure(_settings.Current.Settings);
        _names.Configure(_settings.Current.Settings.NeverBanNames);
        bans.SetNames(_names.Addresses, _names.IsPending);
        TimeSpan Longest(bool ofIis) => rules.Where(r => r.Source == EventSources.Iis == ofIis).Select(r => r.Window).DefaultIfEmpty().Max();
        var follower = new LogFollower(_sinceUtc, Longest(ofIis: true), _time, _store.Checkpoints());
        follower.Follow(_sites.Folders);
        var events = new EventFollower(_machine.EventLogs, Longest(ofIis: false), _time, _store.EventCheckpoints());
        events.Follow(EventSources.All.Where(s => rules.Any(r => r.Source == s.Name)));
        _shared.UseRules(rules);
        var engine = new RuleEngine(rules);
        engine.Resume(_store.Limits());
        return (bans, engine, follower, events);
    }

    /// <summary>Only the marks are saved. The counters of the last day begin empty.</summary>
    private SharedAddresses LoadShared()
    {
        _sharedCountsSinceUtc = Now;
        var shared = new SharedAddresses();
        shared.Load(_store.GetState(SharedKey));
        return shared;
    }

    /// <summary>For tests.</summary>
    internal Task NamesLookup => _names.Running;
    internal bool IsShared(IpKey ip) => _shared.IsShared(ip);

    private void Reload()
    {
        _follower.Dispose();
        (_bans, _engine, _follower, _events) = Load();
        _lastServerIp = "";
        foreach (var read in _eventsRead)
        {
            var before = ReadBefore(read);
            _eventsReadBefore[read.Source.Name] = (before.Events + read.Events, before.NoAddress + read.NoAddress);
        }
        _eventsRead = [];
    }

    private (long Events, long NoAddress) ReadBefore(EventProgress source) => _eventsReadBefore.GetValueOrDefault(source.Source.Name);

    /// <summary>After a failed step, memory may be ahead of the database.</summary>
    private void Recover()
    {
        try
        {
            _shared = LoadShared(); // or the requests that are read again would count twice
            Reload();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Reading the database failed");
        }
    }

    private void RefreshNames()
    {
        if (_names.Refresh()) _bans.SetNames(_names.Addresses, _names.IsPending);
    }

    private void RefreshSettings()
    {
        var before = _settings.Current;
        if (!_settings.Refresh()) return;
        _logger.LogInformation("The settings changed");
        var now = _settings.Current;
        if (now.RulesKey == before.RulesKey && now.Settings.LogFolders.SequenceEqual(before.Settings.LogFolders))
        {
            // The counters stay as they are, so the logs needn't be read again.
            _names.Configure(now.Settings.NeverBanNames);
            _store.InTransaction(() =>
            {
                _bans.Configure(now.Settings);
                _bans.SetNames(_names.Addresses, _names.IsPending);
            });
            return;
        }
        _sitesRead = null;
        Reload();
    }

    private void ReadSites()
    {
        try
        {
            var folders = _settings.Current.Settings.LogFolders;
            _sites = folders.Count > 0 ? LogFolders.Expand(folders) : _machine.Sites.Read();
        }
        catch (Exception ex)
        {
            // Keep following the sites that are known.
            _sites = _sites with { Warnings = [ServiceMessage.Of("Problem_IisConfiguration", ex.Message)] };
        }
        _follower.Follow(_sites.Folders);
    }

    private void CheckEmergency()
    {
        var marker = Path.Combine(_options.DataFolder, EmergencyMarker);
        if (!File.Exists(marker)) return;
        _store.InTransaction(() =>
        {
            Forget(_bans.UnbanAll(EndReason.Emergency));
            _bans.Pause("Pause_Emergency");
        });
        _firewall.Sync(_bans.Banned);
        File.Delete(marker);
    }

    private void Forget(IEnumerable<IpKey> ips)
    {
        foreach (var ip in ips) _engine.Forget(ip);
    }

    private bool IsDue(ref DateTimeOffset? last, TimeSpan every)
    {
        var now = _time.GetUtcNow();
        if (last is not null && now - last < every) return false;
        last = now;
        return true;
    }

    // --- health

    private void CheckHealth()
    {
        var problems = FindProblems();
        foreach (var problem in problems.Except(_problems)) _logger.LogWarning("{Problem}", problem);
        foreach (var solved in _problems.Except(problems)) _logger.LogInformation("Solved: {Problem}", solved);
        _problems = problems;
        _report?.Problems(problems);
    }

    private List<ServiceMessage> FindProblems()
    {
        var problems = new List<ServiceMessage>();
        void Add(string code, params string[] args) => problems.Add(ServiceMessage.Of(code, args));
        if (_error is not null) Add("Problem_ReadFailed", _error);
        if (_bans.PausedSince is not null) Add("Problem_Paused");
        if (_bans.Brake != BrakeLevel.Off) Add("Problem_Brake" + _bans.Brake);
        problems.AddRange(_settings.Problems);
        problems.AddRange(_names.Problems);
        if (_settings.Refused) Add("Problem_LastGood");

        if (_firewall.Error is { } firewallError) Add("Problem_Firewall", firewallError);
        try
        {
            problems.AddRange(_machine.Firewall.Problems(_settings.Current.Settings.OtherFirewall));
        }
        catch (Exception ex)
        {
            Add("Problem_FirewallState", ex.Message);
        }
        if (_connectionError is not null) Add("Problem_Connections", _connectionError);
        if (_bans.AddressesError is { } addresses) Add("Problem_Addresses", addresses);
        if (_bans.AdminsError is { } admins) Add("Problem_Admins", admins);
        if (_bans.Leaks > 0) Add("Problem_Leaks");

        problems.AddRange(_sites.Warnings);
        if (_sites.Folders.Count == 0 && _sites.Warnings.Count == 0) Add("Problem_NoSites");
        foreach (var site in _follower.Progress())
        {
            if (site.Error is not null) Add("Problem_Site", site.Site, site.Error);
            else if (site.Unusable) Add("Problem_SiteUnusable", site.Site);
            else if (site.Columns.Count > 0 && LogColumns.Missing(_settings.Current.Rules, site.Site, site.Columns) is { } missing) problems.Add(missing);
        }
        foreach (var log in _events.Progress())
        {
            // A log that isn't there is no problem by itself: OpenSSH isn't installed everywhere.
            var banning = _settings.Current.Rules.Where(r => r.Source == log.Source.Name && _bans.IsEnforced(r)).Select(r => r.Id).ToArray();
            if (log.Error is not null) Add("Problem_EventLog", log.Source.Log, log.Error);
            else if (log.State != EventLogState.Ready && banning.Length > 0) Add(log.State == EventLogState.Off ? "Problem_EventLogOff" : "Problem_EventLogMissing", log.Source.Log, string.Join(", ", banning));
            if (log.LostUtc is { } lost && Now - lost < ShowLost) Add("Problem_EventLogLost", log.Source.Log);
        }
        if (_more && _newest is { } newest && Now - newest > BehindAfter) Add("Problem_Behind");
        return problems;
    }

    // --- commands

    private void AnswerCommands()
    {
        while (_commands.Reader.TryRead(out var command))
        {
            try
            {
                command.Answer.TrySetResult(Answer(command.Request));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "The command {Command} failed", command.Request.Command);
                command.Answer.TrySetResult(Failed(ServiceMessage.Plain(ex.Message)));
                Recover();
            }
        }
    }

    internal ControlResponse Answer(ControlRequest request)
    {
        if (request.Version != ControlProtocol.Version) return Failed(ServiceMessage.Of("Error_Version"));
        switch (request.Command)
        {
            case ControlCommand.Status: return new ControlResponse { Status = Status() };
            case ControlCommand.Bans: return new ControlResponse { Bans = Bans(request) };
            case ControlCommand.Unban:
                if (!IpKey.TryParse(request.Ip, out var ip)) return Failed(ServiceMessage.Of("Error_NotAnIp"));
                return Change(() =>
                {
                    var wasBanned = _bans.Unban(ip);
                    Forget([ip]);
                    return ServiceMessage.Of(wasBanned ? "Done_Unbanned" : "Done_NotBanned", ip.ToString());
                });
            case ControlCommand.UnbanAll:
                return Change(() =>
                {
                    var ips = _bans.UnbanAll();
                    Forget(ips);
                    return ServiceMessage.Of("Done_UnbannedAll", $"{ips.Count}");
                });
            case ControlCommand.Pause:
                return Change(() => { _bans.Pause("Pause_ByAdministrator"); return ServiceMessage.Of("Done_Paused"); });
            case ControlCommand.Resume:
                return Change(() => { _bans.Resume(); return ServiceMessage.Of("Done_Resumed"); });
            case ControlCommand.Ban: return Ban(request);
            case ControlCommand.GetSettings: return new ControlResponse { Settings = _settings.View(_bans.AlwaysProtected) };
            case ControlCommand.LookUpNames:
                if (!_names.LookAgain()) return new ControlResponse { Message = ServiceMessage.Of("Done_NothingChanged") };
                RefreshNames(); // starts it; the loop takes the answers over
                return new ControlResponse { Message = ServiceMessage.Of("Done_LookingUp") };
            case ControlCommand.SaveSettings when request.Settings is { } settings:
                return ChangeFiles(_settings.Save(settings, request.Revision), "Done_Saved");
            case ControlCommand.GetRules: return new ControlResponse { Rules = Rules() };
            case ControlCommand.SetEnforced or ControlCommand.RuleImpact:
                if (_settings.Current.Rules.FirstOrDefault(r => r.Id.Equals(request.Rule, StringComparison.OrdinalIgnoreCase)) is not { } rule)
                    return Failed(ServiceMessage.Of("Error_NoSuchRule", Printable.Clean(request.Rule ?? "", 64)));
                return request.Command == ControlCommand.RuleImpact ? new ControlResponse { Impact = Impact(rule, request.Top) }
                    : ChangeFiles(_settings.SetEnforced(rule, request.Enforce), request.Enforce ? "Done_Enforced" : "Done_Observed", rule.Id);
            case ControlCommand.SaveRuleFile when request is { FileName: { } name, FileText: { } text }:
                return RuleFileChanged(_settings.SaveRuleFile(name, text, request.Revision, out var changed), "Done_RuleFileSaved", name, changed);
            case ControlCommand.DeleteRuleFile when request.FileName is { } name:
                return RuleFileChanged(_settings.DeleteRuleFile(name, request.Revision, out var returned), "Done_RuleFileDeleted", name, returned);
            default: return Failed(ServiceMessage.Of("Error_UnknownCommand"));
        }
    }

    private static ControlResponse Failed(ServiceMessage why) => new() { Error = why };

    private ControlResponse Change(Func<ServiceMessage> change)
    {
        ServiceMessage? message = null;
        _store.InTransaction(() => message = change());
        return Applied(message!);
    }

    private ControlResponse Applied(ServiceMessage message)
    {
        _firewall.Sync(_bans.Banned);
        _report?.Bans(_bans.Brake, _bans.PausedSince is not null); // not only in the next step: a short pause would be over by then
        CheckHealth();
        return _firewall.Error is { } error ? Failed(ServiceMessage.Of("Error_FirewallLater", error)) : new ControlResponse { Message = message };
    }

    /// <summary>After a file was written, or not: takes it over at once, so the answer to the next question is right.</summary>
    private ControlResponse ChangeFiles(ServiceMessage? failed, string done, params string[] args)
    {
        // Also after a failure: one of two files may have been written.
        RefreshSettings();
        return failed is not null ? Failed(failed) : Applied(ServiceMessage.Of(done, args));
    }

    /// <param name="observing">Rules that would ban, but only observe from now on.</param>
    private ControlResponse RuleFileChanged(ServiceMessage? failed, string done, string name, IReadOnlyList<string> observing) =>
        observing.Count == 0 ? ChangeFiles(failed, done, name) : ChangeFiles(failed, done + "Observing", name, string.Join(", ", observing));

    private ControlResponse Ban(ControlRequest request)
    {
        if (!IpKey.TryParse(request.Ip, out var ip)) return Failed(ServiceMessage.Of("Error_NotAnIp"));
        if (request.Seconds < BanManager.MinByHand.TotalSeconds || request.Seconds > BanManager.MaxByHand.TotalSeconds) return Failed(ServiceMessage.Of("Error_BanLength"));
        var length = TimeSpan.FromSeconds(request.Seconds);
        ServiceMessage? refused = null;
        _store.InTransaction(() => refused = _bans.BanByHand(ip, length, request.Note ?? ""));
        return refused is not null ? Failed(refused) : Applied(ServiceMessage.Of(ip.IsIPv6 ? "Done_Banned64" : "Done_Banned", ip.ToString(), Durations.Format(length)));
    }

    private RulesView Rules()
    {
        var current = _settings.Current;
        var builtIn = RuleLoader.LoadDefaults().Rules.Select(r => r.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        RuleView View(Rule r, bool enabled) => new(r.Id, r.Group, r.Description,
            r.IsBuiltIn ? RuleOrigin.BuiltIn : builtIn.Contains(r.Id) ? RuleOrigin.Replaced : RuleOrigin.Own,
            r.IsBuiltIn ? null : Path.GetFileName(r.File), enabled, enabled && _bans.IsEnforced(r), r.Mode == RuleMode.Enforce,
            r.Count, (long)r.Window.TotalSeconds, r.Distinct, r.Ratio, (long)BanLadder.Steps[BanLadder.NextStep(-1, r.StartAt)].TotalSeconds, [.. r.Sites ?? new HashSet<string>()], r.Source);
        return new RulesView([.. current.Rules.Select(r => View(r, true)), .. current.Disabled.Select(r => View(r, false))], _settings.RuleFiles(), _settings.Refused, _settings.Problems);
    }

    private RuleImpact Impact(Rule rule, int top)
    {
        var observed = _store.Observed(rule.Id, _history.SinceUtc(rule.Id));
        var entries = observed.Select(o => new ImpactEntry(o.Ip.ToString(), o.FirstUtc, o.LastUtc, o.Count, o.Site, o.Evidence, _bans.IsProtected(o.Ip), _shared.IsShared(o.Ip)))
            .OrderByDescending(e => e is { Shared: true, Protected: false }).ToArray(); // first, or a long list would hide them
        return new RuleImpact(rule.Id, _history.CompleteSinceUtc(rule.Id), entries.Length, entries.Count(e => e.Protected), [.. entries.Take(Math.Clamp(top, 1, 10_000))],
            entries.Count(e => e is { Shared: true, Protected: false }), _shared.SinceUtc, _sharedCountsSinceUtc);
    }

    private BanList Bans(ControlRequest request)
    {
        var top = Math.Clamp(request.Top, 1, 10_000);
        var (bans, total) = request.SinceUtc is { } since
            ? (_store.BansSince(!request.Observed, since, top), _store.CountSince(!request.Observed, since))
            : (_store.ActiveBans(!request.Observed, Now, top), _store.CountActive(!request.Observed, Now));
        return new BanList(total, [.. bans.Select(b => new BanEntry(b.Ip.ToString(), b.Enforced, b.Rule, b.Group, b.FromUtc, b.UntilUtc, b.Site, b.Evidence, b.EndedUtc))]);
    }

    private ServiceStatus Status()
    {
        CheckHealth();
        var rules = _settings.Current.Rules;
        var enforced = rules.Where(_bans.IsEnforced).Select(r => r.Id).ToArray();
        return new ServiceStatus
        {
            Version = (typeof(Watcher).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "?").Split('+')[0],
            StartedUtc = _startedUtc,
            Problems = _problems,
            PausedSinceUtc = _bans.PausedSince,
            // Up to 0.2 this was a sentence, now it is the name of a text.
            PauseReason = _bans.PauseReason is not { } reason ? null : reason.StartsWith("Pause_", StringComparison.Ordinal) ? ServiceMessage.Of(reason) : ServiceMessage.Plain(reason),
            Brake = _bans.Brake.ToString(),
            Sites = [.. _follower.Progress().Select(p => new SiteStatus(p.Site, p.Path, p.LastEventUtc, p.Bindings))],
            EventSources = [.. _events.Progress().Select(p => new EventSourceStatus(p.Source.Name, p.Source.Log, p.State, p.LastEventUtc, ReadBefore(p).Events + p.Events, ReadBefore(p).NoAddress + p.NoAddress, p.Error))],
            Requests = _requests,
            EnforcedRules = enforced,
            ObservedRules = rules.Count - enforced.Length,
            ActiveBans = _store.CountActive(enforced: true, Now),
            BansToday = _store.CountSince(enforced: true, Now.Date),
            ObservedToday = _store.CountSince(enforced: false, Now.Date),
            WaitingBans = _bans.Waiting,
            ProtectedNames = [.. _names.Names.Select(n => new ProtectedName(n, [.. _names.AddressesOf(n).Select(a => a.ToString())]))],
            Skipped = [.. _store.SkipsSince(Now.AddDays(-1), 20).Select(s => new SkippedBan(s.Ip.ToString(), s.Rule, s.Reason, s.LastUtc, s.Count))],
        };
    }
}
