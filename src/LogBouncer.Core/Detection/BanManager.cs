using System.Net;
using LogBouncer.Core.Control;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;
using LogBouncer.Core.Storage;
using LogBouncer.Core.Text;
using LogBouncer.Core.Watching;
using Microsoft.Extensions.Logging;

namespace LogBouncer.Core.Detection;

public enum BrakeLevel { Off = 0, KeepExploits = 1, Full = 2 }

/// <summary>
/// Decides what a rule's trigger leads to: a ban, an observed ban, or nothing because a safeguard applies. It writes to the
/// store; the firewall follows <see cref="Banned"/>. Not thread-safe.
/// </summary>
public sealed class BanManager
{
    /// <summary>Requests older than this, read after the service was off, are recorded but ban nobody.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromHours(1);

    /// <summary>Requests this long after a ban should have been blocked.</summary>
    private static readonly TimeSpan LeakAfter = TimeSpan.FromMinutes(2);
    private const int LeakRequests = 3;

    private static readonly TimeSpan AddressesFor = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan AdminsFor = TimeSpan.FromSeconds(15);
    private const int MaxWaiting = 10_000;

    /// <summary>The rule and group of a ban by hand. No rule can have this id, because of the space.</summary>
    public const string ByHand = "by hand", ByHandGroup = "manual";
    public static readonly TimeSpan MinByHand = TimeSpan.FromMinutes(1), MaxByHand = TimeSpan.FromDays(365);
    private const int MaxNote = 200;

    private const string PausedKey = "paused_since", PauseReasonKey = "pause_reason", BrakeKey = "brake", BrakeResetKey = "brake_reset";

    private readonly Store _store;
    private readonly IMachineAddresses _addresses;
    private readonly IActiveAdmins _admins;
    private readonly TimeProvider _time;
    private readonly ILogger<BanManager> _logger;

    // Each kind of log has an observed ladder of its own, by the source's name. With one for all, the result would depend on
    // which log is read first, and a scan of the logs would find something else than the service did. Real bans have one ladder.
    private readonly Dictionary<string, BanHistory> _observed = EventSources.Names.ToDictionary(name => name, _ => new BanHistory());
    private readonly BanHistory _enforced = new();
    private readonly Dictionary<IpKey, BanRecord> _active = [];
    private readonly Dictionary<IpKey, DateTime> _forgotten = [];
    private readonly List<Trigger> _waiting = [];
    private readonly Queue<DateTime> _recent = new();
    private readonly Dictionary<IpKey, (int Count, DateTime LastUtc)> _leaks = [];
    private readonly HashSet<IpKey> _seenAsServer = [];
    private HashSet<IpKey> _own = [];
    private IReadOnlyList<IPAddress> _infrastructure = [], _named = [];
    private bool _namesPending;
    private DateTimeOffset? _addressesRead, _adminsRead;
    private HashSet<IpKey> _adminIps = [];
    private ServiceSettings _settings = new();
    private NeverBanList _neverBan = new(NeverBanList.Defaults);

    private sealed record Trigger(IpKey Ip, IPAddress Address, Rule Rule, DateTime TimeUtc, string Site, string Evidence);

    public BanManager(Store store, IMachineAddresses addresses, IActiveAdmins admins, TimeProvider time, ILogger<BanManager> logger)
    {
        (_store, _addresses, _admins, _time, _logger) = (store, addresses, admins, time, logger);
        var now = Now;
        foreach (var ban in store.LastObserved(now)) _observed.GetValueOrDefault(EventSources.NameOfSite(ban.Site))?.Add(ban.Ip, ban.Step, ban.UntilUtc);
        foreach (var ban in store.LastBans(now)) _enforced.Add(ban.Ip, ban.Step, ban.UntilUtc);
        foreach (var ban in store.ActiveBans(enforced: true, now)) _active[ban.Ip] = ban;
        foreach (var (ip, at) in store.UnbannedSince(now - RuleLoader.MaxWindow)) _forgotten[ip] = at;
        PausedSince = store.GetTime(PausedKey);
        PauseReason = store.GetState(PauseReasonKey);
        Brake = Enum.TryParse<BrakeLevel>(store.GetState(BrakeKey), out var brake) ? brake : BrakeLevel.Off;
        var reset = store.GetTime(BrakeResetKey) ?? DateTime.MinValue;
        foreach (var ban in store.BansSince(enforced: true, now.AddDays(-1)).Reverse())
            if (ban.FromUtc > reset && ban.Rule != ByHand) _recent.Enqueue(ban.FromUtc);
        RefreshAddresses();
    }

    private DateTime Now => _time.GetUtcNow().UtcDateTime;

    /// <summary>What the firewall must block.</summary>
    public IReadOnlyCollection<IpKey> Banned => _active.Keys;

    public DateTime? PausedSince { get; private set; }
    public string? PauseReason { get; private set; }
    public BrakeLevel Brake { get; private set; }

    /// <summary>Bans that wait until a safeguard can be checked.</summary>
    public int Waiting => _waiting.Count;

    /// <summary>Why the server's own addresses are unknown, or null. Nothing is banned until they are known.</summary>
    public string? AddressesError { get; private set; }

    /// <summary>Why active administrators couldn't be found out, or null.</summary>
    public string? AdminsError { get; private set; }

    /// <summary>Banned IPs that still got requests through in the last hour.</summary>
    public int Leaks => _leaks.Values.Count(l => l.Count >= LeakRequests && Now - l.LastUtc < TimeSpan.FromHours(1));

    public bool IsEnforced(Rule rule) => rule.Mode == RuleMode.Enforce || _settings.Enforce.Contains(rule.Id);

    public void Configure(ServiceSettings settings)
    {
        _settings = settings;
        _waiting.RemoveAll(w => !IsEnforced(w.Rule));
        BuildNeverBan();
    }

    /// <summary>The addresses behind the DNS names of the never-ban list.</summary>
    /// <param name="pending">A name is still being looked up for the first time, so bans wait.</param>
    public void SetNames(IReadOnlyList<IPAddress> addresses, bool pending)
    {
        (_named, _namesPending) = (addresses, pending);
        BuildNeverBan();
    }

    /// <summary>The server answered on this address (s-ip), so it is one of its own.</summary>
    public void SeenAsServer(IPAddress address)
    {
        if (_seenAsServer.Add(IpKey.From(address))) LiftProtected();
    }

    /// <summary>The IP was unbanned after this request, so the request no longer counts.</summary>
    public bool IsForgotten(IpKey ip, DateTime timeUtc) => _forgotten.Count > 0 && _forgotten.TryGetValue(ip, out var until) && timeUtc <= until;

    /// <summary>Notices requests from an IP that should be blocked.</summary>
    public void Saw(IpKey ip, DateTime timeUtc)
    {
        if (_active.Count == 0 || !_active.TryGetValue(ip, out var ban) || timeUtc <= ban.FromUtc + LeakAfter) return;
        _leaks[ip] = (_leaks.GetValueOrDefault(ip).Count + 1, timeUtc);
    }

    /// <summary>A rule's limit was reached.</summary>
    public void Handle(ILogEvent e, IpKey ip, Rule rule)
    {
        var trigger = new Trigger(ip, e.ClientIp, rule, e.TimeUtc, e.Site, Evidence.Describe(e, rule, mask: false));
        if (IsProtected(trigger)) return;
        if (IsEnforced(rule))
        {
            if (!TryBan(trigger) && _waiting.Count < MaxWaiting) _waiting.Add(trigger);
            return;
        }
        // An observing rule uses the request's own time, so the result is the same as a scan of the log.
        if (ObservedOf(rule).NextStep(ip, rule.StartAt, e.TimeUtc) is { } step) Add(trigger, enforced: false, e.TimeUtc, step);
        else Skipped(trigger, Skip.AlreadyObserved); // or nobody would know what this rule finds when it bans on its own
    }

    /// <summary>
    /// Bans an IP because an administrator said so, and replaces a ban it has. A pause and the brake don't stop it: they protect
    /// against rules. For the ladder it doesn't count. Returns why it was refused, or null.
    /// </summary>
    public ServiceMessage? BanByHand(IpKey ip, TimeSpan length, string note)
    {
        if (length < MinByHand || length > MaxByHand) return ServiceMessage.Of("Error_BanLength");
        ServiceMessage Refuse(string code, params string[] more) => ServiceMessage.Of(code, [ip.ToString(), .. more]);

        // Somebody waits for the answer, so everything is checked now, and nothing is put off.
        RefreshAddresses();
        if (_own.Contains(ip) || _seenAsServer.Contains(ip)) return Refuse("Error_BanOwnAddress");
        if (_neverBan.Contains(ip)) return Refuse("Error_BanNeverBan");
        if (AddressesError is not null) return Refuse("Error_BanCantCheck", AddressesError);
        if (_namesPending) return Refuse("Error_BanNamesPending");
        _adminsRead = null;
        if (!RefreshAdmins()) return Refuse("Error_BanCantCheck", AdminsError!);
        if (_adminIps.Contains(ip)) return Refuse("Error_BanActiveAdmin");

        var now = Now;
        var step = _enforced.LastStep(ip, now);
        _store.End(ip, now, EndReason.Replaced, onlyEnforced: true);
        var ban = _store.Add(new BanRecord(0, ip, true, ByHand, ByHandGroup, now, now + length, step, "", Printable.Clean(note.Trim(), MaxNote)));
        _enforced.Add(ip, step, ban.UntilUtc);
        _active[ip] = ban;
        _leaks.Remove(ip);
        _waiting.RemoveAll(w => w.Ip == ip);
        _logger.LogInformation("Banned {Ip} for {Length} by hand", ip, Durations.Format(length));
        return null;
    }

    /// <summary>On the never-ban list now, or one of the server's own addresses.</summary>
    public bool IsProtected(IpKey ip) => _own.Contains(ip) || _seenAsServer.Contains(ip) || _neverBan.Contains(ip);

    /// <summary>Protected without being on the list: own addresses, gateways and DNS servers.</summary>
    public IReadOnlyList<string> AlwaysProtected =>
        [.. _own.Concat(_seenAsServer).Concat(_infrastructure.Select(IpKey.From)).Distinct().Where(ip => !IPAddress.IsLoopback(ip.Address) && ip != IpKey.From(IPAddress.IPv6Loopback) && !ip.Address.IsIPv6LinkLocal).Select(ip => ip.ToString())];

    /// <summary>Ends bans that are over, and tries waiting ones again.</summary>
    public void Tick()
    {
        var now = Now;
        if (_addressesRead is null || _time.GetUtcNow() - _addressesRead >= AddressesFor) RefreshAddresses();
        foreach (var (ip, ban) in _active)
        {
            if (ban.UntilUtc > now) continue;
            _active.Remove(ip);
            _leaks.Remove(ip);
            _logger.LogInformation("The ban of {Ip} is over", ip);
        }
        if (_waiting.Count > 0)
        {
            var waiting = _waiting.ToArray();
            _waiting.Clear();
            foreach (var trigger in waiting)
                if (!IsProtected(trigger) && !TryBan(trigger)) _waiting.Add(trigger);
        }
        foreach (var (ip, until) in _forgotten)
            if (now - until > RuleLoader.MaxWindow) _forgotten.Remove(ip);
    }

    /// <summary>Daily: forgets what no longer counts.</summary>
    public void Clean()
    {
        _store.Clean(Now, TimeSpan.FromDays(_settings.EvidenceDays));
        foreach (var ladder in _observed.Values) ladder.RemoveOld(Now);
        _enforced.RemoveOld(Now);
    }

    /// <summary>Lifts the ban and clears the IP's record, so it starts from the bottom of the ladder. False when it wasn't banned.</summary>
    public bool Unban(IpKey ip, EndReason reason = EndReason.Unban)
    {
        var ended = _store.End(ip, Now, reason);
        _active.Remove(ip);
        _leaks.Remove(ip);
        _waiting.RemoveAll(w => w.Ip == ip);
        foreach (var ladder in _observed.Values) ladder.Forget(ip);
        _enforced.Forget(ip);
        _forgotten[ip] = Now;
        if (ended > 0) _logger.LogInformation("{Ip} was unbanned ({Reason})", ip, reason);
        return ended > 0;
    }

    /// <summary>Lifts all bans that are in the firewall. Returns the IPs.</summary>
    public IReadOnlyList<IpKey> UnbanAll(EndReason reason = EndReason.Unban)
    {
        var ips = _active.Keys.ToArray();
        foreach (var ip in ips) Unban(ip, reason);
        _waiting.Clear();
        return ips;
    }

    /// <summary>No new bans until <see cref="Resume"/>, also after a restart. Bans that run already go on.</summary>
    public void Pause(string reason)
    {
        PausedSince ??= Now;
        PauseReason = reason;
        _store.SetTime(PausedKey, PausedSince);
        _store.SetState(PauseReasonKey, reason);
        _logger.LogWarning("New bans are paused ({Reason})", reason);
    }

    /// <summary>Ends a pause and releases the brake.</summary>
    public void Resume()
    {
        (PausedSince, PauseReason) = (null, null);
        _store.SetTime(PausedKey, null);
        _store.SetState(PauseReasonKey, null);
        Brake = BrakeLevel.Off;
        _store.SetState(BrakeKey, null);
        _recent.Clear(); // or it would trip again at once
        _store.SetTime(BrakeResetKey, Now);
        _logger.LogWarning("Bans are active again");
    }

    /// <summary>The checks that hold for observing rules too.</summary>
    private bool IsProtected(Trigger t)
    {
        if (_own.Contains(t.Ip) || _seenAsServer.Contains(t.Ip)) return Skipped(t, Skip.OwnAddress);
        return _neverBan.Contains(t.Address) && Skipped(t, Skip.NeverBan);
    }

    /// <summary>False when a safeguard can't be checked now, so the ban has to wait.</summary>
    private bool TryBan(Trigger t)
    {
        var now = Now;
        if (_active.ContainsKey(t.Ip)) return true;
        if (_enforced.NextStep(t.Ip, t.Rule.StartAt, t.TimeUtc) is not { } step) return true; // sent before the last ban ended
        if (now - t.TimeUtc > MaxAge) return Skipped(t, Skip.TooOld);
        if (PausedSince is not null) return Skipped(t, Skip.Paused);
        if (AddressesError is not null || _namesPending) return false;
        if (!RefreshAdmins()) return false;
        if (_adminIps.Contains(t.Ip)) return Skipped(t, Skip.ActiveAdmin);
        if (IsBraked(t.Rule, now)) return Skipped(t, Skip.Brake);

        Add(t, enforced: true, now, step);
        _recent.Enqueue(now);
        return true;
    }

    private BanHistory ObservedOf(Rule rule) => _observed[rule.Source];

    private void Add(Trigger t, bool enforced, DateTime from, int step)
    {
        var ban = _store.Add(new BanRecord(0, t.Ip, enforced, t.Rule.Id, t.Rule.Group, from, from + BanLadder.Steps[step], step, t.Site, t.Evidence));
        (enforced ? _enforced : ObservedOf(t.Rule)).Add(t.Ip, step, ban.UntilUtc);
        if (!enforced) return;
        _active[t.Ip] = ban;
        _logger.LogInformation("Banned {Ip} for {Length}: {Rule} on {Site}", t.Ip, Durations.Format(BanLadder.Steps[step]), t.Rule.Id, t.Site);
    }

    private bool IsBraked(Rule rule, DateTime now)
    {
        while (_recent.TryPeek(out var first) && first <= now.AddMinutes(-_settings.Brake.Minutes)) _recent.Dequeue();
        var level = _recent.Count >= _settings.Brake.ExploitBans ? BrakeLevel.Full : _recent.Count >= _settings.Brake.Bans ? BrakeLevel.KeepExploits : BrakeLevel.Off;
        if (level > Brake)
        {
            Brake = level;
            _store.SetState(BrakeKey, level.ToString());
            _logger.LogWarning("Emergency brake: {Count} bans in {Minutes} minutes. {What} until \"logbouncer resume\"", _recent.Count, _settings.Brake.Minutes,
                level == BrakeLevel.Full ? "No new bans" : "Only exploit and injection rules ban");
        }
        return Brake == BrakeLevel.Full || (Brake == BrakeLevel.KeepExploits && rule.Group is not ("exploit" or "injection"));
    }

    private bool Skipped(Trigger t, Skip reason)
    {
        _store.AddSkip(t.Ip, t.Rule.Id, reason, t.TimeUtc, t.Site, t.Evidence);
        return true;
    }

    private void RefreshAddresses()
    {
        _addressesRead = _time.GetUtcNow();
        try
        {
            var read = _addresses.Read();
            if (read.Own.Count == 0) throw new InvalidOperationException("No network address was found.");
            _own = [.. read.Own.Select(IpKey.From)];
            _infrastructure = read.Infrastructure;
            AddressesError = null;
        }
        catch (Exception ex)
        {
            if (AddressesError is null) _logger.LogWarning(ex, "The server's own addresses can't be read");
            AddressesError = ex.Message;
        }
        BuildNeverBan();
    }

    private bool RefreshAdmins()
    {
        var now = _time.GetUtcNow();
        if (_adminsRead is not null && now - _adminsRead < AdminsFor) return AdminsError is null;
        _adminsRead = now;
        try
        {
            _adminIps = [.. _admins.Read().Select(IpKey.From)];
            AdminsError = null;
        }
        catch (Exception ex)
        {
            if (AdminsError is null) _logger.LogWarning(ex, "Active administrators can't be found out");
            AdminsError = ex.Message;
        }
        return AdminsError is null;
    }

    private void BuildNeverBan()
    {
        _neverBan = new NeverBanList([.. _settings.NeverBan, .. _infrastructure.Concat(_named).Select(a => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a)
            .Select(a => new IPNetwork(new IPAddress(a.GetAddressBytes()), a.GetAddressBytes().Length * 8))]);
        LiftProtected();
    }

    private void LiftProtected()
    {
        foreach (var ip in _active.Keys.Where(IsProtected).ToArray())
        {
            Unban(ip, EndReason.NeverBan);
            _logger.LogWarning("The ban of {Ip} was lifted: the address is protected now", ip);
        }
    }
}
