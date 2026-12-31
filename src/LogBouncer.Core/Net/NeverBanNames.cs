using System.Net;
using System.Text.Json;
using LogBouncer.Core.Control;
using LogBouncer.Core.Storage;
using Microsoft.Extensions.Logging;

namespace LogBouncer.Core.Net;

public interface INameLookup
{
    /// <summary>The addresses behind a DNS name. Throws when it can't be found.</summary>
    Task<IReadOnlyList<IPAddress>> LookupAsync(string name, CancellationToken cancellationToken);

    /// <summary>Forgets stored answers, so that the next lookup asks a DNS server. Throws when that fails.</summary>
    Task ForgetAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Looks up the DNS names of the never-ban list. That happens beside the service's loop, because a DNS server can take long to
/// answer; the loop picks the result up in <see cref="Refresh"/>. When a lookup fails, the last known addresses stay.
/// </summary>
public sealed class NeverBanNames(INameLookup lookup, Store store, TimeProvider time, ILogger<NeverBanNames> logger)
{
    private const string StateKey = "never_ban_names";
    private const int MaxAddresses = 64;
    private static readonly TimeSpan Every = TimeSpan.FromMinutes(5), AfterFailure = TimeSpan.FromMinutes(1), Timeout = TimeSpan.FromSeconds(10);

    private sealed record Result(string Name, IReadOnlyList<IPAddress>? Addresses);

    /// <param name="NotForgotten">Why the stored answers are still there, or null.</param>
    private sealed record Answers(IReadOnlyList<Result> Results, string? NotForgotten);

    private Dictionary<string, IReadOnlyList<IPAddress>>? _known;
    private IReadOnlyList<string> _names = [];
    private HashSet<string> _failed = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _tried = new(StringComparer.OrdinalIgnoreCase);
    private Task<Answers>? _running;
    private DateTimeOffset _next;
    private bool _again, _notForgotten;

    /// <summary>A new name hasn't been looked up yet, so it isn't known whom it protects.</summary>
    public bool IsPending => _names.Any(n => !_tried.Contains(n) && !Known.ContainsKey(n));

    public IReadOnlyList<IPAddress> Addresses => [.. _names.SelectMany(AddressesOf).Distinct()];

    public IReadOnlyList<string> Names => _names;

    public IReadOnlyList<IPAddress> AddressesOf(string name) => Known.GetValueOrDefault(name) ?? [];

    public IEnumerable<ServiceMessage> Problems => _names.Where(_failed.Contains).Select(name => Known.ContainsKey(name)
        ? ServiceMessage.Of("Problem_NameLastKnown", name)
        : ServiceMessage.Of("Problem_NameUnknown", name)).Concat(_notForgotten ? [ServiceMessage.Of("Problem_DnsCache")] : []);

    private Dictionary<string, IReadOnlyList<IPAddress>> Known => _known ??= Load();

    public void Configure(IReadOnlyList<string> names)
    {
        if (names.Any(n => !_names.Contains(n, StringComparer.OrdinalIgnoreCase))) _next = default;
        _names = names;
    }

    /// <summary>
    /// Somebody says that a name has moved: the next <see cref="Refresh"/> forgets stored answers and looks all names up. A lookup
    /// that is running may still have an old answer, so another one follows it. False when there are no names.
    /// </summary>
    public bool LookAgain() => _again = _names.Count > 0;

    /// <summary>Takes over a finished lookup and starts the next one when it is due. True when <see cref="Addresses"/> or
    /// <see cref="IsPending"/> may have changed.</summary>
    public bool Refresh()
    {
        var changed = false;
        if (_running is { IsCompleted: true })
        {
            changed = Take(_running.Result);
            _running = null;
        }
        if (_running is null && _names.Count > 0 && (_again || time.GetUtcNow() >= _next))
        {
            _next = time.GetUtcNow() + Every;
            var (names, forget) = (_names, _again);
            _again = false;
            _running = Task.Run(async () =>
            {
                var notForgotten = forget ? await ForgetAsync().ConfigureAwait(false) : null;
                return new Answers(await Task.WhenAll(names.Select(LookupAsync)).ConfigureAwait(false), notForgotten);
            });
        }
        return changed;
    }

    /// <summary>For tests: the lookup that is running now.</summary>
    internal Task Running => _running ?? Task.CompletedTask;

    private bool Take(Answers answers)
    {
        _notForgotten = answers.NotForgotten is not null;
        if (_notForgotten) logger.LogWarning("The DNS cache can't be cleared: {Reason}", answers.NotForgotten);
        foreach (var (name, addresses) in answers.Results)
        {
            _tried.Add(name);
            if (addresses is null)
            {
                if (_failed.Add(name)) logger.LogWarning("The name {Name} of the never-ban list can't be looked up", name);
                _next = time.GetUtcNow() + AfterFailure;
                continue;
            }
            _failed.Remove(name);
            if (Known.TryGetValue(name, out var before) && before.ToHashSet().SetEquals(addresses)) continue;
            Known[name] = addresses;
            logger.LogInformation("{Name} on the never-ban list is now {Addresses}", name, string.Join(", ", addresses));
        }
        foreach (var name in Known.Keys.Where(n => !_names.Contains(n, StringComparer.OrdinalIgnoreCase)).ToArray()) Known.Remove(name);
        store.SetState(StateKey, JsonSerializer.Serialize(Known.ToDictionary(k => k.Key, k => string.Join(',', k.Value)), SettingsJsonContext.Default.DictionaryStringString));
        return true;
    }

    private async Task<string?> ForgetAsync()
    {
        try
        {
            using var timeout = new CancellationTokenSource(Timeout);
            await lookup.ForgetAsync(timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false);
            return null;
        }
        catch (Exception ex)
        {
            return ex.Message; // the names are looked up all the same
        }
    }

    private async Task<Result> LookupAsync(string name)
    {
        try
        {
            using var timeout = new CancellationTokenSource(Timeout);
            var found = await lookup.LookupAsync(name, timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false);
            // 0.0.0.0 and :: are what some DNS filters answer for a name they block.
            var usable = found.Select(a => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a).Where(a => !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any)).Distinct().Take(MaxAddresses).ToArray();
            return new Result(name, usable.Length == 0 ? null : usable);
        }
        catch (Exception)
        {
            return new Result(name, null); // whatever went wrong, the last known addresses stay
        }
    }

    private Dictionary<string, IReadOnlyList<IPAddress>> Load()
    {
        var known = new Dictionary<string, IReadOnlyList<IPAddress>>(StringComparer.OrdinalIgnoreCase);
        if (store.GetState(StateKey) is not { } text) return known;
        foreach (var (name, list) in JsonSerializer.Deserialize(text, SettingsJsonContext.Default.DictionaryStringString) ?? [])
            known[name] = [.. list.Split(',').Select(a => IPAddress.TryParse(a, out var address) ? address : null).OfType<IPAddress>()];
        return known;
    }
}
