using System.Globalization;
using LogBouncer.Core.Net;
using Microsoft.Extensions.Logging;

namespace LogBouncer.Core.Blocking;

/// <summary>
/// Keeps the firewall in line with the list of bans. Bans are spread over rules "[prefix] 001", "002" and so on, and only the
/// rules that change are written.
/// </summary>
public sealed class FirewallBans(IFirewall firewall, string prefix, TimeProvider time, ILogger<FirewallBans> logger, int perRule = 1000)
{
    public const string DefaultPrefix = "LogBouncer ban";

    /// <summary>How often the firewall is read again, to repair what something else changed.</summary>
    private static readonly TimeSpan ReadEvery = TimeSpan.FromMinutes(5);

    private readonly SortedDictionary<int, HashSet<IpKey>> _rules = [];
    private DateTimeOffset? _lastRead;

    /// <summary>What went wrong last time, or null.</summary>
    public string? Error { get; private set; }

    /// <summary>Makes the firewall block these IPs and no others. A failure is kept in <see cref="Error"/> and tried again next time.</summary>
    public void Sync(IReadOnlyCollection<IpKey> banned)
    {
        try
        {
            if (_lastRead is null || time.GetUtcNow() - _lastRead >= ReadEvery) Read();
            Apply(banned.ToHashSet());
            Error = null;
        }
        catch (Exception ex)
        {
            // COM reports failures as many exception types. What the firewall holds now is unknown, so it is read again.
            _lastRead = null;
            if (Error != ex.Message) logger.LogError(ex, "The firewall could not be updated");
            Error = ex.Message;
        }
    }

    private void Read()
    {
        _rules.Clear();
        // The firewall allows several rules with one name.
        foreach (var same in firewall.Read().GroupBy(r => r.Name, StringComparer.OrdinalIgnoreCase))
        {
            var rule = same.First();
            var ips = new HashSet<IpKey>();
            // A rule that covers anything but single banned addresses isn't ours any more, or blocks everyone.
            var sound = same.Count() == 1 && rule.IsIntact && Number(rule.Name) > 0 && rule.Addresses.Count > 0 && rule.Addresses.Count <= perRule
                && rule.Addresses.All(a => IpKey.TryParse(a, out var ip) && ip.ToString() == a && ips.Add(ip));
            if (sound) _rules.Add(Number(rule.Name), ips);
            else
            {
                logger.LogWarning("The firewall rule {Name} was changed or is damaged; it is made again", rule.Name);
                firewall.Remove(rule.Name);
            }
        }
        _lastRead = time.GetUtcNow();
    }

    private void Apply(HashSet<IpKey> banned)
    {
        var changed = new HashSet<int>();
        var missing = new HashSet<IpKey>(banned);
        foreach (var (number, ips) in _rules)
        {
            // An IP that is in two rules stays in the first one.
            if (ips.RemoveWhere(ip => !missing.Remove(ip)) > 0) changed.Add(number);
        }
        var next = 1;
        foreach (var ip in missing)
        {
            while (_rules.TryGetValue(next, out var full) && full.Count >= perRule) next++;
            if (!_rules.TryGetValue(next, out var rule)) _rules.Add(next, rule = []);
            rule.Add(ip);
            changed.Add(next);
        }
        foreach (var number in changed)
        {
            var name = Name(number);
            if (_rules[number].Count == 0)
            {
                firewall.Remove(name);
                _rules.Remove(number);
            }
            else firewall.Write(name, [.. _rules[number].Select(ip => ip.ToString())]);
        }
    }

    private string Name(int number) => string.Create(CultureInfo.InvariantCulture, $"{prefix} {number:000}");

    /// <summary>The number in the rule's name, or 0 when the name isn't exactly one of ours.</summary>
    private int Number(string name) =>
        name.Length > prefix.Length + 1 && int.TryParse(name.AsSpan(prefix.Length + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var n) && Name(n) == name ? n : 0;
}
