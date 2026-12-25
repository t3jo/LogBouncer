using System.Diagnostics;
using System.Globalization;
using LogBouncer.Core.Blocking;
using LogBouncer.Core.Net;
using Microsoft.Extensions.Logging.Abstractions;

namespace LogBouncer.Windows.Tests;

/// <summary>
/// Writes to the real firewall. Runs only when LOGBOUNCER_FIREWALL=1, elevated: use scripts\dev\Test-Elevated.ps1. Only documentation
/// addresses and a rule prefix of its own; the rules are removed afterwards.
/// </summary>
[Trait("Category", "Firewall")]
public sealed class FirewallTests : IDisposable
{
    private const string Prefix = "LogBouncer test";

    private static bool Enabled => Environment.GetEnvironmentVariable("LOGBOUNCER_FIREWALL") == "1";
    private readonly ComFirewall _firewall = new(Prefix);

    public FirewallTests() => RemoveAll();
    public void Dispose() => RemoveAll();

    private void RemoveAll()
    {
        if (!Enabled) return;
        foreach (var name in _firewall.Read().Select(r => r.Name).Distinct().ToArray()) _firewall.Remove(name);
    }

    private FirewallBans Bans(int perRule = 1000) => new(_firewall, Prefix, TimeProvider.System, NullLogger<FirewallBans>.Instance, perRule);

    /// <summary>IPv6 documentation networks, because the IPv4 ones hold only 768 addresses; every tenth is IPv4 while there are any.</summary>
    private static IpKey[] Ips(int count) => [.. Enumerable.Range(0, count).Select(i =>
        IpKey.TryParse(i % 10 == 0 && i / 10 < 254 ? $"203.0.113.{i / 10 + 1}" : string.Create(CultureInfo.InvariantCulture, $"2001:db8:{i >> 8:x}:{i & 0xFF:x}::1"), out var ip) ? ip : throw new InvalidOperationException())];

    [Fact]
    public void Adds_changes_and_removes_rules()
    {
        if (!Enabled) return;
        var bans = Bans(perRule: 10);
        bans.Sync(Ips(25));
        Assert.Null(bans.Error);
        var rules = _firewall.Read();
        Assert.Equal(3, rules.Count);
        Assert.All(rules, r => Assert.True(r.IsIntact));
        Assert.Equal(Ips(25).Select(i => i.ToString()).Order(), rules.SelectMany(r => r.Addresses).Order());
        bans.Sync(Ips(5));
        Assert.Null(bans.Error);
        Assert.Equal(5, Assert.Single(_firewall.Read()).Addresses.Count);
        bans.Sync([]);
        Assert.Empty(_firewall.Read());
    }

    [Fact]
    public void Repairs_what_something_else_changed()
    {
        if (!Enabled) return;
        Bans().Sync(Ips(3));
        dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;
        var rule = policy.Rules.Item(Prefix + " 001");
        rule.Enabled = false; // off first: with "*" this rule would block everyone
        rule.RemoteAddresses = "*";
        Assert.False(Assert.Single(_firewall.Read()).IsIntact);
        var bans = Bans();
        bans.Sync(Ips(3));
        Assert.Null(bans.Error);
        var repaired = Assert.Single(_firewall.Read());
        Assert.True(repaired.IsIntact);
        Assert.Equal(3, repaired.Addresses.Count);
    }

    [Theory]
    [InlineData(1000, 1000)]
    [InlineData(5000, 1000)]
    [InlineData(10000, 1000)]
    [InlineData(10000, 5000)]
    [InlineData(10000, 10000)]
    public void Measure(int count, int perRule)
    {
        if (!Enabled) return;
        var bans = Bans(perRule);
        var ips = Ips(count);
        var watch = Stopwatch.StartNew();
        bans.Sync(ips);
        var write = watch.Elapsed;
        Assert.Null(bans.Error);
        watch.Restart();
        var read = _firewall.Read();
        var readTime = watch.Elapsed;
        Assert.Equal(count, read.Sum(r => r.Addresses.Count));
        watch.Restart();
        bans.Sync(ips[1..]); // one ban ends
        var change = watch.Elapsed;
        Assert.Null(bans.Error);
        watch.Restart();
        bans.Sync([]);
        var remove = watch.Elapsed;
        if (Environment.GetEnvironmentVariable("LOGBOUNCER_RESULTS") is { Length: > 0 } results)
            File.AppendAllText(results, string.Create(CultureInfo.InvariantCulture,
                $"{count} addresses, {perRule} per rule: write all {write.TotalMilliseconds:0} ms, read {readTime.TotalMilliseconds:0} ms, change one {change.TotalMilliseconds:0} ms, remove all {remove.TotalMilliseconds:0} ms{Environment.NewLine}"));
    }
}
