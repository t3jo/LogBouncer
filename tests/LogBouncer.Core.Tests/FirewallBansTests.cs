using LogBouncer.Core.Blocking;
using LogBouncer.Core.Net;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;

namespace LogBouncer.Core.Tests;

public sealed class FirewallBansTests
{
    private readonly FakeFirewall _firewall = new();
    private readonly FakeTimeProvider _time = new();

    private FirewallBans Create(int perRule = 3) => new(_firewall, "test", _time, NullLogger<FirewallBans>.Instance, perRule);

    private static IpKey[] Ips(params int[] numbers) => [.. numbers.Select(n => IpKey.TryParse($"203.0.113.{n}", out var ip) ? ip : default)];

    [Fact]
    public void Fills_rules_and_writes_only_what_changes()
    {
        var bans = Create();
        bans.Sync(Ips(1, 2, 3, 4, 5, 6, 7));
        Assert.Equal([3, 3, 1], _firewall.Rules.Values.Select(r => r.Addresses.Count));
        _firewall.Writes.Clear();
        bans.Sync(Ips(1, 2, 3, 4, 5, 6, 7));
        Assert.Empty(_firewall.Writes);
        bans.Sync(Ips(1, 2, 3, 5, 6, 7, 8)); // 4 goes, 8 takes its place
        Assert.Equal(["test 002"], _firewall.Writes);
        bans.Sync(Ips(1));
        Assert.Equal(["203.0.113.1"], _firewall.Blocked);
        Assert.Single(_firewall.Rules);
        bans.Sync([]);
        Assert.Empty(_firewall.Rules);
        Assert.Null(bans.Error);
    }

    [Theory]
    [InlineData("*")]
    [InlineData("LocalSubnet")]
    [InlineData("203.0.113.0/24")]
    [InlineData("203.0.113.1-203.0.113.200")]
    public void A_rule_that_covers_more_than_banned_ips_is_replaced(string address)
    {
        _firewall.Rules["test 001"] = new FirewallRule("test 001", ["203.0.113.1", address], true);
        Create().Sync(Ips(1));
        Assert.Equal(["203.0.113.1"], _firewall.Rules["test 001"].Addresses);
        Assert.Single(_firewall.Rules);
    }

    [Fact]
    public void Leftover_switched_off_empty_and_oddly_named_rules_are_cleaned_up()
    {
        _firewall.Rules["test 001"] = new FirewallRule("test 001", ["203.0.113.1"], IsIntact: false);
        _firewall.Rules["test 002"] = new FirewallRule("test 002", [], true);
        _firewall.Rules["test 003"] = new FirewallRule("test 003", ["203.0.113.9"], true);
        _firewall.Rules["test x"] = new FirewallRule("test x", ["203.0.113.1"], true);
        Create().Sync(Ips(1));
        Assert.Equal(["test 001"], _firewall.Rules.Keys);
        Assert.True(_firewall.Rules["test 001"].IsIntact);
    }

    [Fact]
    public void Existing_rules_are_adopted_and_outside_changes_repaired()
    {
        Create().Sync(Ips(1, 2));
        _firewall.Writes.Clear();
        var bans = Create();
        bans.Sync(Ips(1, 2));
        Assert.Empty(_firewall.Writes);
        _firewall.Rules.Clear();
        _time.Advance(TimeSpan.FromMinutes(6));
        bans.Sync(Ips(1, 2));
        Assert.Equal(["203.0.113.1", "203.0.113.2"], _firewall.Blocked);
    }

    [Fact]
    public void An_ip_in_two_rules_is_kept_once()
    {
        _firewall.Rules["test 001"] = new FirewallRule("test 001", ["203.0.113.1"], true);
        _firewall.Rules["test 002"] = new FirewallRule("test 002", ["203.0.113.1", "203.0.113.2"], true);
        Create().Sync(Ips(1, 2));
        Assert.Equal(["203.0.113.1", "203.0.113.2"], _firewall.Blocked);
    }
}
