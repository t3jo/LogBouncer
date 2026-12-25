using LogBouncer.Core.Control;

namespace LogBouncer.Core.Blocking;

/// <summary>One of the app's own rules as it is in the firewall.</summary>
/// <param name="Addresses">The blocked addresses as the firewall writes them.</param>
/// <param name="IsIntact">It is on, blocks inbound traffic, and applies to all profiles, ports and protocols.</param>
public sealed record FirewallRule(string Name, IReadOnlyList<string> Addresses, bool IsIntact);

/// <summary>The app's block rules in Windows Firewall. Other rules are never touched.</summary>
public interface IFirewall
{
    /// <summary>Rules whose name begins with the app's prefix.</summary>
    IReadOnlyList<FirewallRule> Read();

    /// <summary>
    /// Creates or replaces a rule. The list must not be empty: to Windows Firewall, no address means every address, and the
    /// rule would block the whole server.
    /// </summary>
    void Write(string name, IReadOnlyList<string> addresses);

    /// <summary>Removes every rule with this name.</summary>
    void Remove(string name);

    /// <summary>Reasons why block rules don't work now, such as a firewall that is off.</summary>
    /// <param name="otherFirewall">Another product applies the rules, so Windows Firewall itself may be off.</param>
    IReadOnlyList<ServiceMessage> Problems(bool otherFirewall);
}
