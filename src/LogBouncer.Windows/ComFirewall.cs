using System.Globalization;
using System.Net;
using LogBouncer.Core.Blocking;
using LogBouncer.Core.Control;
using LogBouncer.Core.Net;

namespace LogBouncer.Windows;

/// <summary>
/// Windows Firewall through its COM interface, late bound because COMReference doesn't build with the dotnet CLI. Writing needs
/// administrator rights.
/// </summary>
public sealed class ComFirewall(string prefix) : IFirewall
{
    private const int Inbound = 1, Block = 0, AnyProtocol = 256, AllProfiles = 0x7FFFFFFF;
    private const string Everyone = "*";

    private static readonly (int Type, string Name)[] Profiles = [(1, "Domain"), (2, "Private"), (4, "Public")];

    public IReadOnlyList<FirewallRule> Read()
    {
        var rules = new List<FirewallRule>();
        foreach (var rule in Policy().Rules)
        {
            string? name = rule.Name;
            if (name is not null && name.StartsWith(prefix + " ", StringComparison.OrdinalIgnoreCase))
                rules.Add(new FirewallRule(name, Split((string?)rule.RemoteAddresses), IsIntact(rule)));
        }
        return rules;
    }

    public void Write(string name, IReadOnlyList<string> addresses)
    {
        // Only addresses this app makes itself. Anything else, or nothing at all, could block everyone.
        if (addresses.Count == 0) throw new ArgumentException("A block rule without addresses would block everyone.", nameof(addresses));
        if (addresses.FirstOrDefault(a => !IpKey.TryParse(a, out _)) is { } wrong) throw new ArgumentException($"Not an address: {wrong}", nameof(addresses));
        if (!name.StartsWith(prefix + " ", StringComparison.Ordinal)) throw new ArgumentException("Not one of the app's rules.", nameof(name));

        var rules = Policy().Rules;
        var existing = Find(rules, name);
        var list = string.Join(',', addresses);
        if (existing is not null) existing.RemoteAddresses = list; // in one step: nobody is let in meanwhile
        else
        {
            dynamic rule = Create("HNetCfg.FWRule");
            rule.Name = name;
            rule.Description = "Made by LogBouncer. It is changed and removed automatically.";
            rule.Grouping = "LogBouncer";
            rule.Direction = Inbound;
            rule.Action = Block;
            rule.Protocol = AnyProtocol;
            rule.Profiles = AllProfiles;
            rule.RemoteAddresses = list;
            rule.Enabled = true;
            rules.Add(rule);
        }

        var written = Find(rules, name);
        if (written is not null && IsIntact(written!) && new HashSet<string>(Split((string?)written!.RemoteAddresses)).SetEquals(addresses)) return;
        Remove(name);
        throw new InvalidOperationException($"Windows Firewall didn't store the rule {name} as asked, so it was removed.");
    }

    public void Remove(string name)
    {
        if (!name.StartsWith(prefix + " ", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Not one of the app's rules.", nameof(name));
        var rules = Policy().Rules;
        // Several rules can have the same name; each call removes one.
        for (var i = 0; i < 100 && Find(rules, name) is not null; i++) rules.Remove(name);
    }

    public IReadOnlyList<ServiceMessage> Problems(bool otherFirewall)
    {
        var problems = new List<ServiceMessage>();
        var policy = Policy();
        int active = policy.CurrentProfileTypes;
        foreach (var (type, name) in Profiles)
            if (!otherFirewall && (active & type) != 0 && !(bool)policy.FirewallEnabled[type])
                problems.Add(ServiceMessage.Of("Problem_FirewallOff", name));
        if ((int)policy.LocalPolicyModifyState == 1)
            problems.Add(ServiceMessage.Of("Problem_GroupPolicy"));
        return problems;
    }

    /// <summary>Splits the firewall's address list, and writes single addresses the way <see cref="IpKey"/> does.</summary>
    internal static IReadOnlyList<string> Split(string? list) =>
        string.IsNullOrWhiteSpace(list) ? [Everyone] : [.. list.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Select(Normalize)];

    private static string Normalize(string text)
    {
        var slash = text.IndexOf('/');
        if (slash < 0) return IPAddress.TryParse(text, out var single) && single.GetAddressBytes().Length == 4 ? single.ToString() : text;
        if (!IPAddress.TryParse(text.AsSpan(0, slash), out var address)) return text;
        var suffix = text[(slash + 1)..];
        if (address.GetAddressBytes().Length == 4) return suffix is "255.255.255.255" or "32" ? address.ToString() : text;
        return suffix == 64.ToString(CultureInfo.InvariantCulture) && IpKey.From(address) is var key && key.Address.Equals(address) ? key.ToString() : text;
    }

    private static bool IsIntact(dynamic rule) =>
        (bool)rule.Enabled && (int)rule.Direction == Inbound && (int)rule.Action == Block && (int)rule.Protocol == AnyProtocol
        && ((int)rule.Profiles & 7) == 7 && (string?)rule.LocalAddresses is null or "" or Everyone
        && (string?)rule.ApplicationName is null or "" && (string?)rule.ServiceName is null or "" && (string?)rule.InterfaceTypes is null or "" or "All";

    private static dynamic? Find(dynamic rules, string name)
    {
        try
        {
            return rules.Item(name);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    private static dynamic Policy() => Create("HNetCfg.FwPolicy2");

    private static dynamic Create(string progId) =>
        Activator.CreateInstance(Type.GetTypeFromProgID(progId, throwOnError: true)!) ?? throw new InvalidOperationException("Windows Firewall isn't available.");
}
