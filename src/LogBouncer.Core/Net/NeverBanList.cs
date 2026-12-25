using System.Diagnostics.CodeAnalysis;
using System.Net;

namespace LogBouncer.Core.Net;

/// <summary>Addresses and CIDR ranges that are never banned.</summary>
public sealed class NeverBanList(IEnumerable<IPNetwork> networks)
{
    private readonly IPNetwork[] _networks = [.. networks];

    /// <summary>Loopback, private and link-local ranges.</summary>
    public static IReadOnlyList<IPNetwork> Defaults { get; } =
    [
        IPNetwork.Parse("127.0.0.0/8"), IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.168.0.0/16"), IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("::1/128"), IPNetwork.Parse("fc00::/7"), IPNetwork.Parse("fe80::/10"),
    ];

    /// <summary>
    /// A full DNS name such as office.example.com. A mistyped address (203.0.113, 203.0.113.256) is not one: the last part of
    /// a name is never a number.
    /// </summary>
    public static bool IsDnsName(string text) => text.Length <= 253 && text.Contains('.') && Uri.CheckHostName(text) == UriHostNameType.Dns
        && text.Split('.') is var parts && parts.All(p => p.Length > 0) && !parts[^1].All(char.IsAsciiDigit);

    /// <summary>Accepts "203.0.113.7" and "203.0.113.0/24". Host bits are cleared, so "203.0.113.7/24" works too.</summary>
    public static bool TryParse(string text, [NotNullWhen(true)] out IPNetwork? network)
    {
        network = null;
        var slash = text.IndexOf('/');
        if (!IPAddress.TryParse(slash < 0 ? text : text[..slash], out var address)) return false;
        // IPAddress accepts "5" and "10.1" as shorthand; in a safety list that is a typing mistake.
        var isV4 = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
        if (isV4 && text.AsSpan(0, slash < 0 ? text.Length : slash).Count('.') != 3) return false;
        var bits = isV4 ? 32 : 128;
        var prefix = bits;
        if (slash >= 0 && (!int.TryParse(text.AsSpan(slash + 1), System.Globalization.NumberStyles.None, null, out prefix) || prefix > bits)) return false;

        var bytes = address.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var keep = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - keep));
        }
        network = new IPNetwork(new IPAddress(bytes), prefix);
        return true;
    }

    /// <summary>True when the address is listed, or when banning its key would also ban a listed address (an IPv6 /64).</summary>
    public bool Contains(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return _networks.Any(n => n.Contains(address)) || Contains(IpKey.From(address));
    }

    /// <summary>True when banning the key would ban a listed address.</summary>
    public bool Contains(IpKey key)
    {
        var address = key.Address;
        foreach (var network in _networks)
        {
            if (network.Contains(address)) return true;
            if (key.IsIPv6 && network.PrefixLength > 64 && IpKey.From(network.BaseAddress) == key) return true;
        }
        return false;
    }
}
