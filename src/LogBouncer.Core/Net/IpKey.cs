using System.Net;
using System.Net.Sockets;

namespace LogBouncer.Core.Net;

/// <summary>
/// The unit that is counted and banned: one IPv4 address, or one IPv6 /64, because a single IPv6 customer can use any address
/// in its /64. IPv4 addresses written as IPv6 (::ffff:1.2.3.4) count as IPv4.
/// </summary>
public readonly record struct IpKey
{
    private readonly UInt128 _value;

    public bool IsIPv6 { get; }

    private IpKey(UInt128 value, bool isIPv6)
    {
        _value = value;
        IsIPv6 = isIPv6;
    }

    public static IpKey From(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out _);
        if (address.AddressFamily == AddressFamily.InterNetwork)
            return new IpKey(System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes), false);
        bytes[8..].Clear();
        return new IpKey(System.Buffers.Binary.BinaryPrimitives.ReadUInt128BigEndian(bytes), true);
    }

    /// <summary>Reads an address, or the text <see cref="ToString"/> writes.</summary>
    public static bool TryParse(string? text, out IpKey key)
    {
        key = default;
        if (text is null) return false;
        if (text.EndsWith("/64", StringComparison.Ordinal) && text.Contains(':')) text = text[..^3];
        // IPAddress accepts "5" and "10.1" as shorthand; here that is a typing mistake.
        if (!text.Contains(':') && text.Count(c => c == '.') != 3) return false;
        if (!IPAddress.TryParse(text, out var address)) return false;
        key = From(address);
        return true;
    }

    /// <summary>The address itself, or the first address of the /64.</summary>
    public IPAddress Address
    {
        get
        {
            Span<byte> bytes = stackalloc byte[16];
            if (IsIPv6)
            {
                System.Buffers.Binary.BinaryPrimitives.WriteUInt128BigEndian(bytes, _value);
                return new IPAddress(bytes);
            }
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(bytes, (uint)_value);
            return new IPAddress(bytes[..4]);
        }
    }

    public override string ToString() => IsIPv6 ? $"{Address}/64" : Address.ToString();
}
