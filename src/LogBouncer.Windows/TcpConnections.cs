using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using LogBouncer.Core.Blocking;
using LogBouncer.Core.Net;

namespace LogBouncer.Windows;

/// <summary>Closes open TCP connections. Needs administrator rights.</summary>
public sealed class TcpConnections : IConnections
{
    private const uint DeleteTcb = 12;

    /// <summary>What SetTcpEntry returns without administrator rights. Its own text says nothing.</summary>
    private const int NoMessage = 317;

    public CloseResult Close(IReadOnlyCollection<IpKey> ips)
    {
        if (ips.Count == 0) return default;
        var banned = ips as IReadOnlySet<IpKey> ?? ips.ToHashSet();
        return Close(c => banned.Contains(IpKey.From(c.RemoteEndPoint.Address)));
    }

    internal static CloseResult Close(Func<TcpConnectionInformation, bool> which)
    {
        var errors = new Dictionary<(IPEndPoint, IPEndPoint), int>();
        var closed = 0;
        foreach (var connection in Open().Where(which))
        {
            var error = Delete(connection);
            if (error == 0) closed++;
            else errors[(connection.LocalEndPoint, connection.RemoteEndPoint)] = error;
        }
        if (errors.Count == 0) return new CloseResult(closed, 0, null);
        // It may have closed by itself in the meantime.
        var left = Open().Select(c => (c.LocalEndPoint, c.RemoteEndPoint)).Where(errors.ContainsKey).ToArray();
        return new CloseResult(closed + errors.Count - left.Length, left.Length, left.Length == 0 ? null : Describe(errors[left[0]]));
    }

    private static string Describe(int error) => error == NoMessage ? "Windows refused it (error 317). Administrator rights are needed." : new Win32Exception(error).Message;

    private static IEnumerable<TcpConnectionInformation> Open() => IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections()
        .Where(c => c.State == TcpState.Established && IsIPv4(c.RemoteEndPoint.Address) && IsIPv4(c.LocalEndPoint.Address));

    /// <summary>A server that listens for both kinds lists IPv4 clients as ::ffff:203.0.113.7.</summary>
    private static bool IsIPv4(IPAddress address) => address.IsIPv4MappedToIPv6 || address.GetAddressBytes().Length == 4;

    private static int Delete(TcpConnectionInformation connection)
    {
        var row = new Row
        {
            State = DeleteTcb,
            LocalAddress = Address(connection.LocalEndPoint), LocalPort = Port(connection.LocalEndPoint),
            RemoteAddress = Address(connection.RemoteEndPoint), RemotePort = Port(connection.RemoteEndPoint),
        };
        return SetTcpEntry(ref row);
    }

    // Both in network byte order.
    private static uint Address(IPEndPoint e) => BitConverter.ToUInt32((e.Address.IsIPv4MappedToIPv6 ? e.Address.MapToIPv4() : e.Address).GetAddressBytes());
    private static uint Port(IPEndPoint e) => (ushort)IPAddress.HostToNetworkOrder((short)e.Port);

    [StructLayout(LayoutKind.Sequential)]
    private struct Row
    {
        public uint State, LocalAddress, LocalPort, RemoteAddress, RemotePort;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int SetTcpEntry(ref Row row);
}
