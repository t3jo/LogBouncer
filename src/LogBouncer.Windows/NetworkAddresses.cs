using System.Net;
using System.Net.NetworkInformation;
using LogBouncer.Core.Watching;

namespace LogBouncer.Windows;

/// <summary>The addresses of this machine's network adapters, and its gateways and DNS servers.</summary>
public sealed class NetworkAddresses : IMachineAddresses
{
    public MachineAddresses Read()
    {
        var own = new HashSet<IPAddress>();
        var infrastructure = new HashSet<IPAddress>();
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            var properties = adapter.GetIPProperties();
            own.UnionWith(properties.UnicastAddresses.Select(a => a.Address));
            infrastructure.UnionWith(properties.GatewayAddresses.Select(a => a.Address));
            infrastructure.UnionWith(properties.DnsAddresses);
        }
        // An adapter without a gateway can report 0.0.0.0.
        infrastructure.RemoveWhere(a => a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any));
        return new MachineAddresses([.. own], [.. infrastructure]);
    }
}
