using System.Net;
using LogBouncer.Core.Net;

namespace LogBouncer.Windows;

/// <summary>Asks Windows, and so its DNS servers and hosts file.</summary>
public sealed class DnsLookup : INameLookup
{
    public async Task<IReadOnlyList<IPAddress>> LookupAsync(string name, CancellationToken cancellationToken) =>
        await Dns.GetHostAddressesAsync(name, cancellationToken).ConfigureAwait(false);
}
