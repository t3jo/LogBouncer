using LogBouncer.Core.Net;

namespace LogBouncer.Core.Blocking;

/// <param name="Closed">Connections that were cut.</param>
/// <param name="Failed">Connections that are still open although they should have been cut.</param>
/// <param name="Reason">Why, or null.</param>
public readonly record struct CloseResult(int Closed, int Failed, string? Reason);

/// <summary>The machine's open network connections. A block rule stops new ones only.</summary>
public interface IConnections
{
    /// <summary>Closes the open IPv4 connections of these IPs. Windows has no function for IPv6.</summary>
    CloseResult Close(IReadOnlyCollection<IpKey> ips);
}
