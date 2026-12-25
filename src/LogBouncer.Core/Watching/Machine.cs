using System.Net;
using LogBouncer.Core.Control;
using LogBouncer.Core.Following;

namespace LogBouncer.Core.Watching;

// What the service needs to know about the machine. LogBouncer.Windows answers; tests use fakes.

/// <param name="Own">The addresses of the network adapters.</param>
/// <param name="Infrastructure">Gateways and DNS servers.</param>
public sealed record MachineAddresses(IReadOnlyList<IPAddress> Own, IReadOnlyList<IPAddress> Infrastructure);

public interface IMachineAddresses
{
    /// <summary>Throws when they can't be read.</summary>
    MachineAddresses Read();
}

public interface IActiveAdmins
{
    /// <summary>Where administrators are connected from right now. Throws when that can't be found out.</summary>
    IReadOnlyCollection<IPAddress> Read();
}

public sealed record SiteList(IReadOnlyList<LogFolder> Folders, IReadOnlyList<ServiceMessage> Warnings);

public interface ISiteSource
{
    SiteList Read();
}
