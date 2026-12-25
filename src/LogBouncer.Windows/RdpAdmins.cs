using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Net.NetworkInformation;
using System.Xml.Linq;
using LogBouncer.Core.Net;
using LogBouncer.Core.Watching;
using Microsoft.Win32;

namespace LogBouncer.Windows;

/// <summary>
/// Addresses with an open Remote Desktop connection and a successful logon in the last 7 days. Both are needed: attackers
/// who guess passwords have open connections too. The client address in the session's own data isn't used, because the
/// client sends it and could claim any.
/// </summary>
public sealed class RdpAdmins : IActiveAdmins
{
    private const string Log = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

    /// <summary>21: logon succeeded. 25: reconnected to a session.</summary>
    private const string Query = "*[System[(EventID=21 or EventID=25) and TimeCreated[timediff(@SystemTime) <= 604800000]]]";

    public IReadOnlyCollection<IPAddress> Read()
    {
        var connected = Connected();
        return connected.Count == 0 ? [] : LoggedOn(connected);
    }

    private static HashSet<IpKey> Connected()
    {
        var port = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "PortNumber", null) as int? ?? 3389;
        return [.. IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections()
            .Where(c => c.LocalEndPoint.Port == port && c.State == TcpState.Established).Select(c => IpKey.From(c.RemoteEndPoint.Address))];
    }

    private static List<IPAddress> LoggedOn(HashSet<IpKey> connected)
    {
        var found = new List<IPAddress>();
        using var reader = new EventLogReader(new EventLogQuery(Log, PathType.LogName, Query) { ReverseDirection = true });
        while (connected.Count > 0 && reader.ReadEvent() is { } e)
        {
            using (e)
                if (AddressIn(e.ToXml()) is { } address && connected.Remove(IpKey.From(address))) found.Add(address);
        }
        return found;
    }

    /// <summary>The "Source Network Address" of an event, or null for a logon at the console ("LOCAL").</summary>
    internal static IPAddress? AddressIn(string eventXml) =>
        IPAddress.TryParse(XDocument.Parse(eventXml).Root?.Elements().FirstOrDefault(e => e.Name.LocalName == "UserData")?
            .Descendants().FirstOrDefault(e => e.Name.LocalName == "Address")?.Value, out var address) ? address : null;
}
