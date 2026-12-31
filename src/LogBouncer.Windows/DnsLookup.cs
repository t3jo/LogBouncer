using System.Diagnostics;
using System.Net;
using LogBouncer.Core.Net;

namespace LogBouncer.Windows;

/// <summary>Asks Windows, and so its DNS servers and hosts file.</summary>
public sealed class DnsLookup : INameLookup
{
    public async Task<IReadOnlyList<IPAddress>> LookupAsync(string name, CancellationToken cancellationToken) =>
        await Dns.GetHostAddressesAsync(name, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Windows keeps an answer as long as its DNS entry says (TTL). It has no documented function to clear that cache, so this is
    /// ipconfig /flushdns. It clears the cache for all programs of the server; they just ask again.
    /// </summary>
    public async Task ForgetAsync(CancellationToken cancellationToken)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "ipconfig.exe"), "/flushdns")
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory,
        };
        using var process = Process.Start(start) ?? throw new InvalidOperationException("ipconfig didn't start.");
        try
        {
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            process.Kill();
            throw;
        }
        if (process.ExitCode != 0) throw new InvalidOperationException($"ipconfig /flushdns ended with {process.ExitCode}.");
    }
}
