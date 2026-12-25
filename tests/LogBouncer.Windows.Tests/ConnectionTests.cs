using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using LogBouncer.Core.Net;

namespace LogBouncer.Windows.Tests;

/// <summary>Closes connections that the tests open themselves, on this machine only. Closing needs administrator rights: scripts\dev\Test-Elevated.ps1.</summary>
[Trait("Category", "Firewall")]
public sealed class ConnectionTests
{
    private static bool Enabled => Environment.GetEnvironmentVariable("LOGBOUNCER_FIREWALL") == "1";

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // like most servers: one listener for IPv4 and IPv6
    public void Closes_exactly_the_connection_asked_for(bool dualMode)
    {
        if (!Enabled) return;
        var listener = dualMode ? TcpListener.Create(0) : new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var first = new TcpClient(AddressFamily.InterNetwork);
        using var second = new TcpClient(AddressFamily.InterNetwork);
        first.Connect(IPAddress.Loopback, port);
        using var firstServer = listener.AcceptTcpClient();
        second.Connect(IPAddress.Loopback, port);
        using var secondServer = listener.AcceptTcpClient();

        var result = TcpConnections.Close(ServerSide(port, first));
        Assert.Equal((1, 0, null), (result.Closed, result.Failed, result.Reason));
        Assert.False(StillWorks(first, firstServer));
        Assert.True(StillWorks(second, secondServer));
        listener.Stop();
    }

    [Fact]
    public void Closes_a_connection_that_IIS_holds()
    {
        if (!Enabled) return;
        using var client = new TcpClient(AddressFamily.InterNetwork);
        try { client.Connect(IPAddress.Loopback, 80); }
        catch (SocketException) { Report("skipped: no web server on port 80"); return; }
        client.ReceiveTimeout = 10_000;
        Assert.True(Request(client));
        Assert.True(Request(client)); // the connection stays open between requests
        var shown = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections().Single(ServerSide(80, client));
        var result = TcpConnections.Close(ServerSide(80, client));
        Report($"connection held by IIS, listed as {shown.RemoteEndPoint.Address}: closed {result.Closed}, failed {result.Failed} {result.Reason}");
        Assert.Equal((1, 0), (result.Closed, result.Failed));
        Assert.False(Request(client));
    }

    [Fact]
    public void Leaves_everything_alone_when_nobody_has_a_connection()
    {
        Assert.Equal(default, new TcpConnections().Close([]));
        Assert.True(IpKey.TryParse("203.0.113.7", out var ip));
        Assert.Equal(default, new TcpConnections().Close([ip]));
    }

    private static Func<TcpConnectionInformation, bool> ServerSide(int port, TcpClient client)
    {
        var clientPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;
        return c => c.LocalEndPoint.Port == port && c.RemoteEndPoint.Port == clientPort;
    }

    private static bool StillWorks(TcpClient client, TcpClient server)
    {
        try
        {
            server.ReceiveTimeout = 2000;
            client.GetStream().Write([42]);
            return server.GetStream().ReadByte() == 42;
        }
        catch (Exception ex) when (ex is IOException or SocketException or InvalidOperationException) { return false; }
    }

    /// <summary>Sends a request over the open connection. False when no answer comes back.</summary>
    private static bool Request(TcpClient client)
    {
        try
        {
            var stream = client.GetStream();
            stream.Write(Encoding.ASCII.GetBytes("GET /logbouncer-test/none HTTP/1.1\r\nHost: localhost\r\n\r\n"));
            var text = "";
            var buffer = new byte[16 * 1024];
            while (true)
            {
                var read = stream.Read(buffer);
                if (read == 0) return false;
                text += Encoding.Latin1.GetString(buffer, 0, read);
                var body = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                if (body < 0) continue;
                var length = text[..body].Split("\r\n").First(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))["Content-Length:".Length..];
                if (text.Length >= body + 4 + int.Parse(length, System.Globalization.CultureInfo.InvariantCulture)) return true;
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or InvalidOperationException) { return false; }
    }

    private static void Report(string text)
    {
        if (Environment.GetEnvironmentVariable("LOGBOUNCER_RESULTS") is { Length: > 0 } results) File.AppendAllText(results, text + Environment.NewLine);
    }
}
