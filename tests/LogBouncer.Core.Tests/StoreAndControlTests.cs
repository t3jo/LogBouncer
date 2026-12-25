using LogBouncer.Core.Control;
using LogBouncer.Core.Net;
using LogBouncer.Core.Storage;

namespace LogBouncer.Core.Tests;

public sealed class StoreAndControlTests : IDisposable
{
    private readonly TempFolder _folder = new();
    private static readonly DateTime Now = TestLog.Start;

    public void Dispose() => _folder.Dispose();

    private static IpKey Ip(string text) => IpKey.TryParse(text, out var ip) ? ip : throw new ArgumentException(text);
    private static BanRecord Ban(string ip, DateTime from, TimeSpan length, bool enforced = true) => new(0, Ip(ip), enforced, "r", "g", from, from + length, 0, "W3SVC1", "e");

    [Fact]
    public void A_failed_transaction_leaves_nothing_behind()
    {
        using var store = new Store(_folder.Path("a.db"));
        Assert.Throws<InvalidOperationException>(() => store.InTransaction(() =>
        {
            store.Add(Ban("203.0.113.1", Now, TimeSpan.FromHours(1)));
            throw new InvalidOperationException();
        }));
        Assert.Empty(store.ActiveBans(true, Now));
        store.InTransaction(() => store.Add(Ban("203.0.113.1", Now, TimeSpan.FromHours(1))));
        Assert.Single(store.ActiveBans(true, Now));
    }

    [Fact]
    public void Old_records_are_cleaned_and_the_ladder_is_kept()
    {
        using var store = new Store(_folder.Path("a.db"));
        store.Add(Ban("203.0.113.1", Now.AddDays(-200), TimeSpan.FromHours(1)));
        store.Add(Ban("203.0.113.2", Now.AddDays(-80), TimeSpan.FromHours(1)));
        store.AddSkip(Ip("203.0.113.3"), "r", Skip.Paused, Now.AddDays(-31), "W3SVC1", "e");
        store.Clean(Now, TimeSpan.FromDays(30));
        var last = Assert.Single(store.LastBans(Now));
        Assert.Equal(("203.0.113.2", ""), (last.Ip.ToString(), last.Evidence));
        Assert.Empty(store.SkipsSince(DateTime.UnixEpoch, 10));
    }

    [Fact]
    public void A_database_from_a_newer_version_is_refused()
    {
        using (new Store(_folder.Path("a.db"))) { }
        using (var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={_folder.Path("a.db")};Pooling=False"))
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA user_version = 99";
            command.ExecuteNonQuery();
        }
        Assert.Throws<InvalidDataException>(() => new Store(_folder.Path("a.db")));
    }

    [Theory]
    [InlineData("203.0.113.7", "203.0.113.7")]
    [InlineData("::ffff:203.0.113.7", "203.0.113.7")]
    [InlineData("2001:db8:1:2:3::4", "2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:2::/64", "2001:db8:1:2::/64")]
    public void Ip_keys_can_be_read_back(string text, string key)
    {
        Assert.Equal(key, Ip(text).ToString());
        Assert.Equal(Ip(text), Ip(key));
    }

    [Theory]
    [InlineData("")]
    [InlineData("*")]
    [InlineData("10")]
    [InlineData("10.1")]
    [InlineData("203.0.113.0/24")]
    [InlineData("203.0.113.0/64")]
    [InlineData("LocalSubnet")]
    public void Other_text_is_not_an_ip_key(string text) => Assert.False(IpKey.TryParse(text, out _));

    [Fact]
    public async Task Messages_survive_the_pipe_format()
    {
        using var stream = new MemoryStream();
        await ControlProtocol.WriteAsync(stream, new ControlRequest { Command = ControlCommand.Unban, Ip = "203.0.113.7" }, default);
        stream.Position = 0;
        var request = await ControlProtocol.ReadRequestAsync(stream, default);
        Assert.Equal((ControlCommand.Unban, "203.0.113.7"), (request.Command, request.Ip));
    }

    [Theory]
    [InlineData(new byte[] { 0xFF, 0xFF, 0xFF, 0x7F, 1 })]
    [InlineData(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF, 1 })]
    [InlineData(new byte[] { 0, 0, 0, 0 })]
    [InlineData(new byte[] { 2, 0, 0, 0, (byte)'x', (byte)'y' })]
    public async Task Broken_messages_are_refused(byte[] bytes) =>
        await Assert.ThrowsAsync<InvalidDataException>(() => ControlProtocol.ReadRequestAsync(new MemoryStream(bytes), default));
}
