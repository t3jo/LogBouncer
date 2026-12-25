using System.Net;
using LogBouncer.Core.Net;
using LogBouncer.Core.Text;

namespace LogBouncer.Core.Tests;

public sealed class UrlDecoderTests
{
    [Theory]
    [InlineData("/plain", "/plain")]
    [InlineData("/a%20b", "/a b")]
    [InlineData("%2e%2e%2f", "../")]
    [InlineData("%252e%252e%252f", "../")]           // encoded twice
    [InlineData("%25252e", "%2e")]                    // three times: stops after two
    [InlineData("%E2%80%9C", "\u201C")]
    [InlineData("%u201C", "\u201C")]
    [InlineData("100%", "100%")]
    [InlineData("%zz%4", "%zz%4")]
    [InlineData("%FF", "\uFFFD")]
    public void Decodes(string text, string expected) => Assert.Equal(expected, UrlDecoder.Decode(text));

    [Fact]
    public void Plus_is_a_space_only_in_queries_and_an_encoded_plus_stays()
    {
        Assert.Equal("a b", UrlDecoder.Decode("a+b", plusIsSpace: true));
        Assert.Equal("a+b", UrlDecoder.Decode("a%2Bb", plusIsSpace: true));
        Assert.Equal("a+b", UrlDecoder.Decode("a+b"));
    }
}

public sealed class PrintableTests
{
    [Fact]
    public void Removes_what_could_control_a_terminal() =>
        Assert.Equal("a?[31mb?c?d", Printable.Clean("a\u001b[31mb\u202Ec\u2028d", 100));

    [Fact]
    public void Cuts_long_text() => Assert.Equal("abcde...", Printable.Clean("abcdefghijkl", 8));
}

public sealed class NetTests
{
    private static IpKey Key(string ip) => IpKey.From(IPAddress.Parse(ip));

    [Fact]
    public void Ipv6_counts_per_64_and_ipv4_per_address()
    {
        Assert.Equal(Key("2001:db8:1:2::1"), Key("2001:db8:1:2:ffff::9"));
        Assert.NotEqual(Key("2001:db8:1:2::1"), Key("2001:db8:1:3::1"));
        Assert.NotEqual(Key("203.0.113.7"), Key("203.0.113.8"));
        Assert.Equal("2001:db8:1:2::/64", Key("2001:db8:1:2::1").ToString());
        Assert.Equal("203.0.113.7", Key("::ffff:203.0.113.7").ToString());
        Assert.NotEqual(Key("0.0.0.1"), Key("::1"));
    }

    [Theory]
    [InlineData("203.0.113.7", "203.0.113.7", true)]
    [InlineData("203.0.113.7", "203.0.113.8", false)]
    [InlineData("203.0.113.7/24", "203.0.113.200", true)]
    [InlineData("203.0.113.0/24", "::ffff:203.0.113.200", true)]
    [InlineData("2001:db8::/32", "2001:db8:5::1", true)]
    [InlineData("2001:db8::1", "2001:db8::2", true)] // a ban on ::2 would cover the /64 that ::1 is in
    [InlineData("2001:db8::1", "2001:db8:0:1::2", false)]
    public void Never_ban_list_matches(string entry, string ip, bool expected)
    {
        Assert.True(NeverBanList.TryParse(entry, out var network));
        Assert.Equal(expected, new NeverBanList([network.Value]).Contains(IPAddress.Parse(ip)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("10")]
    [InlineData("10.1")]
    [InlineData("203.0.113.0/33")]
    [InlineData("203.0.113.0/-1")]
    [InlineData("203.0.113.0/")]
    [InlineData("203.0.113.*")]
    public void Never_ban_list_refuses(string entry) => Assert.False(NeverBanList.TryParse(entry, out _));

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.1.2.3")]
    [InlineData("172.31.0.1")]
    [InlineData("192.168.1.1")]
    [InlineData("::1")]
    [InlineData("fe80::1")]
    public void Defaults_cover_local_addresses(string ip) => Assert.True(new NeverBanList(NeverBanList.Defaults).Contains(IPAddress.Parse(ip)));
}
