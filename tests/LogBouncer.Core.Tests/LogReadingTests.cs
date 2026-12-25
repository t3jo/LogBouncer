using System.Text;
using LogBouncer.Core.Logs;

namespace LogBouncer.Core.Tests;

public sealed class LogLineReaderTests
{
    private static List<string> ReadAll(LogLineReader reader)
    {
        var lines = new List<string>();
        while (reader.ReadLine() is { } line) lines.Add(line);
        return lines;
    }

    private static MemoryStream Utf8(string text) => new(Encoding.UTF8.GetBytes(text));

    [Fact]
    public void Half_written_last_line_waits_and_is_read_once_when_complete()
    {
        var stream = new MemoryStream();
        stream.Write("one\r\ntw"u8);
        stream.Position = 0;
        var reader = new LogLineReader(stream);
        Assert.Equal(["one"], ReadAll(reader));
        Assert.Equal(5, reader.Position);
        Assert.Equal("tw", reader.Unterminated);

        var end = stream.Position;
        stream.Write("o\r\nthree\r\n"u8);
        stream.Position = end;
        Assert.Equal(["two", "three"], ReadAll(reader));
        Assert.Null(reader.Unterminated);
        Assert.Equal(stream.Length, reader.Position);
    }

    [Fact]
    public void Reading_goes_on_from_a_saved_position()
    {
        var stream = Utf8("one\r\ntwo\r\nthree\r\n");
        var first = new LogLineReader(stream);
        first.ReadLine();
        stream.Position = first.Position;
        Assert.Equal(["two", "three"], ReadAll(new LogLineReader(stream)));
    }

    [Fact]
    public void Nul_padding_is_not_a_line_and_does_not_move_the_position()
    {
        var reader = new LogLineReader(Utf8("one\r\n" + new string('\0', 5000)), 1024);
        Assert.Equal(["one"], ReadAll(reader));
        Assert.Equal(5, reader.Position);
        Assert.Null(reader.Unterminated);
        Assert.Equal(0, reader.TooLong);
    }

    [Fact]
    public void Text_after_nul_padding_is_read() =>
        Assert.Equal(["one", "two"], ReadAll(new LogLineReader(Utf8("one\r\n" + new string('\0', 5000) + "two\r\n"), 1024)));

    [Fact]
    public void Too_long_line_is_left_out_and_reading_goes_on()
    {
        var reader = new LogLineReader(Utf8("one\r\n" + new string('x', 5000) + "\r\ntwo\r\n"), 1024);
        Assert.Equal(["one", "two"], ReadAll(reader));
        Assert.Equal(1, reader.TooLong);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(64)]
    public void Lines_survive_any_buffer_boundary(int buffer)
    {
        var lines = Enumerable.Range(0, 200).Select(i => new string((char)('a' + i % 26), i % 14)).ToList();
        Assert.Equal(lines, ReadAll(new LogLineReader(Utf8(string.Concat(lines.Select(l => l + "\r\n"))), buffer)));
    }
}

public sealed class W3cLogParserTests
{
    [Fact]
    public void Reads_the_columns()
    {
        var e = TestLog.Event(5, uri: "/Pages/login.aspx", query: "a=1&b=2", status: 401, substatus: 1, win32: 1326, method: "POST", user: "bob");
        Assert.Equal(TestLog.Start.AddSeconds(5), e.TimeUtc);
        Assert.Equal(DateTimeKind.Utc, e.TimeUtc.Kind);
        Assert.Equal("203.0.113.7", e.ClientIp.ToString());
        Assert.Equal("/Pages/login.aspx", e.Get("uri"));
        Assert.Equal(".aspx", e.Get("extension"));
        Assert.Equal("a=1&b=2", e.Get("query"));
        Assert.Equal("/Pages/login.aspx?a=1&b=2", e.Get("url"));
        Assert.Equal(25, e.GetNumber("url.length"));
        Assert.Equal("401", e.Get("status"));
        Assert.Equal(1326, e.GetNumber("win32Status"));
        Assert.Equal("bob", e.Get("username"));
        Assert.Contains("Chrome/143.0.0.0 Safari", e.Get("userAgent"));
        Assert.Null(e.Get("referer"));
        Assert.Null(e.Get("host")); // not logged
    }

    [Fact]
    public void Columns_can_change_in_the_middle_of_a_file()
    {
        var parser = new W3cLogParser("W3SVC1");
        parser.Parse("#Fields: date time c-ip cs-uri-stem", out _);
        parser.Parse("2026-12-09 10:00:00 203.0.113.7 /a", out var first);
        parser.Parse("#Fields: cs-uri-stem sc-status c-ip time date", out _);
        parser.Parse("/b 404 203.0.113.8 10:00:01 2026-12-09", out var second);
        Assert.Equal("/a", first!.Get("uri"));
        Assert.Equal("/b", second!.Get("uri"));
        Assert.Equal("404", second.Get("status"));
        Assert.Equal("203.0.113.8", second.ClientIp.ToString());
    }

    [Fact]
    public void Date_comes_from_the_header_when_its_column_is_off()
    {
        var parser = new W3cLogParser("W3SVC1");
        parser.Parse("#Date: 2026-12-09 00:00:03", out _);
        parser.Parse("#Fields: time c-ip cs-uri-stem", out _);
        Assert.Equal(LineKind.Event, parser.Parse("10:00:00 203.0.113.7 /a", out var e));
        Assert.Equal(TestLog.Start, e!.TimeUtc);
    }

    [Theory]
    [InlineData("")]
    [InlineData("2026-12-09 10:00:00 10.0.0.5 GET /")]
    [InlineData("2026-12-09 10:00:00 10.0.0.5 GET / - 443 - not-an-ip ua - 200 0 0 15")]
    [InlineData("2026-13-09 10:00:00 10.0.0.5 GET / - 443 - 203.0.113.7 ua - 200 0 0 15")]
    [InlineData("2026-12-09 10:00:00 10.0.0.5 GET / - 443 - 203.0.113.7 ua - 200 0 0 15 extra")]
    public void Broken_lines_give_no_event(string line)
    {
        var parser = new W3cLogParser("W3SVC1");
        parser.Parse(TestLog.Fields, out _);
        Assert.NotEqual(LineKind.Event, parser.Parse(line, out var e));
        Assert.Null(e);
    }

    [Fact]
    public void Lines_before_the_header_are_malformed() =>
        Assert.Equal(LineKind.Malformed, new W3cLogParser("W3SVC1").Parse(TestLog.Line(), out _));
}
