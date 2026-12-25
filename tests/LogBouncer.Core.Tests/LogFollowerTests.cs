using System.Text;
using LogBouncer.Core.Following;
using LogBouncer.Core.Storage;
using Microsoft.Extensions.Time.Testing;

namespace LogBouncer.Core.Tests;

public sealed class LogFollowerTests : IDisposable
{
    private readonly TempFolder _folder = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(TestLog.Start));
    private readonly Store _store;
    private LogFollower? _follower;
    private TimeSpan _warmUp = TimeSpan.Zero;

    public LogFollowerTests() => _store = new Store(_folder.Path("test.db"));

    public void Dispose()
    {
        _follower?.Dispose();
        _store.Dispose();
        _folder.Dispose();
    }

    private string Log(string name = "u_ex261209.log") => Path.Combine(_folder.Path("W3SVC1"), name);

    private void Append(string text, string name = "u_ex261209.log")
    {
        Directory.CreateDirectory(_folder.Path("W3SVC1"));
        using var stream = new FileStream(Log(name), FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
        stream.Write(Encoding.UTF8.GetBytes(text));
    }

    private static string Lines(params int[] seconds) => string.Concat(seconds.Select(s => TestLog.Line(s, uri: "/" + s) + "\r\n"));

    /// <summary>The paths of the requests that are new, with "r" for replayed ones. Saves the checkpoints like the service does.</summary>
    private string Read(int max = 1000, bool save = true)
    {
        if (_follower is null)
        {
            _follower = new LogFollower(TestLog.Start.Date, _warmUp, _time, _store.Checkpoints());
            _follower.Follow([new LogFolder("W3SVC1", _folder.Path("W3SVC1")), new LogFolder("W3SVC2", _folder.Path("W3SVC2"))]);
        }
        var seen = new List<string>();
        _follower.Poll((e, replay) => seen.Add((replay ? "r" : "") + e.Uri[1..]), max);
        if (save) _store.Save(_follower.TakeChanges());
        return string.Join(' ', seen);
    }

    private void Restart()
    {
        _follower?.Dispose();
        _follower = null;
    }

    [Fact]
    public void Reads_each_request_once_across_polls_and_restarts()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1, 2));
        Assert.Equal("1 2", Read());
        Assert.Equal("", Read());
        Append(Lines(3));
        Assert.Equal("3", Read());
        Restart();
        Assert.Equal("", Read());
        Append(Lines(4)); // after the restart the #Fields line comes from the checkpoint
        Assert.Equal("4", Read());
    }

    [Fact]
    public void A_half_written_line_waits_for_its_end()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1));
        var line = Lines(2);
        Append(line[..40]);
        Assert.Equal("1", Read());
        Assert.Equal("", Read());
        Append(line[40..]);
        Assert.Equal("2", Read());
    }

    [Fact]
    public void Nul_bytes_at_the_end_can_be_filled_in_later()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1) + new string('\0', 5000));
        Assert.Equal("1", Read());
        using (var stream = new FileStream(Log(), FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
        {
            stream.Position = Encoding.UTF8.GetByteCount(TestLog.Fields + "\r\n" + Lines(1));
            stream.Write(Encoding.UTF8.GetBytes(Lines(2)));
        }
        Assert.Equal("2", Read()); // the file's size is the same
        Append(Lines(3));
        Assert.Equal("3", Read());
    }

    [Fact]
    public void Follows_to_the_next_days_file_and_finishes_the_old_one()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1));
        Assert.Equal("1", Read());
        File.SetCreationTimeUtc(Log(), TestLog.Start.AddHours(-10));
        Append(TestLog.Fields + "\r\n" + Lines(50401), "u_ex261210.log");
        Append(Lines(50399)); // IIS writes the last requests of the day late
        Assert.Equal("50399 50401", Read());
        Restart();
        Append(Lines(50402), "u_ex261210.log");
        Assert.Equal("50402", Read());
    }

    [Fact]
    public void Files_written_while_the_service_was_off_are_read()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1));
        Read();
        Restart();
        Append(Lines(2));
        Append(TestLog.Fields + "\r\n" + Lines(90000), "u_ex261210.log");
        Append(TestLog.Fields + "\r\n" + Lines(180000), "u_ex261211.log");
        Assert.Equal("2 90000 180000", Read());
    }

    [Fact]
    public void Old_files_and_requests_before_the_first_day_are_left_out()
    {
        Append(TestLog.Fields + "\r\n" + Lines(-90000), "u_ex261208.log");
        File.SetCreationTimeUtc(Log("u_ex261208.log"), TestLog.Start.AddDays(-2));
        File.SetLastWriteTimeUtc(Log("u_ex261208.log"), TestLog.Start.AddDays(-1));
        Append(TestLog.Fields + "\r\n" + Lines(-40000, 1));
        Assert.Equal("1", Read());
        Assert.Equal(Log(), Assert.Single(_store.Checkpoints()).Path);
    }

    [Fact]
    public void A_truncated_or_replaced_file_is_read_from_the_beginning()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1, 2, 3));
        Read();
        File.WriteAllText(Log(), TestLog.Fields + "\r\n" + Lines(4)); // shorter
        Assert.Equal("4", Read());
        File.WriteAllText(Log(), TestLog.Fields + "\r\n" + Lines(5, 6, 7, 8)); // longer, but other content
        Restart();
        Assert.Equal("5 6 7 8", Read());
    }

    [Fact]
    public void A_renamed_file_is_not_read_again()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1, 2));
        Read();
        File.Move(Log(), Log("archived.log"));
        Append(Lines(3), "archived.log");
        Assert.Equal("3", Read());
        Assert.Equal(Log("archived.log"), Assert.Single(_store.Checkpoints()).Path);
    }

    [Fact]
    public void New_columns_in_the_middle_are_remembered()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1) + "#Date: 2026-12-09 11:00:00\r\n#Fields: time c-ip cs-uri-stem\r\n11:00:01 203.0.113.7 /a\r\n");
        Assert.Equal("1 a", Read());
        Restart();
        Append("11:00:02 203.0.113.7 /b\r\n"); // no date column: the day comes from the #Date line
        Assert.Equal("b", Read());
    }

    [Fact]
    public void A_limit_stops_between_requests_and_unsaved_ones_come_again()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1, 2, 3, 4, 5));
        Assert.Equal("1 2", Read(max: 2));
        Assert.Equal("3 4", Read(max: 2, save: false)); // a crash before the save
        Restart();
        Assert.Equal("3 4", Read(max: 2));
        Assert.Equal("5", Read(max: 2));
    }

    [Fact]
    public void After_a_restart_the_last_window_is_replayed()
    {
        _warmUp = TimeSpan.FromMinutes(5);
        Append(TestLog.Fields + "\r\n" + Lines(0, 100, 200, 300, 400, 500, 600));
        Read();
        Restart();
        Append(Lines(700));
        var read = Read();
        Assert.EndsWith("r400 r500 r600 700", read);
        Assert.DoesNotContain("r100 ", read);
        Restart();
        Assert.DoesNotContain(" 700", " " + Read().Replace("r700", "")); // nothing counts twice
    }

    [Fact]
    public void A_restart_during_the_replay_loses_nothing()
    {
        _warmUp = TimeSpan.FromMinutes(10);
        Append(TestLog.Fields + "\r\n" + Lines(0, 100, 200));
        Read();
        Append(Lines(300));
        Restart();
        Assert.Equal("r0", Read(max: 1));
        Restart();
        Assert.Equal("r0 r100 r200 300", Read());
    }

    [Fact]
    public void Sites_are_merged_in_time_order()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1, 4));
        Directory.CreateDirectory(_folder.Path("W3SVC2"));
        File.WriteAllText(Path.Combine(_folder.Path("W3SVC2"), "u_ex261209.log"), TestLog.Fields + "\r\n" + Lines(2, 3, 5));
        Assert.Equal("1 2 3 4 5", Read());
    }

    [Fact]
    public void A_locked_file_is_reported_and_read_later()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1));
        using (new FileStream(Log(), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.Equal("", Read());
            Assert.NotNull(_follower!.Progress()[0].Error);
        }
        Assert.Equal("1", Read());
        Assert.Null(_follower!.Progress()[0].Error);
    }

    [Fact]
    public void An_older_file_that_grows_after_a_quiet_time_is_still_read()
    {
        Append(TestLog.Fields + "\r\n" + Lines(1));
        File.SetCreationTimeUtc(Log(), TestLog.Start.AddHours(-10));
        Append(TestLog.Fields + "\r\n" + Lines(2), "u_ex261210.log");
        Read();
        _time.Advance(TimeSpan.FromMinutes(30));
        Read();
        Append(Lines(3));
        Assert.Equal("3", Read());
    }
}
