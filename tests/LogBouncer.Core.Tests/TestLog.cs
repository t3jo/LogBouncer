using System.Globalization;
using System.Text;
using LogBouncer.Core.Logs;

namespace LogBouncer.Core.Tests;

/// <summary>Builds IIS log lines the way IIS writes them. Addresses are from the documentation ranges.</summary>
internal static class TestLog
{
    public const string Fields = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken";
    public const string Chrome = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/143.0.0.0+Safari/537.36";
    public static readonly DateTime Start = new(2026, 12, 9, 10, 0, 0, DateTimeKind.Utc);

    public static string Line(double seconds = 0, string ip = "203.0.113.7", string uri = "/", string query = "-", int status = 200, string method = "GET",
        string agent = Chrome, string user = "-", string referer = "-", int substatus = 0, long win32 = 0) =>
        string.Create(CultureInfo.InvariantCulture,
            $"{Start.AddSeconds(seconds):yyyy-MM-dd HH:mm:ss} 10.0.0.5 {method} {uri} {query} 443 {user} {ip} {agent} {referer} {status} {substatus} {win32} 15");

    public static IisLogEvent Event(double seconds = 0, string ip = "203.0.113.7", string uri = "/", string query = "-", int status = 200, string method = "GET",
        string agent = Chrome, string user = "-", string referer = "-", int substatus = 0, long win32 = 0, string site = "W3SVC1") =>
        Parse(Line(seconds, ip, uri, query, status, method, agent, user, referer, substatus, win32), site);

    public static IisLogEvent Parse(string line, string site = "W3SVC1")
    {
        var parser = new W3cLogParser(site);
        parser.Parse(Fields, out _);
        Assert.Equal(LineKind.Event, parser.Parse(line, out var e));
        return e!;
    }

    public static string File(params IEnumerable<string> lines) =>
        new StringBuilder("#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: 2026-12-09 10:00:00\r\n")
            .Append(Fields).Append("\r\n").AppendJoin("", lines.Select(l => l + "\r\n")).ToString();

    /// <summary>Writes a log for a site below the folder.</summary>
    public static void Write(this TempFolder folder, string site, string name, params IEnumerable<string> lines)
    {
        Directory.CreateDirectory(folder.Path(site));
        System.IO.File.WriteAllText(System.IO.Path.Combine(folder.Path(site), name), File(lines));
    }
}
