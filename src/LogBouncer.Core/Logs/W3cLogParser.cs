using System.Globalization;
using System.Net;

namespace LogBouncer.Core.Logs;

public enum LineKind { Event, Directive, Malformed }

/// <summary>
/// Parses the lines of one IIS W3C log. It keeps state: a "#Fields:" line can appear again in the middle of a file, with other
/// columns, when IIS restarts or its logging settings change.
/// </summary>
public sealed class W3cLogParser(string site)
{
    private ColumnMap? _map;

    /// <summary>Goes on in the middle of a file, with the directives that were in force there.</summary>
    public W3cLogParser(string site, string? fieldsLine, DateOnly? headerDate) : this(site)
    {
        if (fieldsLine is not null) ReadDirective(fieldsLine);
        HeaderDate = headerDate;
    }

    /// <summary>The "#Fields:" line in force, or null before the first one.</summary>
    public string? FieldsLine { get; private set; }

    /// <summary>The day of the last "#Date:" line. It dates the requests when the date column is off.</summary>
    public DateOnly? HeaderDate { get; private set; }

    /// <summary>The columns of the last "#Fields:" line; empty before the first one.</summary>
    public IReadOnlySet<string> Columns => _map?.Names ?? (IReadOnlySet<string>)new HashSet<string>();

    /// <summary>A "#Fields:" line was read that has what a web request needs. HTTPERR logs, for example, don't.</summary>
    public bool IsUsable => _map is { Time: >= 0, ClientIp: >= 0, Stem: >= 0 };

    public LineKind Parse(string line, out IisLogEvent? logEvent)
    {
        logEvent = null;
        if (line.Length == 0) return LineKind.Directive;
        if (line[0] == '#')
        {
            ReadDirective(line);
            return LineKind.Directive;
        }
        if (_map is null || !IsUsable) return LineKind.Malformed;

        var starts = new int[_map.Count + 1];
        var column = 1;
        for (var i = 0; i < line.Length; i++)
        {
            if (line[i] != ' ') continue;
            if (column >= _map.Count) return LineKind.Malformed;
            starts[column++] = i + 1;
        }
        if (column != _map.Count) return LineKind.Malformed;
        starts[column] = line.Length + 1;

        ReadOnlySpan<char> At(int c) => line.AsSpan(starts[c], starts[c + 1] - starts[c] - 1);

        DateOnly date;
        if (_map.Date >= 0)
        {
            if (!DateOnly.TryParseExact(At(_map.Date), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out date)) return LineKind.Malformed;
        }
        else if (HeaderDate is { } headerDate) date = headerDate;
        else return LineKind.Malformed;

        if (!TimeOnly.TryParseExact(At(_map.Time), "HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var time)) return LineKind.Malformed;
        if (!IPAddress.TryParse(At(_map.ClientIp), out var ip)) return LineKind.Malformed;

        logEvent = new IisLogEvent(line, starts, _map, date.ToDateTime(time, DateTimeKind.Utc), ip, site);
        return LineKind.Event;
    }

    private void ReadDirective(string line)
    {
        if (line.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase))
        {
            _map = new ColumnMap(line["#Fields:".Length..].Split(' ', StringSplitOptions.RemoveEmptyEntries));
            FieldsLine = line;
        }
        else if (line.StartsWith("#Date:", StringComparison.OrdinalIgnoreCase)
            && DateTime.TryParseExact(line.AsSpan("#Date:".Length).Trim(), "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
            HeaderDate = DateOnly.FromDateTime(date);
    }
}
