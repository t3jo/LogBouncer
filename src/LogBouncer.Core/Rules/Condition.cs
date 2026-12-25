using System.Buffers;
using System.Text.RegularExpressions;
using LogBouncer.Core.Logs;

namespace LogBouncer.Core.Rules;

/// <summary>A checked condition, ready to run. Text comparisons ignore case.</summary>
public abstract class Condition
{
    public abstract bool IsMatch(ILogEvent e);

    /// <summary>Adds the pieces of text that made it match, for the evidence. Conditions without such text add nothing.</summary>
    public virtual void CollectMatches(ILogEvent e, List<string> matches) { }
}

internal sealed class AnyCondition(Condition[] items, int atLeast) : Condition
{
    public override bool IsMatch(ILogEvent e)
    {
        var found = 0;
        foreach (var item in items)
            if (item.IsMatch(e) && ++found >= atLeast) return true;
        return false;
    }

    public override void CollectMatches(ILogEvent e, List<string> matches)
    {
        foreach (var item in items)
            if (item.IsMatch(e)) item.CollectMatches(e, matches);
    }
}

internal sealed class AllCondition(Condition[] items) : Condition
{
    public override bool IsMatch(ILogEvent e)
    {
        foreach (var item in items)
            if (!item.IsMatch(e)) return false;
        return true;
    }

    public override void CollectMatches(ILogEvent e, List<string> matches)
    {
        foreach (var item in items) item.CollectMatches(e, matches);
    }
}

internal sealed class NotCondition(Condition item) : Condition
{
    public override bool IsMatch(ILogEvent e) => !item.IsMatch(e);
}

internal sealed class EqualsCondition(string field, IEnumerable<string> values) : Condition
{
    private readonly HashSet<string> _values = new(values, StringComparer.OrdinalIgnoreCase);

    public override bool IsMatch(ILogEvent e) => e.Get(field) is { } value && _values.Contains(value);
}

internal sealed class StartsWithCondition(string field, string[] values) : Condition
{
    public override bool IsMatch(ILogEvent e) => Find(e) is not null;

    public override void CollectMatches(ILogEvent e, List<string> matches)
    {
        if (Find(e) is { } value) matches.Add(value);
    }

    private string? Find(ILogEvent e) =>
        e.Get(field) is { } text ? Array.Find(values, v => text.StartsWith(v, StringComparison.OrdinalIgnoreCase)) : null;
}

internal sealed class ContainsCondition(string field, string[] values) : Condition
{
    private readonly SearchValues<string> _search = SearchValues.Create(values, StringComparison.OrdinalIgnoreCase);

    public override bool IsMatch(ILogEvent e) => e.Get(field) is { } text && text.AsSpan().ContainsAny(_search);

    public override void CollectMatches(ILogEvent e, List<string> matches)
    {
        if (e.Get(field) is not { } text) return;
        foreach (var value in values)
            if (text.Contains(value, StringComparison.OrdinalIgnoreCase)) matches.Add(value);
    }
}

internal sealed class RegexCondition(string field, Regex regex) : Condition
{
    public override bool IsMatch(ILogEvent e) => e.Get(field) is { } text && regex.IsMatch(text);

    public override void CollectMatches(ILogEvent e, List<string> matches)
    {
        if (e.Get(field) is { } text && regex.Match(text) is { Success: true, Length: > 0 } match) matches.Add(match.Value);
    }
}

internal sealed class RangeCondition(string field, long min, long max) : Condition
{
    public override bool IsMatch(ILogEvent e) => e.GetNumber(field) is { } n && n >= min && n <= max;
}
