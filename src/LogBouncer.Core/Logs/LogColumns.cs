using LogBouncer.Core.Control;
using LogBouncer.Core.Rules;

namespace LogBouncer.Core.Logs;

/// <summary>A rule can't work on a site whose log leaves out a column it reads.</summary>
public static class LogColumns
{
    /// <summary>A warning, or null when the log has every column the rules read.</summary>
    public static ServiceMessage? Missing(IReadOnlyList<Rule> rules, string site, IReadOnlySet<string> columns)
    {
        var missing = rules.Where(r => r.Source == EventSources.Iis).SelectMany(r => r.Fields).Distinct().SelectMany(IisFields.ColumnsOf).Distinct()
            .Where(c => !columns.Contains(c)).Order(StringComparer.Ordinal).ToArray();
        return missing.Length == 0 ? null
            : ServiceMessage.Of("Problem_ColumnsMissing", site, string.Join(", ", missing));
    }
}
