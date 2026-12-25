using System.Globalization;
using System.Text.Json;
using LogBouncer.Core.Control;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Storage;

namespace LogBouncer.Core.Detection;

/// <summary>
/// Remembers since when each rule is the way it is. What an earlier version of a rule found says nothing about whom it bans
/// from now on.
/// </summary>
public sealed class RuleHistory(Store store)
{
    private const string RulesKey = "rule_versions", CompleteKey = "observed_complete_since";

    private readonly Dictionary<string, (string Fingerprint, DateTime SinceUtc)> _rules = Read(store);

    /// <summary>Takes over the rules that are active now.</summary>
    public void Update(IEnumerable<Rule> rules, DateTime nowUtc)
    {
        // The first start of a version that records this: nobody knows how old the rules are, so all their records count.
        var isFirst = store.GetTime(CompleteKey) is null;
        if (isFirst) store.SetTime(CompleteKey, nowUtc);
        var changed = isFirst;
        foreach (var rule in rules)
        {
            if (_rules.TryGetValue(rule.Id.ToLowerInvariant(), out var known) && known.Fingerprint == rule.Fingerprint) continue;
            _rules[rule.Id.ToLowerInvariant()] = (rule.Fingerprint, isFirst ? DateTime.MinValue : nowUtc);
            changed = true;
        }
        if (changed)
            store.SetState(RulesKey, JsonSerializer.Serialize(_rules.ToDictionary(r => r.Key, r => string.Create(CultureInfo.InvariantCulture, $"{r.Value.Fingerprint} {r.Value.SinceUtc.Ticks}")),
                SettingsJsonContext.Default.DictionaryStringString));
    }

    /// <summary>Older records belong to another version of the rule.</summary>
    public DateTime SinceUtc(string ruleId) => _rules.TryGetValue(ruleId.ToLowerInvariant(), out var rule) ? rule.SinceUtc : DateTime.MinValue;

    /// <summary>Since then every trigger of the rule was recorded.</summary>
    public DateTime CompleteSinceUtc(string ruleId)
    {
        var complete = store.GetTime(CompleteKey) ?? DateTime.MaxValue;
        return SinceUtc(ruleId) is var since && since > complete ? since : complete;
    }

    private static Dictionary<string, (string, DateTime)> Read(Store store)
    {
        var rules = new Dictionary<string, (string, DateTime)>();
        if (store.GetState(RulesKey) is not { } text) return rules;
        foreach (var (id, value) in JsonSerializer.Deserialize(text, SettingsJsonContext.Default.DictionaryStringString) ?? [])
            if (value.Split(' ') is [var fingerprint, var ticks] && long.TryParse(ticks, NumberStyles.None, CultureInfo.InvariantCulture, out var since))
                rules[id] = (fingerprint, new DateTime(since, DateTimeKind.Utc));
        return rules;
    }
}
