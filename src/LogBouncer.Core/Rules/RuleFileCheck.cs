namespace LogBouncer.Core.Rules;

/// <summary>
/// What a changed rule file would do beside the other files. The service decides with it whether to save, and the editor shows
/// it while somebody types, so both always say the same.
/// </summary>
/// <param name="Problems">Of this file, and errors it causes in others.</param>
/// <param name="After">All rules as they would be, the built-in ones included.</param>
public sealed record RuleFileCheck(string Name, IReadOnlyList<RuleProblem> Problems, RuleSet After)
{
    /// <summary>The first error, or null when the file can be saved.</summary>
    public RuleProblem? Error => Problems.FirstOrDefault(p => p.Level == ProblemLevel.Error);

    /// <param name="files">Every own file as it is now.</param>
    /// <param name="text">Null: the file is deleted.</param>
    public static RuleFileCheck Of(IEnumerable<(string Name, string Text)> files, string name, string? text)
    {
        var others = files.Where(f => !IsSame(f.Name, name)).ToArray();
        // In the order in which the service reads them.
        var after = RuleLoader.LoadWithDefaults((text is null ? others : others.Append((name, text))).OrderBy(f => f.Item1, StringComparer.OrdinalIgnoreCase));
        // Another file may be broken already; then this one can still be saved, or nobody could repair two of them.
        var known = RuleLoader.Load(others).Problems.Where(p => p.Level == ProblemLevel.Error).ToHashSet();
        return new RuleFileCheck(name, [.. after.Problems.Where(p => IsSame(p.File, name)), .. after.Problems.Where(p => !IsSame(p.File, name) && p.Level == ProblemLevel.Error && !known.Contains(p))], after);
    }

    /// <summary>
    /// This file's rules, and built-in ones that come back because of it, that are new or find something else than before. Nobody
    /// has seen yet whom they would ban. A rule may go on banning only when it bans now and finds the same.
    /// </summary>
    /// <param name="active">The rules that run now.</param>
    /// <param name="enforce">The ids that ban now because settings.json lists them.</param>
    public IReadOnlyList<Rule> Unproven(RuleSet active, IReadOnlySet<string> enforce)
    {
        var bans = active.Rules.Where(r => WouldBan(r, enforce)).ToLookup(r => r.Id, r => r.Fingerprint, StringComparer.OrdinalIgnoreCase);
        var had = IdsOfFile(active.Rules.Concat(active.Disabled));
        return [.. After.Rules.Where(r => (r.IsBuiltIn ? had.Contains(r.Id) : IsSame(r.File, Name)) && !bans[r.Id].Contains(r.Fingerprint))];
    }

    /// <summary>The ids of this file that no rule will have any more, or only one that is switched off.</summary>
    public IReadOnlyList<string> Gone(RuleSet active) => [.. IdsOfFile(active.Rules.Concat(After.Disabled)).Except(After.Rules.Select(r => r.Id), StringComparer.OrdinalIgnoreCase)];

    private HashSet<string> IdsOfFile(IEnumerable<Rule> rules) =>
        rules.Where(r => !r.IsBuiltIn && IsSame(Path.GetFileName(r.File), Name)).Select(r => r.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);

    public static bool WouldBan(Rule rule, IReadOnlySet<string> enforce) => rule.Mode == RuleMode.Enforce || enforce.Contains(rule.Id);

    private static bool IsSame(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);
}
