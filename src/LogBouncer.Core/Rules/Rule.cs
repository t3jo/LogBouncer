namespace LogBouncer.Core.Rules;

public enum RuleMode { Observe, Enforce }

/// <summary>A checked rule, ready to run.</summary>
public sealed class Rule
{
    public required string Id { get; init; }
    public required string Group { get; init; }

    /// <summary>What it finds is an attack by itself. Sign-ins and many requests can also come from normal visitors.</summary>
    public bool IsHostile => Group is "exploit" or "scanner" or "injection";

    public string Description { get; init; } = "";
    public RuleMode Mode { get; init; }

    /// <summary>The log it reads: one of <see cref="Logs.EventSources.Names"/>.</summary>
    public string Source { get; init; } = Logs.EventSources.Iis;

    /// <summary>Null means every site.</summary>
    public IReadOnlySet<string>? Sites { get; init; }

    public required Condition Match { get; init; }
    public required int Count { get; init; }
    public required TimeSpan Window { get; init; }
    public string? Distinct { get; init; }
    public double? Ratio { get; init; }

    /// <summary>The shortest first ban; zero starts at the bottom of the ladder.</summary>
    public TimeSpan StartAt { get; init; }

    /// <summary>The file it comes from.</summary>
    public string File { get; init; } = "";
    public bool IsBuiltIn { get; init; }

    /// <summary>Differs when the rule finds something else than before: its conditions, limit or sites changed.</summary>
    public string Fingerprint { get; init; } = "";

    /// <summary>The fields the rule reads, to warn when a log doesn't have them.</summary>
    public required IReadOnlySet<string> Fields { get; init; }
}
