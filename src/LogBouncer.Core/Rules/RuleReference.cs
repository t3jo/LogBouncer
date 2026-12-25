using LogBouncer.Core.Control;
using LogBouncer.Core.Logs;

namespace LogBouncer.Core.Rules;

public sealed record ReferenceEntry(string Name, ServiceMessage Help)
{
    public override string ToString() => $"{Name}: {Help}";
}

/// <summary>A part of the reference. Each source of events has its own fields, so it adds a section.</summary>
public sealed record ReferenceSection(ServiceMessage Title, IReadOnlyList<ReferenceEntry> Entries);

/// <summary>What can be written in a rule file, for whoever writes one.</summary>
public static class RuleReference
{
    private static readonly string[] Properties =
    [
        "id", "group", "description", "enabled", "source", "mode", "sites", "match", "trigger.count", "trigger.window", "trigger.distinct", "trigger.ratio", "ban.startAt",
    ];

    public static IReadOnlyList<ReferenceSection> Sections { get; } =
    [
        Section("Reference_Fields", "Field_", IisFields.Names),
        .. EventSources.All.Select(s => Section("Reference_" + s.Name, "EventField_", s.Fields)),
        Section("Reference_Operators", "Operator_", RuleLoader.Operators),
        Section("Reference_Properties", "Property_", Properties),
    ];

    private static ReferenceSection Section(string title, string prefix, IEnumerable<string> names) =>
        new(ServiceMessage.Of(title), [.. names.Select(n => new ReferenceEntry(n, ServiceMessage.Of(prefix + n)))]);
}
