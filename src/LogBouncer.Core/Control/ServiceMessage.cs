using LogBouncer.Core.Text;

namespace LogBouncer.Core.Control;

/// <summary>
/// Something the service says: the name of a text in Texts.resx and the values for it. Whoever shows it writes it out in its
/// own language, with <see cref="ToString"/>.
/// </summary>
public sealed record ServiceMessage(string Code, IReadOnlyList<string> Args)
{
    /// <summary>A message inside this one, such as what is wrong with the file that can't be saved. It is the text's last value.</summary>
    public ServiceMessage? Inner { get; init; }

    public static ServiceMessage Of(string code, params string[] args) => new(code, args);

    /// <summary>A text that exists in one language only, such as a message from Windows.</summary>
    public static ServiceMessage Plain(string text) => Of("Plain", text);

    public override string ToString() => Texts.Get(Code, Inner is null ? Args : [.. Args, Inner.ToString()]);

    // A record compares a list by reference.
    public bool Equals(ServiceMessage? other) => other is not null && Code == other.Code && Args.SequenceEqual(other.Args) && Equals(Inner, other.Inner);

    public override int GetHashCode() => Args.Aggregate(Code.GetHashCode(StringComparison.Ordinal), HashCode.Combine);
}
