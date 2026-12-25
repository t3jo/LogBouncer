namespace LogBouncer.Core.Following;

/// <summary>A place in a log file, with the directives in force there.</summary>
public readonly record struct FileMark(long Offset, string? FieldsLine, DateOnly? HeaderDate);

/// <summary>How far a log file was read.</summary>
/// <param name="At">Everything before this was handled.</param>
/// <param name="Warm">After a restart, reading starts here to fill the rules' counters again.</param>
/// <param name="HeadHash">Hash of the file's first <paramref name="HeadLength"/> bytes, to notice a replaced or renamed file.</param>
public sealed record Checkpoint(string Path, string Site, FileMark At, FileMark Warm, string HeadHash, int HeadLength, DateTime? LastEventUtc);

public sealed record CheckpointChanges(IReadOnlyList<Checkpoint> Save, IReadOnlyList<string> Delete);
