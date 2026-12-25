using System.Text;
using System.Text.Json;

namespace LogBouncer.Core.Text;

/// <summary>
/// Changes single values in a JSON text and leaves the rest as it is, comments included. It knows the ways people write such
/// files, not every possible one: read the result back and compare it before using it.
/// </summary>
internal sealed class JsonTextEdit
{
    private static readonly JsonReaderOptions Options = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    private byte[] _json;

    /// <summary>Throws <see cref="JsonException"/> when the text isn't JSON.</summary>
    public JsonTextEdit(string json)
    {
        _json = Encoding.UTF8.GetBytes(json);
        NewLine = json.Contains("\r\n", StringComparison.Ordinal) || !json.Contains('\n') ? "\r\n" : "\n";
        var reader = new Utf8JsonReader(_json, Options);
        while (reader.Read()) { }
    }

    private string NewLine { get; }

    public override string ToString() => Encoding.UTF8.GetString(_json);

    /// <summary>Sets a property, which is added when it isn't there. The path leads through objects only.</summary>
    /// <param name="value">JSON.</param>
    public void Set(string value, params ReadOnlySpan<string> path) => SetIn(Root(), value, path);

    /// <summary>Adds and removes entries of a list of texts. Entries are compared without case and outer spaces.</summary>
    public void ChangeList(string name, IEnumerable<string> remove, IEnumerable<string> add)
    {
        foreach (var text in remove)
            while (Find(Root(), name) is { } list && Items(list).FindIndex(i => IsText(i, text)) is >= 0 and var index) RemoveItem(list, index);
        foreach (var text in add)
        {
            if (Find(Root(), name) is not { } list) Set("[ ]", name);
            else if (_json[list.Start] != '[') throw new JsonException($"\"{name}\" is not a list.");
            AddItem(Find(Root(), name)!.Value, Quote(text));
        }
    }

    /// <summary>Sets a property in each object of a list whose own property <paramref name="key"/> has this value. True when there was one.</summary>
    public bool SetInItems(string list, string key, string keyValue, string name, string value)
    {
        var found = false;
        for (var i = 0; Find(Root(), list) is { } span && Items(span) is var items && i < items.Count; i++)
        {
            if (_json[items[i].Start] != '{' || Find(items[i], key) is not { } id || !IsText(id, keyValue)) continue;
            SetIn(items[i], value, [name]);
            found = true;
        }
        return found;
    }

    /// <summary>Adds JSON at the end of a list, which is made when it isn't there. Its lines are indented already.</summary>
    public void AddItem(string list, string json)
    {
        if (Find(Root(), list) is null) Set("[ ]", list);
        var span = Find(Root(), list)!.Value;
        if (_json[span.Start] != '[') throw new JsonException($"\"{list}\" is not a list.");
        AddItem(span, json.Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\n", NewLine, StringComparison.Ordinal));
    }

    /// <summary>The first object of a list whose own property <paramref name="key"/> has this value: its text and its line. Null when there is none.</summary>
    public (string Text, int Line)? FindItem(string list, string key, string keyValue)
    {
        if (Find(Root(), list) is not { } span) return null;
        foreach (var item in Items(span))
            if (_json[item.Start] == '{' && Find(item, key) is { } id && IsText(id, keyValue)) return (Text(item.Start, item.End), _json.AsSpan(..item.Start).Count((byte)'\n') + 1);
        return null;
    }

    public static string Quote(string text) => $"\"{JsonEncodedText.Encode(text)}\"";

    // --- finding things

    private readonly record struct Span(int Start, int End);

    private Span Root()
    {
        var reader = new Utf8JsonReader(_json, Options);
        reader.Read();
        return ValueAt(ref reader, 0);
    }

    /// <summary>The value the reader stands on; the reader moves to its end.</summary>
    private static Span ValueAt(ref Utf8JsonReader reader, int offset)
    {
        var start = (int)reader.TokenStartIndex;
        reader.Skip();
        return new Span(offset + start, offset + (int)reader.BytesConsumed);
    }

    /// <summary>The value of an object's property. Of two with the same name the last one counts, as it does when reading.</summary>
    private Span? Find(Span parent, string name)
    {
        Span? found = null;
        var reader = new Utf8JsonReader(_json.AsSpan(parent.Start..parent.End), Options);
        reader.Read();
        if (reader.TokenType != JsonTokenType.StartObject) return null;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            var matches = reader.ValueTextEquals(name);
            reader.Read();
            var value = ValueAt(ref reader, parent.Start);
            if (matches) found = value;
        }
        return found;
    }

    private List<Span> Items(Span list)
    {
        var items = new List<Span>();
        var reader = new Utf8JsonReader(_json.AsSpan(list.Start..list.End), Options);
        reader.Read();
        if (reader.TokenType != JsonTokenType.StartArray) return items;
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) items.Add(ValueAt(ref reader, list.Start));
        return items;
    }

    private bool IsText(Span value, string text)
    {
        var reader = new Utf8JsonReader(_json.AsSpan(value.Start..value.End), Options);
        return reader.Read() && reader.TokenType == JsonTokenType.String && string.Equals(reader.GetString()!.Trim(), text.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    // --- changing things

    private void SetIn(Span parent, string value, ReadOnlySpan<string> path)
    {
        if (_json[parent.Start] != '{') throw new JsonException($"There is no object for \"{path[0]}\".");
        if (Find(parent, path[0]) is { } found)
        {
            if (path.Length > 1) SetIn(found, value, path[1..]);
            else Replace(found.Start, found.End, value);
            return;
        }
        for (var i = path.Length - 1; i > 0; i--) value = $"{{ {Quote(path[i])}: {value} }}";
        var property = $"{Quote(path[0])}: {value}";
        // At the beginning: at the end, a comment behind the last property would end up behind the new one.
        var reader = new Utf8JsonReader(_json.AsSpan(parent.Start..parent.End), Options);
        reader.Read();
        reader.Read();
        var isEmpty = reader.TokenType == JsonTokenType.EndObject;
        var first = parent.Start + (int)reader.TokenStartIndex;
        var afterBrace = parent.Start + 1;
        var line = EndOfLine(afterBrace);
        if (line <= first && line > afterBrace && IsBlankOrComment(afterBrace, line))
        {
            var indent = isEmpty ? Indent(parent.Start) + "  " : Indent(first);
            Replace(line, line, $"{indent}{property}{(isEmpty ? "" : ",")}{NewLine}");
        }
        else Replace(afterBrace, afterBrace, $" {property}{(isEmpty ? "" : ",")}");
    }

    private void AddItem(Span list, string item)
    {
        var items = Items(list);
        if (items.Count == 0)
        {
            Replace(list.Start + 1, list.Start + 1, " " + item);
            return;
        }
        var last = items[^1];
        var comma = CommaAfter(last.End);
        var line = EndOfLine(Math.Max(comma ?? 0, last.End));
        var ownLine = StartsLine(last.Start) && line < list.End && IsBlankOrComment((comma ?? (last.End - 1)) + 1, line);
        if (ownLine) Replace(line, line, Indent(last.Start) + item + NewLine);
        else Replace((comma ?? (last.End - 1)) + 1, (comma ?? (last.End - 1)) + 1, (comma is null ? ", " : " ") + item);
        if (ownLine && comma is null) Replace(last.End, last.End, ",");
    }

    private void RemoveItem(Span list, int index)
    {
        var items = Items(list);
        var (start, end) = items[index];
        var after = (CommaAfter(end) ?? (end - 1)) + 1;
        var line = EndOfLine(after);
        // Alone on its line: the whole line goes, with the comment behind it, which was about this entry.
        if (StartsLine(start) && line < list.End && IsBlankOrComment(after, line)) Replace(StartOfLine(start), line, "");
        else if (index > 0 && index == items.Count - 1 && Text(items[index - 1].End, start).Trim() is ",") Replace(items[index - 1].End, end, "");
        else
        {
            while (after < _json.Length && _json[after] == ' ' && index < items.Count - 1) after++;
            Replace(start, after, "");
        }
    }

    private void Replace(int start, int end, string text) => _json = [.. _json.AsSpan(..start), .. Encoding.UTF8.GetBytes(text), .. _json.AsSpan(end..)];

    private string Text(int start, int end) => Encoding.UTF8.GetString(_json.AsSpan(start..end));

    private int StartOfLine(int position)
    {
        while (position > 0 && _json[position - 1] != '\n') position--;
        return position;
    }

    /// <summary>Behind the line break, or the end of the text.</summary>
    private int EndOfLine(int position)
    {
        while (position < _json.Length && _json[position] != '\n') position++;
        return Math.Min(position + 1, _json.Length);
    }

    private bool StartsLine(int position) => string.IsNullOrWhiteSpace(Text(StartOfLine(position), position));

    private string Indent(int position)
    {
        var start = StartOfLine(position);
        var end = start;
        while (end < position && _json[end] is (byte)' ' or (byte)'\t') end++;
        return Text(start, end);
    }

    private bool IsBlankOrComment(int start, int end) => Text(start, end).Trim() is var rest && (rest.Length == 0 || rest.StartsWith("//", StringComparison.Ordinal)
        || (rest.StartsWith("/*", StringComparison.Ordinal) && rest.IndexOf("*/", StringComparison.Ordinal) == rest.Length - 2));

    /// <summary>The comma that follows, also behind comments.</summary>
    private int? CommaAfter(int position)
    {
        while (position < _json.Length)
        {
            var c = _json[position];
            if (c == ',') return position;
            if (c == '/' && position + 1 < _json.Length && _json[position + 1] == '/') position = EndOfLine(position);
            else if (c == '/' && position + 1 < _json.Length && _json[position + 1] == '*')
            {
                var length = _json.AsSpan((position + 2)..).IndexOf("*/"u8);
                if (length < 0) return null;
                position += length + 4;
            }
            else if (c is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n') position++;
            else return null;
        }
        return null;
    }
}
