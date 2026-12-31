using System.Text;
using System.Xml;

namespace LogBouncer.Core.Logs;

/// <summary>One entry of a Windows event log, as plain data. What it means is decided by an <see cref="EventSource"/>.</summary>
/// <param name="Record">Its number in the log. Later entries have higher numbers, until the log is cleared.</param>
/// <param name="Values">Its values in their order. Entries of older programs have no names, only an order.</param>
public sealed record RawEvent(long Record, DateTime TimeUtc, int Id, string Provider, IReadOnlyList<KeyValuePair<string, string>> Values)
{
    /// <summary>The number (SID) of the account that the entry was written for, from its header, or null. Never shown: only compared with Windows' own accounts.</summary>
    public string? UserSid { get; init; }

    /// <summary>The value with this name, or null when there is none, or more than one: then nobody can say which is right.</summary>
    public string? Get(string name)
    {
        string? found = null;
        foreach (var (key, value) in Values)
        {
            if (key != name) continue;
            if (found is not null) return null;
            found = value;
        }
        return found;
    }

    /// <summary>
    /// The values in an event's XML: the Data elements of EventData, or the innermost elements of UserData. Attackers choose
    /// some of the texts, so characters that XML doesn't allow must not make the entry unreadable.
    /// </summary>
    public static IReadOnlyList<KeyValuePair<string, string>> ValuesOf(string xml)
    {
        try
        {
            return Read(xml);
        }
        catch (XmlException)
        {
            try { return Read(Repair(xml)); }
            catch (XmlException) { return []; } // it has no address then, so it counts for nobody
        }
    }

    private static List<KeyValuePair<string, string>> Read(string xml)
    {
        var values = new List<KeyValuePair<string, string>>();
        using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { CheckCharacters = false, DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
        var section = "";
        string? name = null;
        var text = new StringBuilder();
        while (reader.Read())
        {
            switch (reader.NodeType)
            {
                case XmlNodeType.Element:
                    if (reader.Depth == 1) section = reader.LocalName;
                    else if (section == "EventData" ? reader.Depth == 2 && reader.LocalName == "Data" : section == "UserData" && reader.Depth >= 2)
                    {
                        name = section == "EventData" ? reader.GetAttribute("Name") ?? "" : reader.LocalName;
                        text.Clear();
                        if (!reader.IsEmptyElement) break;
                        values.Add(new(name, ""));
                        name = null;
                    }
                    break;
                case XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace:
                    if (name is not null) text.Append(reader.Value);
                    break;
                case XmlNodeType.EndElement when name is not null:
                    values.Add(new(name, text.ToString()));
                    name = null; // the end of an outer element has no value of its own
                    break;
            }
        }
        return values;
    }

    private static string Repair(string xml)
    {
        var text = new StringBuilder(xml.Length);
        for (var i = 0; i < xml.Length; i++)
        {
            if (char.IsHighSurrogate(xml[i]) && i + 1 < xml.Length && char.IsLowSurrogate(xml[i + 1])) text.Append(xml[i]).Append(xml[++i]);
            else text.Append(XmlConvert.IsXmlChar(xml[i]) ? xml[i] : '?');
        }
        return text.ToString();
    }
}
