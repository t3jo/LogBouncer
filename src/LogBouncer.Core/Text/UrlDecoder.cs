using System.Globalization;
using System.Text;

namespace LogBouncer.Core.Text;

/// <summary>
/// Percent-decoding for matching attack patterns. Decodes at most twice, because attackers encode twice to hide a pattern.
/// Never throws: broken sequences stay as they are, and invalid UTF-8 becomes U+FFFD.
/// </summary>
public static class UrlDecoder
{
    public static string Decode(string text, bool plusIsSpace = false)
    {
        if (plusIsSpace && text.Contains('+')) text = text.Replace('+', ' ');
        var once = DecodeOnce(text);
        return ReferenceEquals(once, text) ? text : DecodeOnce(once);
    }

    private static string DecodeOnce(string text)
    {
        var first = text.IndexOf('%');
        if (first < 0) return text;

        var result = new StringBuilder(text.Length);
        var bytes = new List<byte>();
        var changed = false;
        var i = 0;
        while (i < text.Length)
        {
            if (text[i] == '%' && i + 2 < text.Length && byte.TryParse(text.AsSpan(i + 1, 2), NumberStyles.AllowHexSpecifier, null, out var value))
            {
                bytes.Add(value);
                changed = true;
                i += 3;
                continue;
            }
            Flush();
            // The old IIS form %u201C.
            if (text[i] == '%' && i + 5 < text.Length && text[i + 1] is 'u' or 'U'
                && ushort.TryParse(text.AsSpan(i + 2, 4), NumberStyles.AllowHexSpecifier, null, out var unit))
            {
                result.Append((char)unit);
                changed = true;
                i += 6;
                continue;
            }
            result.Append(text[i++]);
        }
        Flush();
        return changed ? result.ToString() : text;

        void Flush()
        {
            if (bytes.Count == 0) return;
            result.Append(Encoding.UTF8.GetString(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(bytes)));
            bytes.Clear();
        }
    }
}
