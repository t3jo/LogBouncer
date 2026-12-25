using System.Globalization;
using System.Text;

namespace LogBouncer.Core.Text;

/// <summary>
/// Makes text from a log safe to show. Attackers choose what is in a URL or user agent, so it can hold terminal escape codes,
/// line breaks or characters that reverse the text.
/// </summary>
public static class Printable
{
    public static string Clean(string text, int maxLength)
    {
        var result = new StringBuilder(Math.Min(text.Length, maxLength));
        foreach (var c in text)
        {
            if (result.Length >= maxLength)
            {
                result.Length = Math.Max(0, maxLength - 3);
                return result.Append("...").ToString();
            }
            result.Append(IsSafe(c) ? c : '?');
        }
        return result.ToString();
    }

    private static bool IsSafe(char c) => char.GetUnicodeCategory(c) is not
        (UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
        or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned);
}
