using System.Globalization;
using System.Text;

namespace LogBouncer.Core.Logging;

/// <summary>
/// An exception as written below Debug: each exception's type and
/// HResult and its stack trace, inner exceptions the same way, but never a message. Messages are where paths live
/// ("Could not find file 'C:\Users\…'"), and a path may carry a person's name; the stack trace names only LogBouncer's code.
/// </summary>
public static class LogExceptionText
{
    // A cycle of inner exceptions can't be built by .NET's own types, but a broken one mustn't loop the writer.
    private const int MaxDepth = 16;

    public static string WithoutMessages(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        var text = new StringBuilder();
        Append(text, exception, 0);
        return text.ToString();
    }

    private static void Append(StringBuilder text, Exception exception, int depth)
    {
        if (depth > 0) text.Append(" ---> ");
        text.Append(exception.GetType().FullName)
            .Append(" (0x").Append(exception.HResult.ToString("X8", CultureInfo.InvariantCulture)).Append(')');
        if (depth >= MaxDepth)
        {
            text.Append(Environment.NewLine);
            return;
        }
        string? stack = exception.StackTrace;
        text.Append(Environment.NewLine);
        if (!string.IsNullOrEmpty(stack)) text.Append(stack).Append(Environment.NewLine);
        if (exception is AggregateException aggregate)
            foreach (var inner in aggregate.InnerExceptions)
                Append(text, inner, depth + 1);
        else if (exception.InnerException is { } single)
            Append(text, single, depth + 1);
    }
}
