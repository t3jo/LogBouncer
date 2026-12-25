using System.Globalization;
using System.Resources;
using System.Text;
using System.Windows.Markup;
using LogBouncer.Core.Control;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Storage;
using LogBouncer.Windows;

namespace LogBouncer.App.Services;

/// <summary>
/// The app's texts, from Texts.resx. Everything people read goes through here, so another language is one more file:
/// Texts.nl.resx here and in Core, and the language in SatelliteResourceLanguages.
/// </summary>
public static class T
{
    internal static ResourceManager Manager { get; } = new("LogBouncer.App.Texts", typeof(T).Assembly);

    /// <summary>Debug builds only: longer texts with accents, to find those that are cut off or don't come from here.</summary>
    internal static bool Pseudo { get; set; }

    public static string Get(string key, params object[] args)
    {
        var text = Lengthen(Manager.GetString(key, CultureInfo.CurrentUICulture) ?? key);
        return args.Length == 0 ? text : string.Format(CultureInfo.CurrentCulture, text, args);
    }

    /// <summary>A text for one and a text for more: the keys end in _One and _Many, and {0} is the number.</summary>
    public static string Count(string key, long count) => Get(key + (count == 1 ? "_One" : "_Many"), Number(count));

    /// <summary>What the service says. A text of the app's own (Message_...) goes first, because Core's texts name logbouncer commands.</summary>
    public static string Of(ServiceMessage message)
    {
        var key = "Message_" + message.Code;
        string[] args = message.Inner is { } inner ? [.. message.Args, Of(inner)] : [.. message.Args];
        return Manager.GetString(key, CultureInfo.CurrentUICulture) is not null ? Get(key, [.. args]) : Lengthen(Core.Text.Texts.Get(message.Code, args));
    }

    public static string Of(Skip reason) => Lengthen(Core.Text.Texts.Get("Skip_" + reason));

    public static string Of(ServiceUnavailableException ex) => Of(ServiceMessage.Of("Service_" + ex.Reason));

    /// <summary>The group of a rule, or its own name for a group somebody made up.</summary>
    public static string Group(string group) => Manager.GetString("Group_" + group, CultureInfo.CurrentUICulture) is null ? group : Get("Group_" + group);

    public static string Rule(string id) => id == Core.Detection.BanManager.ByHand ? Get("Rule_ByHand") : id;

    /// <summary>What an event rule reads: Remote Desktop for rdp.</summary>
    public static string Source(string source) => Manager.GetString("Source_" + source, CultureInfo.CurrentUICulture) is null ? source : Get("Source_" + source);

    /// <summary>An IIS site as it is called, or the name of an event log instead of "event:rdp", which is what the service stores.</summary>
    public static string Site(string site) => EventSources.NameOfSite(site) is var source && source == EventSources.Iis ? site : Source(source);

    /// <summary>Why a sign-in failed, as an event log says it. An IIS status class such as 4xx stays as it is.</summary>
    public static string Answer(string answer) => EventSources.Reasons.Contains(answer) ? Lengthen(Core.Text.Texts.Get("Reason_" + answer)) : answer;

    public static string Number(long value) => value.ToString("N0", CultureInfo.CurrentCulture);

    /// <summary>Local time, as Windows is set to show it.</summary>
    public static string Time(DateTime utc) => utc.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);

    /// <summary>24 hours, 7 days. The largest unit without a rest.</summary>
    public static string Length(TimeSpan length) =>
        length.TotalHours > 24 && length.TotalDays % 1 == 0 ? Count("Length_Days", (long)length.TotalDays)
        : length.TotalHours >= 1 && length.TotalHours % 1 == 0 ? Count("Length_Hours", (long)length.TotalHours)
        : length.TotalMinutes >= 1 && length.TotalMinutes % 1 == 0 ? Count("Length_Minutes", (long)length.TotalMinutes)
        : Count("Length_Seconds", (long)length.TotalSeconds);

    private static string Lengthen(string text)
    {
        if (!Pseudo) return text;
        const string from = "aeiounscyAEIOUNSCY", to = "áéîöüñšçýÅÉÎÖÛÑŠÇÝ";
        var result = new StringBuilder("[");
        foreach (var c in text) result.Append(from.IndexOf(c) is >= 0 and var i ? to[i] : c);
        return result.Append('~', Math.Max(1, text.Length / 3)).Append(']').ToString();
    }
}

/// <summary>{l:Text Some_Key} in XAML.</summary>
[MarkupExtensionReturnType(typeof(string))]
public sealed class TextExtension(string key) : MarkupExtension
{
    [ConstructorArgument("key")]
    public string Key { get; set; } = key;

    public override object ProvideValue(IServiceProvider serviceProvider) => T.Get(Key);
}
