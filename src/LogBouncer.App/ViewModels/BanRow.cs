using LogBouncer.App.Services;
using LogBouncer.Core.Control;
using LogBouncer.Core.Detection;

namespace LogBouncer.App.ViewModels;

/// <summary>A ban, or an observed one, as a list shows it.</summary>
public sealed record BanRow(BanEntry Entry)
{
    public string Ip => Entry.Ip;
    public bool IsByHand => Entry.Rule == BanManager.ByHand;
    public string Rule => T.Rule(Entry.Rule);
    public string Group => IsByHand ? "" : T.Group(Entry.Group);

    /// <summary>The IIS site, or the event log.</summary>
    public string Site => T.Site(Entry.Site);

    /// <summary>The request or failed sign-in that led to it, or the note of a ban by hand.</summary>
    public string Evidence => Entry.Evidence;
    public DateTime FromUtc => Entry.FromUtc;
    public DateTime UntilUtc => Entry.EndedUtc ?? Entry.UntilUtc;
    public string LengthText => IsLifted ? T.Get("Bans_Lifted") : T.Length(Entry.UntilUtc - Entry.FromUtc);
    public bool IsLifted => Entry.EndedUtc is not null;
    public bool IsRunning => !IsLifted && Entry.UntilUtc > DateTime.UtcNow;

    /// <summary>Everything about it on a few lines, for a ticket or a colleague.</summary>
    public string Describe() => T.Get(Entry.Enforced ? "Bans_CopyBan" : "Bans_CopyObserved", Ip, Rule, $"{FromUtc:yyyy-MM-dd HH:mm:ss}", $"{UntilUtc:yyyy-MM-dd HH:mm:ss}",
        Site.Length == 0 ? T.Get("Common_None") : Site, Evidence.Length == 0 ? T.Get("Common_None") : Evidence);

    /// <summary>Every word has to be somewhere in the row.</summary>
    public bool Matches(string[] words) => words.All(w => Ip.Contains(w, StringComparison.OrdinalIgnoreCase) || Rule.Contains(w, StringComparison.CurrentCultureIgnoreCase)
        || Group.Contains(w, StringComparison.CurrentCultureIgnoreCase) || Site.Contains(w, StringComparison.CurrentCultureIgnoreCase) || Evidence.Contains(w, StringComparison.OrdinalIgnoreCase));

    public override string ToString() => $"{Ip}, {Rule}";
}
