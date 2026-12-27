using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LogBouncer.App.Services;
using LogBouncer.Core.Control;
using LogBouncer.Core.Detection;

namespace LogBouncer.App.ViewModels;

public sealed record ImpactRow(ImpactEntry Entry)
{
    public string Ip => Entry.Ip;
    public long Count => Entry.Count;
    public DateTime LastUtc => Entry.LastUtc;
    public string Site => T.Site(Entry.Site);
    public string Evidence => Entry.Evidence;
    public string Note => Entry.Protected ? T.Get("Impact_Protected") : Entry.Shared ? T.Get("Common_Shared") : "";

    public override string ToString() => Ip;
}

/// <summary>What a rule found while it only observed. Shown before it bans, because that is when a mistake starts to cost.</summary>
public sealed partial class ImpactDialogViewModel : ObservableObject
{
    private readonly AppServices _services;

    public ImpactDialogViewModel(AppServices services, RuleView rule, RuleImpact impact, bool asksToEnforce)
    {
        (_services, Rule, AsksToEnforce) = (services, rule, asksToEnforce);
        Rows = [.. impact.Entries.Select(e => new ImpactRow(e))];
        Title = T.Get(asksToEnforce ? "Impact_TitleEnforce" : "Impact_TitleShow", rule.Id);
        Limit = RuleTexts.Limit(rule);

        var affected = impact.Ips - impact.ProtectedIps;
        var since = T.Time(impact.CompleteSinceUtc);
        var watched = DateTime.UtcNow - impact.CompleteSinceUtc;
        (Kind, Summary) = affected > 0 ? (StatusKind.Warning, T.Count("Impact_Found", affected))
            : impact.Ips > 0 ? (StatusKind.Info, T.Get("Impact_OnlyProtected"))
            : (StatusKind.Info, T.Get("Impact_Nothing"));
        Since = T.Get(watched < TimeSpan.FromDays(1) ? "Impact_SinceShort" : "Impact_Since", since);
        ProtectedText = impact.ProtectedIps > 0 && affected > 0 ? T.Count("Impact_ProtectedCount", impact.ProtectedIps) : "";
        // Visitors are counted over a day, and a start of the service begins anew. When all addresses have the mark, none can lack it.
        var countsFull = impact.SharedCountsSinceUtc?.AddHours(TrafficCounter.Hours);
        SharedText = affected == 0 ? "" : impact.SharedSinceUtc is not { } sharedSince ? T.Get("Impact_SharedUnknown")
            : string.Join(" ", new[]
            {
                impact.SharedIps > 0 ? T.Count("Common_SharedFound", impact.SharedIps) : "",
                sharedSince > impact.CompleteSinceUtc ? T.Get("Impact_SharedSince", T.Time(sharedSince)) : "",
                countsFull > DateTime.UtcNow && impact.SharedIps < affected ? T.Get("Impact_SharedMissing", T.Time(countsFull.Value)) : "",
            }.Where(s => s.Length > 0));
        ListText = impact.Ips > Rows.Count ? T.Get("Bans_CountOf", T.Number(Rows.Count), T.Number(impact.Ips)) : "";
    }

    public RuleView Rule { get; }
    public bool AsksToEnforce { get; }
    public string Title { get; }
    public string Description => Rule.Description;
    public string Limit { get; }
    public StatusKind Kind { get; }
    public string Summary { get; }

    /// <summary>From when on the list is complete.</summary>
    public string Since { get; }
    public string ProtectedText { get; }

    /// <summary>Addresses that many visitors seem to share, from when on they are recognised if that is later than the list, and until when marks can be missing.</summary>
    public string SharedText { get; }
    public string ListText { get; }
    public IReadOnlyList<ImpactRow> Rows { get; }
    public string CloseText => T.Get(AsksToEnforce ? "Impact_KeepObserving" : "Common_Close");

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(NeverBanCommand), nameof(CopyCommand))]
    public partial ImpactRow? Selected { get; set; }

    private bool HasSelected => Selected is not null;

    [RelayCommand(CanExecute = nameof(HasSelected))]
    private Task NeverBanAsync() => _services.AddNeverBanAsync(Selected!.Ip);

    [RelayCommand(CanExecute = nameof(HasSelected))]
    private void Copy() => _services.Copy(Selected!.Ip, T.Get("Common_CopiedText", Selected.Ip));
}
