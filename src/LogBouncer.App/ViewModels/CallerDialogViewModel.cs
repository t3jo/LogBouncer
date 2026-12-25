using CommunityToolkit.Mvvm.Input;
using LogBouncer.App.Services;
using LogBouncer.Core.Scanning;

namespace LogBouncer.App.ViewModels;

public sealed record CountRow(string Text, long Requests)
{
    public override string ToString() => Text;
}

/// <summary>What one IP does in the logs.</summary>
public sealed partial class CallerDialogViewModel(AppServices services, CallerReport report)
{
    public string Ip => report.Ip;
    public string Title => T.Get("Caller_Title", report.Ip);
    public string Summary => report.FromUtc is { } from && report.ToUtc is { } to
        ? T.Get("Caller_Summary", T.Number(report.Requests), T.Number(report.ActiveHours), T.Time(from), T.Time(to)) : T.Get("Caller_Nothing");
    public string Sites => Line(report.Sites);
    public string Methods => Line(report.Methods);
    public string Statuses => Line(report.Statuses);
    public IReadOnlyList<CountRow> Agents { get; } = Rows(report.UserAgents, "Callers_NoAgent");
    public IReadOnlyList<CountRow> Paths { get; } = Rows(report.Paths, "Common_None");

    /// <summary>When it calls, in local hours: a machine calls all day, a person doesn't.</summary>
    public IReadOnlyList<CountRow> Hours { get; } = HoursOf(report);

    private static IReadOnlyList<CountRow> HoursOf(CallerReport report)
    {
        var offset = (int)Math.Round(TimeZoneInfo.Local.GetUtcOffset(report.ToUtc ?? DateTime.UtcNow).TotalHours);
        return [.. Enumerable.Range(0, 24).Select(h => new CountRow($"{h:00}", report.ByHour[((h - offset) % 24 + 24) % 24]))];
    }

    private static string Line(IReadOnlyList<CallerCount> counts) => string.Join("   ", counts.Take(12).Select(c => T.Get("Caller_Count", c.Text, T.Number(c.Requests))));

    private static IReadOnlyList<CountRow> Rows(IReadOnlyList<CallerCount> counts, string empty) => [.. counts.Select(c => new CountRow(c.Text is "" or "-" ? T.Get(empty) : c.Text, c.Requests))];

    [RelayCommand]
    private Task NeverBanAsync() => services.AddNeverBanAsync(report.Ip);

    [RelayCommand]
    private void Copy() => services.Copy(string.Join(Environment.NewLine,
        [Title, Summary, Sites, Methods, Statuses, string.Join("   ", Hours.Where(h => h.Requests > 0).Select(h => $"{h.Text}h {h.Requests}")), "", .. Agents.Concat(Paths).Select(r => $"{r.Requests}\t{r.Text}")]), T.Get("Caller_Copied"));
}
