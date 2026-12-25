using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using LogBouncer.App.Models;
using LogBouncer.App.Services;
using LogBouncer.Core.Logs;
using LogBouncer.Core.Net;
using LogBouncer.Core.Rules;
using LogBouncer.Core.Scanning;

namespace LogBouncer.App.ViewModels;

/// <param name="WouldBan">The rules that would ban it, or empty.</param>
public sealed record CallerRow(string Ip, long Requests, int ActiveHours, double ErrorShare, string UserAgent, string WouldBan, bool IsProtected)
{
    public string Errors => ErrorShare.ToString("P0", CultureInfo.CurrentCulture);
    public string ProtectedText => IsProtected ? T.Get("Callers_Protected") : "";
    public string AgentText => UserAgent.Length == 0 ? T.Get("Callers_NoAgent") : UserAgent;

    public override string ToString() => Ip;
}

/// <summary>
/// Looks through the logs for callers that come back all day, such as kiosks, partners and payment services. They belong on the
/// never-ban list before rules ban.
/// </summary>
public sealed partial class BusyCallersViewModel : ScanViewModel
{
    private const int Longest = 200;

    private readonly NeverBanViewModel _page;

    public BusyCallersViewModel(AppServices services, NeverBanViewModel page) : base(services)
    {
        _page = page;
        Summary = T.Get("Callers_NotYet");
    }

    public override string ScanText => T.Get("Callers_Scan");
    public BulkObservableCollection<CallerRow> Items { get; } = [];

    [ObservableProperty]
    public partial CallerRow? Selected { get; set; }

    partial void OnSelectedChanged(CallerRow? value) => SelectionChanged();
    protected override string? SelectedIp => Selected?.Ip;

    protected override async Task ScanAsync()
    {
        if (await Services.ReadNeverBanAsync() is not { } neverBan || await Services.ReadRulesAsync() is not { } rules) return;
        var options = new ScanOptions { SinceUtc = SinceUtc, NeverBan = neverBan, Top = Longest };
        Rule[] iisRules = [.. rules.Rules.Where(r => r.Source == EventSources.Iis)]; // the others say nothing about web requests
        var report = await RunAsync((paths, progress, stop) => new LogScanner(iisRules, options).Scan(paths, progress, stop));
        if (report is null) return;

        // Steady callers a rule would ban are the ones to know: they come first.
        var hit = report.WouldBan.Where(b => b.Steady).ToDictionary(b => b.Ip);
        var callers = report.BusyCallers.Select(c => RowOf(c, neverBan)).ToList();
        callers.AddRange(hit.Values.Where(b => callers.All(c => c.Ip != b.Ip)).Select(b => report.TopIps.FirstOrDefault(t => t.Ip == b.Ip) is { } top ? RowOf(top, neverBan)
            : new CallerRow(b.Ip, b.Requests, b.ActiveHours, 0, "", string.Join(", ", b.Rules), IsListed(b.Ip, neverBan))));
        Items.ReplaceAll(callers.OrderByDescending(c => c.WouldBan.Length > 0 && !c.IsProtected).ThenByDescending(c => c.Requests));
        Warnings.ReplaceAll(report.Warnings);
        Summary = report.Requests == 0 ? T.Get("Callers_NoRequests") : T.Get("Callers_Result", T.Number(report.Requests), T.Number(report.UniqueIps), T.Number(Items.Count));
    }

    private static CallerRow RowOf(Caller c, NeverBanList neverBan) => new(c.Ip, c.Requests, c.ActiveHours, c.ErrorShare, c.UserAgent is "-" ? "" : c.UserAgent, string.Join(", ", c.Rules), IsListed(c.Ip, neverBan));

    protected override void OnProtected(string ip)
    {
        if (Items.FirstOrDefault(i => i.Ip == ip) is { } row) Items[Items.IndexOf(row)] = row with { IsProtected = true };
        _page.Reload();
    }
}
