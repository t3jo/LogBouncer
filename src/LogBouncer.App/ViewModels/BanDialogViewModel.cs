using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LogBouncer.App.Services;
using LogBouncer.Core.Control;
using LogBouncer.Core.Detection;
using LogBouncer.Core.Net;

namespace LogBouncer.App.ViewModels;

/// <param name="Length">Null: typed as a number and a unit.</param>
public sealed record LengthChoice(string Text, TimeSpan? Length)
{
    public override string ToString() => Text;
}

public sealed record UnitChoice(string Text, TimeSpan Unit)
{
    public override string ToString() => Text;
}

/// <summary>A ban by hand. The service checks every safeguard; the dialog stays open and says so when one applies.</summary>
public sealed partial class BanDialogViewModel : ObservableObject
{
    private readonly AppServices _services;

    public BanDialogViewModel(AppServices services, string ip)
    {
        _services = services;
        Lengths = [.. new[] { TimeSpan.FromHours(1), TimeSpan.FromHours(24), TimeSpan.FromDays(7), TimeSpan.FromDays(30) }.Select(l => new LengthChoice(T.Length(l), l)), new(T.Get("Ban_OtherLength"), null)];
        Units = [new(T.Get("Ban_Minutes"), TimeSpan.FromMinutes(1)), new(T.Get("Ban_Hours"), TimeSpan.FromHours(1)), new(T.Get("Ban_Days"), TimeSpan.FromDays(1))];
        (Length, Unit, Ip) = (Lengths[1], Units[2], ip);
    }

    public IReadOnlyList<LengthChoice> Lengths { get; }
    public IReadOnlyList<UnitChoice> Units { get; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(BanCommand))]
    [NotifyPropertyChangedFor(nameof(Hint))]
    public partial string Ip { get; set; } = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(BanCommand))]
    [NotifyPropertyChangedFor(nameof(IsOther), nameof(LengthHint))]
    public partial LengthChoice Length { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(BanCommand))]
    [NotifyPropertyChangedFor(nameof(LengthHint))]
    public partial long Amount { get; set; } = 3;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(BanCommand))]
    [NotifyPropertyChangedFor(nameof(LengthHint))]
    public partial UnitChoice Unit { get; set; }

    [ObservableProperty]
    public partial string Note { get; set; } = "";

    [ObservableProperty]
    public partial string Error { get; private set; } = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(BanCommand))]
    public partial bool IsBusy { get; private set; }

    public bool IsOther => Length.Length is null;

    /// <summary>What is wrong with the address, or that a whole IPv6 range is meant.</summary>
    public string Hint => Ip.Trim().Length == 0 ? "" : !IpKey.TryParse(Ip.Trim(), out var ip) ? T.Get("Ban_NotAnIp") : ip.IsIPv6 ? T.Get("Ban_Range", ip) : "";

    public string LengthHint => IsPossible ? "" : T.Get("Ban_LengthLimits");

    private TimeSpan? Chosen => Length.Length ?? (Amount is > 0 and <= 1_000_000 ? Unit.Unit * Amount : null);
    private bool IsPossible => Chosen is { } length && length >= BanManager.MinByHand && length <= BanManager.MaxByHand;
    private bool CanBan => !IsBusy && IpKey.TryParse(Ip.Trim(), out _) && IsPossible;

    public event EventHandler? Done;

    [RelayCommand(CanExecute = nameof(CanBan))]
    private async Task BanAsync()
    {
        (IsBusy, Error) = (true, "");
        var (answer, error) = await _services.TryAsync(new ControlRequest
        {
            Command = ControlCommand.Ban, Ip = Ip.Trim(), Seconds = (long)Chosen!.Value.TotalSeconds, Note = Note,
        });
        IsBusy = false;
        if (error is not null)
        {
            Error = error;
            return;
        }
        // The service names the IPv6 range it banned, which isn't always what was typed.
        _services.Status.Show(StatusKind.Success, T.Get("Ban_Done", answer?.Message?.Args is [var banned, ..] ? banned : Ip.Trim(), T.Length(Chosen!.Value)));
        _ = _services.Monitor.RefreshAsync();
        Done?.Invoke(this, EventArgs.Empty);
    }
}
