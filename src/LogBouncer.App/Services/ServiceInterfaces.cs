using LogBouncer.App.ViewModels;
using LogBouncer.Core.Control;

namespace LogBouncer.App.Services;

/// <summary>The colour and icon of a status line, badge or callout (the styles compare their Tag with these names).</summary>
public enum StatusKind { Info, Success, Warning, Error }

/// <summary>Asks the service on this server. Never blocks the caller's thread.</summary>
public interface IServiceClient
{
    /// <exception cref="Windows.ServiceUnavailableException">The service can't be reached.</exception>
    Task<ControlResponse> AskAsync(ControlRequest request, CancellationToken cancellationToken);
}

public interface IDialogService
{
    /// <summary>A question before something that matters. The answer that changes nothing is the default.</summary>
    bool Confirm(string title, string message, string confirmText);
    void ShowError(string title, string message);

    /// <summary>True when somebody was banned.</summary>
    bool ShowBan(BanDialogViewModel viewModel);

    /// <summary>What a rule found. True when it should ban from now on.</summary>
    bool ShowImpact(ImpactDialogViewModel viewModel);
    void ShowCaller(CallerDialogViewModel viewModel);
}

public interface IFilePickerService
{
    /// <summary>Null when the user cancels.</summary>
    string? PickFolder(string title, string? initialDir);
}

public interface IClipboardService
{
    /// <summary>False when another program holds the clipboard.</summary>
    bool SetText(string text);
}

public interface ISettingsStore
{
    AppSettings Load();
    void Save(AppSettings settings);
}
