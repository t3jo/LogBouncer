using System.Runtime.InteropServices;
using System.Windows;
using LogBouncer.App.ViewModels;
using LogBouncer.App.Views;
using Microsoft.Win32;

namespace LogBouncer.App.Services;

public static class WindowOwner
{
    /// <summary>The window a dialog belongs to: the active one, else the loaded main window.</summary>
    public static Window? Find() =>
        Application.Current?.Windows.OfType<Window>().FirstOrDefault(w => w.IsActive && w.IsLoaded)
        ?? (Application.Current?.MainWindow is { IsLoaded: true } w ? w : null);

    public static void Set(Window dialog)
    {
        if (Find() is { } owner && owner != dialog) dialog.Owner = owner;
        else dialog.WindowStartupLocation = WindowStartupLocation.CenterScreen;
    }
}

public sealed class DialogService : IDialogService
{
    public bool Confirm(string title, string message, string confirmText) => MessageDialog.Show(title, message, MessageKind.Warning, confirmText, T.Get("Common_Cancel"));
    public void ShowError(string title, string message) => MessageDialog.Show(title, message, MessageKind.Error, T.Get("Common_Ok"), null);
    public bool ShowBan(BanDialogViewModel viewModel) => BanDialog.Create(viewModel).ShowDialog() == true;
    public bool ShowImpact(ImpactDialogViewModel viewModel) => ImpactDialog.Create(viewModel).ShowDialog() == true;
    public void ShowCaller(CallerDialogViewModel viewModel) => CallerDialog.Create(viewModel).ShowDialog();
}

public sealed class FilePickerService : IFilePickerService
{
    public string? PickFolder(string title, string? initialDir)
    {
        var dialog = new OpenFolderDialog { Title = title };
        if (Directory.Exists(initialDir)) dialog.InitialDirectory = initialDir;
        return dialog.ShowDialog(WindowOwner.Find()) == true ? dialog.FolderName : null;
    }
}

public sealed class ClipboardService : IClipboardService
{
    public bool SetText(string text)
    {
        try
        {
            Clipboard.SetText(text);
            return true;
        }
        catch (ExternalException)
        {
            return false;
        }
    }
}
