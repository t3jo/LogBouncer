using System.Windows;
using System.Windows.Media;
using LogBouncer.App.Controls;
using LogBouncer.App.Services;

namespace LogBouncer.App.Views;

/// <summary>The icon and colour of a <see cref="MessageDialog"/>.</summary>
public enum MessageKind
{
    Question,
    Info,
    Warning,
    Error,
}

/// <summary>A small themed replacement for MessageBox (which ignores the Fluent theme).</summary>
public partial class MessageDialog : Window
{
    private MessageDialog() => InitializeComponent();

    /// <summary>Shows the dialog modally. Returns true when the confirm button was pressed.</summary>
    public static bool Show(string title, string message, MessageKind kind, string confirmText, string? cancelText) =>
        Create(title, message, kind, confirmText, cancelText).ShowDialog() == true;

    /// <summary>The dialog, set up but not shown (also used to take screenshots of it).</summary>
    internal static MessageDialog Create(string title, string message, MessageKind kind, string confirmText, string? cancelText)
    {
        var dialog = new MessageDialog { Title = title };
        dialog.TitleText.Text = title;
        dialog.MessageText.Text = message;
        dialog.ConfirmButton.Content = confirmText;
        if (cancelText is null)
        {
            dialog.CancelButton.Visibility = Visibility.Collapsed;
            dialog.ConfirmButton.IsCancel = true;
        }
        else
        {
            dialog.CancelButton.Content = cancelText;
            // Enter must not do something that matters.
            if (kind == MessageKind.Warning) (dialog.ConfirmButton.IsDefault, dialog.CancelButton.IsDefault) = (false, true);
        }

        var (icon, brush) = kind switch
        {
            MessageKind.Error => ("Icon20.Error", "SystemFillColorCriticalBrush"),
            MessageKind.Warning => ("Icon20.Warning", "SystemFillColorCautionBrush"),
            _ => ("Icon20.Info", "AccentFillColorDefaultBrush"),
        };
        dialog.DialogIcon.Data = (Geometry)dialog.FindResource(icon);
        dialog.DialogIcon.SetResourceReference(VectorIcon.ForegroundProperty, brush);

        WindowOwner.Set(dialog);
        return dialog;
    }

    private void OnConfirm(object sender, RoutedEventArgs e) => DialogResult = true;

    private void OnCancel(object sender, RoutedEventArgs e) => DialogResult = false;
}
