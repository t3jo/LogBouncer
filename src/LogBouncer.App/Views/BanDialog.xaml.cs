using System.Windows;
using LogBouncer.App.Services;
using LogBouncer.App.ViewModels;

namespace LogBouncer.App.Views;

public partial class BanDialog : Window
{
    private BanDialog() => InitializeComponent();

    /// <summary>The dialog, set up but not shown.</summary>
    internal static BanDialog Create(BanDialogViewModel viewModel)
    {
        var dialog = new BanDialog { DataContext = viewModel };
        viewModel.Done += (_, _) => dialog.DialogResult = true;
        dialog.Loaded += (_, _) => dialog.IpBox.Focus();
        WindowOwner.Set(dialog);
        return dialog;
    }
}
