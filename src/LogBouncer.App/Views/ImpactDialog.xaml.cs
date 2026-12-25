using System.Windows;
using LogBouncer.App.Services;
using LogBouncer.App.ViewModels;

namespace LogBouncer.App.Views;

public partial class ImpactDialog : Window
{
    private ImpactDialog() => InitializeComponent();

    /// <summary>The dialog, set up but not shown.</summary>
    internal static ImpactDialog Create(ImpactDialogViewModel viewModel)
    {
        var dialog = new ImpactDialog { DataContext = viewModel };
        WindowOwner.Set(dialog);
        return dialog;
    }

    private void OnEnforce(object sender, RoutedEventArgs e) => DialogResult = true;
}
