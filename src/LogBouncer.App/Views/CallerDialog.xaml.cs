using System.Windows;
using LogBouncer.App.Services;
using LogBouncer.App.ViewModels;

namespace LogBouncer.App.Views;

public partial class CallerDialog : Window
{
    private CallerDialog() => InitializeComponent();

    /// <summary>The dialog, set up but not shown.</summary>
    internal static CallerDialog Create(CallerDialogViewModel viewModel)
    {
        var dialog = new CallerDialog { DataContext = viewModel };
        WindowOwner.Set(dialog);
        return dialog;
    }
}
