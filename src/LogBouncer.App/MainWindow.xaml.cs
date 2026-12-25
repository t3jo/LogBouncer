using System.ComponentModel;
using System.Windows;
using System.Windows.Threading;
using LogBouncer.App.ViewModels;

namespace LogBouncer.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private bool _closeConfirmed;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        DataContext = _viewModel = viewModel;
        // A window from a larger screen must fit on this one.
        Width = Math.Clamp(viewModel.Settings.Width, MinWidth, Math.Max(MinWidth, SystemParameters.WorkArea.Width));
        Height = Math.Clamp(viewModel.Settings.Height, MinHeight, Math.Max(MinHeight, SystemParameters.WorkArea.Height));
        if (viewModel.Settings.IsMaximized) WindowState = WindowState.Maximized;
    }

    protected override void OnStateChanged(EventArgs e)
    {
        base.OnStateChanged(e);
        _viewModel.SetWatched(WindowState != WindowState.Minimized);
    }

    public void ComeForward()
    {
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (e.Cancel) return;
        if (!_closeConfirmed && _viewModel.RequiresCloseConfirmation())
        {
            // A dialog can't be shown from here: WPF is already closing.
            e.Cancel = true;
            _ = Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
            {
                if (!_viewModel.ConfirmClose()) return;
                _closeConfirmed = true;
                Close();
            });
            return;
        }
        var bounds = WindowState == WindowState.Normal ? new Rect(0, 0, ActualWidth, ActualHeight) : RestoreBounds;
        if (!bounds.IsEmpty) (_viewModel.Settings.Width, _viewModel.Settings.Height) = (bounds.Width, bounds.Height);
        _viewModel.Settings.IsMaximized = WindowState == WindowState.Maximized;
        _viewModel.Close();
    }
}
