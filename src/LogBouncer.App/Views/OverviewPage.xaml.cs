using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace LogBouncer.App.Views;

public partial class OverviewPage : UserControl
{
    public OverviewPage() => InitializeComponent();

    /// <summary>The short lists don't scroll themselves, but would keep the mouse wheel from the page.</summary>
    private void OnListWheel(object sender, MouseWheelEventArgs e)
    {
        e.Handled = true;
        ((UIElement)((FrameworkElement)sender).Parent).RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta) { RoutedEvent = MouseWheelEvent, Source = sender });
    }
}
