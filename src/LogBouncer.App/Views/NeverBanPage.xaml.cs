using System.Windows.Controls;
using System.Windows.Input;
using LogBouncer.App.ViewModels;

namespace LogBouncer.App.Views;

public partial class NeverBanPage : UserControl
{
    public NeverBanPage() => InitializeComponent();

    private void OnCallerDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (DataContext is NeverBanViewModel { Callers.ShowCallerCommand: { } show } && show.CanExecute(null)) show.Execute(null);
    }
}
