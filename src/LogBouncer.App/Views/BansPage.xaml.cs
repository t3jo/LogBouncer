using System.Windows.Controls;
using LogBouncer.App.Controls;

namespace LogBouncer.App.Views;

public partial class BansPage : UserControl
{
    public BansPage() => InitializeComponent();

    private void OnLoadingRow(object? sender, DataGridRowEventArgs e) => GridRows.Prepare(e.Row, this, "RowMenu", this);
}
