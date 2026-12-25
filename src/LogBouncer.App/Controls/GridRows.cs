using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;

namespace LogBouncer.App.Controls;

/// <summary>
/// Gives a <see cref="DataGrid"/>'s rows their context menu, <c>Tag</c> and double-click as they load (the grid's
/// <c>LoadingRow</c>), instead of a row style. A row style must be based on the theme's own (<c>BasedOn="{StaticResource
/// {x:Type DataGridRow}}"</c>) to keep the Fluent look, and that lookup finds the classic light row style: the rows came out
/// white in dark mode with the dark theme's light text on them. Without a row style the Fluent
/// theme's own applies and follows the theme.
/// </summary>
public static class GridRows
{
    /// <summary>
    /// Prepares <paramref name="row"/> once per container (rows are recycled, so a container loads many times): the menu
    /// keyed <paramref name="menuKey"/> in <paramref name="owner"/>'s resources (declared <c>x:Shared="False"</c>, one per
    /// row), <c>Tag</c> bound to <paramref name="tagSource"/>'s <c>DataContext</c> (the menus reach the view model through
    /// <c>PlacementTarget.Tag</c>, being outside the visual tree), and the double-click handler.
    /// </summary>
    public static bool Prepare(DataGridRow row, FrameworkElement owner, string menuKey, FrameworkElement tagSource, MouseButtonEventHandler? doubleClick = null)
    {
        if (row.ContextMenu is not null) return false;
        row.ContextMenu = (ContextMenu)owner.FindResource(menuKey);
        row.SetBinding(FrameworkElement.TagProperty, new Binding(nameof(FrameworkElement.DataContext)) { Source = tagSource });
        if (doubleClick is not null) row.MouseDoubleClick += doubleClick;
        return true;
    }
}
