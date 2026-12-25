using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;

namespace LogBouncer.App.Models;

/// <summary>
/// ObservableCollection that can swap its whole contents with a single <see cref="NotifyCollectionChangedAction.Reset"/>.
/// View models refill these when a filter changes instead of exposing a WPF <c>ICollectionView</c>: the DataGrid keeps
/// its own default view (and therefore the user's column sort) across a Reset, and the view models stay free of
/// dispatcher-affine WPF types, which keeps them testable from any thread.
/// </summary>
public sealed class BulkObservableCollection<T> : ObservableCollection<T>
{
    public void ReplaceAll(IEnumerable<T> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        CheckReentrancy();
        Items.Clear();
        foreach (var item in items) Items.Add(item);
        OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}
