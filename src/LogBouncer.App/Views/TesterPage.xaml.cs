using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using LogBouncer.App.ViewModels;

namespace LogBouncer.App.Views;

public partial class TesterPage : UserControl
{
    /// <summary>What the two lists and their titles need at least, with their own MinHeight.</summary>
    private const double ResultsHeight = 340;

    public TesterPage() => InitializeComponent();

    private void OnResized(object sender, SizeChangedEventArgs e) => Fit();
    private void OnResultsShown(object sender, DependencyPropertyChangedEventArgs e) => Fit();

    /// <summary>A height of its own, because in a scrolling page the lists would otherwise grow to all their rows.</summary>
    private void Fit() => Body.Height = Math.Max(Scroller.ActualHeight, Top.ActualHeight + (Results.IsVisible ? ResultsHeight : 0));

    private void OnDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (DataContext is TesterViewModel { Test.ShowCallerCommand: { } show } && show.CanExecute(null)) show.Execute(null);
    }
}
