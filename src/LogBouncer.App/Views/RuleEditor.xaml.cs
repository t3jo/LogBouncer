using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using LogBouncer.App.ViewModels;

namespace LogBouncer.App.Views;

public partial class RuleEditor : UserControl
{
    private RuleEditorViewModel? _viewModel;

    public RuleEditor()
    {
        InitializeComponent();
        // The page is made anew each time it opens, the view model stays.
        Loaded += (_, _) => Follow(DataContext as RuleEditorViewModel);
        Unloaded += (_, _) => Follow(null);
        DataContextChanged += (_, _) => { if (IsLoaded) Follow(DataContext as RuleEditorViewModel); };
        IsVisibleChanged += (_, _) => GoToLine();
    }

    private void Follow(RuleEditorViewModel? viewModel)
    {
        if (_viewModel is not null) _viewModel.PropertyChanged -= OnChanged;
        _viewModel = viewModel;
        if (_viewModel is not null) _viewModel.PropertyChanged += OnChanged;
        GoToLine();
    }

    private void OnChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(RuleEditorViewModel.GoToLine)) GoToLine();
        if (e.PropertyName != nameof(RuleEditorViewModel.Selected)) return;
        // Undo must not bring the text of another file into this one.
        TextBox.IsUndoEnabled = false;
        TextBox.IsUndoEnabled = true;
    }

    /// <summary>Later, because the text and its layout may be new as well.</summary>
    private void GoToLine() => Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
    {
        if (!IsVisible || _viewModel?.GoToLine is not { } line) return;
        _viewModel.GoToLine = null;
        if (TextBox.LineCount <= 0) return;
        var index = Math.Clamp(line - 1, 0, TextBox.LineCount - 1);
        TextBox.Focus();
        TextBox.Select(TextBox.GetCharacterIndexFromLineIndex(index), TextBox.GetLineText(index).TrimEnd('\r', '\n').Length);
        TextBox.ScrollToLine(index);
        TextBox.ScrollToHorizontalOffset(0);
    });

    /// <summary>A second click on the same problem goes to its line again.</summary>
    private void OnProblemClick(object sender, MouseButtonEventArgs e)
    {
        if (_viewModel?.SelectedProblem?.Line is { } line) _viewModel.GoToLine = line;
    }

    /// <summary>Enter keeps the indentation, and Tab adds two spaces. Ctrl+Tab leaves the box.</summary>
    private void OnKeyDown(object sender, KeyEventArgs e)
    {
        if (TextBox.IsReadOnly || Keyboard.Modifiers != ModifierKeys.None || e.Key is not (Key.Enter or Key.Tab)) return;
        var text = "  ";
        if (e.Key == Key.Enter)
        {
            var start = TextBox.Text.LastIndexOf('\n', Math.Max(0, TextBox.SelectionStart - 1)) + 1;
            if (TextBox.SelectionStart == 0) start = 0;
            var end = start;
            while (end < TextBox.SelectionStart && TextBox.Text[end] is ' ' or '\t') end++;
            text = Environment.NewLine + TextBox.Text[start..end];
        }
        TextBox.SelectedText = text;
        TextBox.CaretIndex = TextBox.SelectionStart + text.Length;
        e.Handled = true;
    }
}
