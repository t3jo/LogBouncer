using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using LogBouncer.App.Controls;

namespace LogBouncer.App.Tests;

/// <summary>The line numbers beside the rule editor, with a real text box in a real window.</summary>
public sealed class LineNumbersTests
{
    private static string Lines(int count) => string.Join("\r\n", Enumerable.Range(1, count).Select(i => $"line {i}"));

    /// <summary>
    /// Scrolled down, and the box gets another height, as when the list of errors appears or goes. The numbers were drawn before
    /// the text had its place, failed, and were drawn again without end.
    /// </summary>
    [Theory]
    [InlineData(300, 300, 100)] // only the height
    [InlineData(300, 60, 20)]   // another text as well
    [InlineData(100, 300, 100)]
    [InlineData(300, 300, 1)]
    [InlineData(300, 100, 0)]
    public Task They_can_be_drawn_while_the_text_gets_another_place(double before, double after, int lines) => RunAsync(() =>
    {
        var box = new TextBox { AcceptsReturn = true, FontSize = 12, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var numbers = new LineNumbers { Target = box, Width = 30 };
        DockPanel.SetDock(numbers, Dock.Left);
        var panel = new DockPanel { Height = before, VerticalAlignment = VerticalAlignment.Top, Children = { numbers, box } };
        // Outside every screen: a window that is never shown draws nothing.
        var window = new Window { Content = panel, Width = 400, Height = 400, Left = -20_000, Top = -20_000, ShowActivated = false, ShowInTaskbar = false };
        window.Show();
        Settle();
        foreach (var scroll in new Action[] { box.ScrollToEnd, () => box.ScrollToLine(box.LineCount / 2), box.ScrollToHome })
        {
            (panel.Height, box.Text) = (before, Lines(100));
            Settle();
            Assert.True(Drawn(numbers) > 3);
            scroll();
            Settle();
            (panel.Height, box.Text) = (after, Lines(lines));
            Settle();
            Assert.Equal(box.GetLastVisibleLineIndex() - box.GetFirstVisibleLineIndex() + 1, Drawn(numbers));
        }
        window.Close();
    });

    /// <summary>How many numbers there are now.</summary>
    private static int Drawn(LineNumbers numbers)
    {
        static int Texts(Drawing? drawing) => drawing switch { GlyphRunDrawing => 1, DrawingGroup group => group.Children.Sum(Texts), _ => 0 };
        return Texts(VisualTreeHelper.GetDrawing(numbers));
    }

    /// <summary>Everything that waits, layout included. What fails there fails the test.</summary>
    private static void Settle()
    {
        var frame = new DispatcherFrame();
        Dispatcher.CurrentDispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, () => frame.Continue = false);
        Dispatcher.PushFrame(frame);
    }

    private static Task RunAsync(Action test)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                test();
                done.SetResult();
            }
            catch (Exception ex)
            {
                done.SetException(ex);
            }
            Dispatcher.CurrentDispatcher.InvokeShutdown();
        }) { IsBackground = true, Name = "WPF test" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return done.Task.WaitAsync(TimeSpan.FromSeconds(30));
    }
}
