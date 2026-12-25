using System.Windows.Controls;
using System.Windows.Media.Imaging;

namespace LogBouncer.App.Views;

public partial class SettingsPage : UserControl
{
    public SettingsPage()
    {
        InitializeComponent();
        // An Image with the .ico as its source shows the first picture in it, which is the smallest.
        AppIcon.Source = BitmapDecoder.Create(new Uri("pack://application:,,,/Assets/app.ico"), BitmapCreateOptions.None, BitmapCacheOption.OnLoad).Frames.MaxBy(f => f.PixelWidth);
    }
}
