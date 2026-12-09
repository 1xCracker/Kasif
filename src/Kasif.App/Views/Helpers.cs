using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Kasif.Core.Scanning;
using ValueType = Kasif.Core.Scanning.ValueType;

namespace Kasif.App.Views;

/// <summary>Enum değerlerini Türkçe adlarıyla gösterir.</summary>
public sealed class EnumDisplayConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ValueType t => t.DisplayName(),
        ScanCompare c => c.DisplayName(),
        _ => value?.ToString() ?? "",
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

/// <summary>Kodla oluşturulan basit giriş pencereleri.</summary>
public static class Dialogs
{
    public static string? Prompt(Window owner, string title, string label, string initial = "")
    {
        var box = new TextBox { Text = initial, FontFamily = (System.Windows.Media.FontFamily)Application.Current.Resources["Mono"], Margin = new Thickness(0, 6, 0, 12) };
        var win = CreateWindow(owner, title, 420);
        var ok = new Button { Content = "Tamam", IsDefault = true, Width = 90, Margin = new Thickness(0, 0, 8, 0) };
        var cancel = new Button { Content = "İptal", IsCancel = true, Width = 90 };
        ok.Click += (_, _) => win.DialogResult = true;
        win.Content = new StackPanel
        {
            Margin = new Thickness(16),
            Children =
            {
                new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap },
                box,
                new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Children = { ok, cancel } },
            },
        };
        win.Loaded += (_, _) => { box.Focus(); box.SelectAll(); };
        return win.ShowDialog() == true ? box.Text : null;
    }

    /// <summary>Açıklama / adres / tür düzenleme penceresi.</summary>
    public static (string Description, string Address, ValueType Type, int Length)? EditAddress(
        Window owner, string title, string description, string address, ValueType type, int length)
    {
        var mono = (System.Windows.Media.FontFamily)Application.Current.Resources["Mono"];
        var desc = new TextBox { Text = description, Margin = new Thickness(0, 4, 0, 10) };
        var addr = new TextBox { Text = address, FontFamily = mono, Margin = new Thickness(0, 4, 0, 10) };
        var types = new ComboBox { ItemsSource = ValueTypes.All, SelectedItem = type, Margin = new Thickness(0, 4, 0, 10) };
        types.ItemTemplate = new DataTemplate
        {
            VisualTree = CreateTextFactory(),
        };
        var len = new TextBox { Text = length.ToString(), FontFamily = mono, Margin = new Thickness(0, 4, 0, 14) };

        var win = CreateWindow(owner, title, 440);
        var ok = new Button { Content = "Tamam", IsDefault = true, Width = 90, Margin = new Thickness(0, 0, 8, 0) };
        var cancel = new Button { Content = "İptal", IsCancel = true, Width = 90 };
        ok.Click += (_, _) => win.DialogResult = true;
        win.Content = new StackPanel
        {
            Margin = new Thickness(16),
            Children =
            {
                new TextBlock { Text = "Açıklama" }, desc,
                new TextBlock { Text = "Adres (ör. oyun.exe+1234 ya da [[oyun.exe+10]+8]+4)" }, addr,
                new TextBlock { Text = "Tür" }, types,
                new TextBlock { Text = "Metin / bayt dizisi uzunluğu" }, len,
                new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Children = { ok, cancel } },
            },
        };
        win.Loaded += (_, _) => addr.Focus();
        if (win.ShowDialog() != true) return null;
        return (desc.Text, addr.Text.Trim(), (ValueType)types.SelectedItem, int.TryParse(len.Text, out var l) ? l : length);
    }

    private static FrameworkElementFactory CreateTextFactory()
    {
        var f = new FrameworkElementFactory(typeof(TextBlock));
        f.SetBinding(TextBlock.TextProperty, new Binding { Converter = new EnumDisplayConverter() });
        return f;
    }

    private static Window CreateWindow(Window owner, string title, double width) => new()
    {
        Title = title,
        Owner = owner,
        Width = width,
        SizeToContent = SizeToContent.Height,
        ResizeMode = ResizeMode.NoResize,
        WindowStartupLocation = WindowStartupLocation.CenterOwner,
        ShowInTaskbar = false,
    };

    public static void Error(Window owner, string message) =>
        MessageBox.Show(owner, message, "Kaşif", MessageBoxButton.OK, MessageBoxImage.Error);

    public static void Info(Window owner, string message) =>
        MessageBox.Show(owner, message, "Kaşif", MessageBoxButton.OK, MessageBoxImage.Information);
}
