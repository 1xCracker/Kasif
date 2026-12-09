using System.Windows;
using Kasif.Core.Processes;

namespace Kasif.App.Views;

public partial class ProcessPickerWindow : Window
{
    private IReadOnlyList<ProcessInfo> _all = [];

    public ProcessInfo? Selected { get; private set; }

    public ProcessPickerWindow()
    {
        InitializeComponent();
        Loaded += (_, _) => { Reload(); FilterBox.Focus(); };
    }

    private void Reload()
    {
        _all = ProcessService.GetProcesses();
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        var text = FilterBox.Text.Trim();
        List.ItemsSource = _all
            .Where(p => WindowsOnly.IsChecked != true || !string.IsNullOrEmpty(p.WindowTitle))
            .Where(p => text.Length == 0 || p.Display.Contains(text, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    private void Filter_Changed(object sender, RoutedEventArgs e) => ApplyFilter();
    private void Refresh_Click(object sender, RoutedEventArgs e) => Reload();

    private void Open_Click(object sender, RoutedEventArgs e)
    {
        Selected = List.SelectedItem as ProcessInfo;
        if (Selected != null) DialogResult = true;
    }
}
