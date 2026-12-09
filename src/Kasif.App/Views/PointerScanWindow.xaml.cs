using System.Globalization;
using System.Windows;
using Kasif.App.ViewModels;
using Kasif.Core.Pointers;
using Kasif.Core.Table;

namespace Kasif.App.Views;

public partial class PointerScanWindow : Window
{
    private readonly MainViewModel _vm;
    private CancellationTokenSource? _cts;
    private List<PointerPath> _paths = [];

    public PointerScanWindow(MainViewModel vm, ulong? target)
    {
        InitializeComponent();
        _vm = vm;
        if (target.HasValue) TargetBox.Text = target.Value.ToString("X");
        StatusText.Text = "Hedef adresi girip Tara'ya basın. Bulunan her yol oyun yeniden başladığında da aynı değeri gösterebilir.";
    }

    private async void Scan_Click(object sender, RoutedEventArgs e)
    {
        var session = _vm.Session;
        if (session == null) return;
        if (!session.TryResolve(TargetBox.Text, out var target))
        {
            Dialogs.Error(this, "Hedef adres çözülemedi.");
            return;
        }
        if (!int.TryParse(LevelBox.Text, out var level) || level is < 1 or > 10 ||
            !int.TryParse(OffsetBox.Text, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var maxOffset))
        {
            Dialogs.Error(this, "Seviye 1-10 arası, ofset onaltılık bir sayı olmalı.");
            return;
        }

        _cts = new CancellationTokenSource();
        ScanButton.IsEnabled = false;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            var scanner = new PointerScanner(session);
            var progress = new Progress<string>(s => StatusText.Text = s);
            _paths = await scanner.ScanAsync(new PointerScanOptions { TargetAddress = target, MaxLevel = level, MaxOffset = maxOffset }, progress, _cts.Token);
            ResultsGrid.ItemsSource = _paths;
            StatusText.Text = $"{_paths.Count:N0} yol bulundu ({scanner.PointerCount:N0} pointer, {sw.Elapsed.TotalSeconds:0.0} sn).";
        }
        catch (OperationCanceledException) { StatusText.Text = "İptal edildi."; }
        catch (Exception ex) { StatusText.Text = "Hata: " + ex.Message; }
        finally { ScanButton.IsEnabled = true; }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => _cts?.Cancel();

    private void Rescan_Click(object sender, RoutedEventArgs e)
    {
        var session = _vm.Session;
        if (session == null || _paths.Count == 0) return;
        var input = Dialogs.Prompt(this, "Yeni adrese göre süz", "Değerin şu anki (yeni) adresi:", TargetBox.Text);
        if (input == null || !session.TryResolve(input, out var newTarget)) return;
        session.RefreshModules();
        var before = _paths.Count;
        _paths = new PointerScanner(session).Rescan(_paths, newTarget);
        ResultsGrid.ItemsSource = _paths;
        TargetBox.Text = newTarget.ToString("X");
        StatusText.Text = $"{before:N0} yoldan {_paths.Count:N0} tanesi hâlâ doğru adresi gösteriyor.";
    }

    private void AddToTable_Click(object sender, RoutedEventArgs e)
    {
        foreach (var p in ResultsGrid.SelectedItems.Cast<PointerPath>())
            _vm.AddEntry(new CheatEntry { Description = "Pointer: " + p.BaseText, AddressExpression = p.Expression, Type = _vm.SelectedType });
    }
}
