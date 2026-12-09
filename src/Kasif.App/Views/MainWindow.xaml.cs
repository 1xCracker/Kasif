using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Kasif.App.ViewModels;
using Kasif.Core.Debugging;
using Kasif.Core.Driver;
using Kasif.Core.Table;
using Microsoft.Win32;

namespace Kasif.App.Views;

public partial class MainWindow : Window
{
    private MainViewModel Vm => (MainViewModel)DataContext;

    public MainWindow()
    {
        InitializeComponent();
        InputBindings.Add(new KeyBinding(new RelayAction(() => OpenProcess_Click(this, new RoutedEventArgs())), Key.O, ModifierKeys.Control));
        InputBindings.Add(new KeyBinding(new RelayAction(() => SaveTable_Click(this, new RoutedEventArgs())), Key.S, ModifierKeys.Control));
        InputBindings.Add(new KeyBinding(new RelayAction(() => MemoryViewer_Click(this, new RoutedEventArgs())), Key.M, ModifierKeys.Control));
        InputBindings.Add(new KeyBinding(new RelayAction(() => Lua_Click(this, new RoutedEventArgs())), Key.L, ModifierKeys.Control));
        Loaded += (_, _) => OpenFromCommandLine();
    }

    /// <summary>"Kasif.exe --pid 1234" ile açılışta doğrudan bir process'e bağlanır.</summary>
    private void OpenFromCommandLine()
    {
        var args = Environment.GetCommandLineArgs();
        var i = Array.IndexOf(args, "--pid");
        if (i < 0 || i + 1 >= args.Length || !int.TryParse(args[i + 1], out var pid)) return;
        var info = Core.Processes.ProcessService.GetProcesses().FirstOrDefault(p => p.Id == pid);
        if (info == null) return;
        try { Vm.OpenProcess(info); }
        catch (Exception ex) { Dialogs.Error(this, ex.Message); }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        Vm.Dispose();
        base.OnClosing(e);
    }

    private bool RequireSession()
    {
        if (Vm.Session != null) return true;
        Dialogs.Info(this, "Önce bir process seçin.");
        return false;
    }

    // ------------------------------------------------------------------ Dosya

    private void OpenProcess_Click(object sender, RoutedEventArgs e)
    {
        var picker = new ProcessPickerWindow { Owner = this };
        if (picker.ShowDialog() != true || picker.Selected == null) return;
        try { Vm.OpenProcess(picker.Selected); }
        catch (Exception ex) { Dialogs.Error(this, ex.Message); }
    }

    private void SaveTable_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog { Filter = "Kaşif tablosu (*.kasif)|*.kasif", FileName = Vm.Session?.Process.Name.Replace(".exe", "") ?? "tablo" };
        if (dlg.ShowDialog(this) == true) Vm.SaveTable(dlg.FileName);
    }

    private void LoadTable_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "Kaşif tablosu (*.kasif)|*.kasif|Tüm dosyalar|*.*" };
        if (dlg.ShowDialog(this) != true) return;
        try { Vm.LoadTable(dlg.FileName); }
        catch (Exception ex) { Dialogs.Error(this, "Tablo açılamadı: " + ex.Message); }
    }

    private void Exit_Click(object sender, RoutedEventArgs e) => Close();

    private void About_Click(object sender, RoutedEventArgs e) => Dialogs.Info(this,
        "Kaşif - bellek inceleme ve düzenleme aracı\n\n" +
        ".NET + WPF ile yazıldı. Çekirdek sürücüsü Cheat Engine'in açık kaynak DBKKernel projesinden derlenir.\n\n" +
        "Yalnızca tek oyunculu oyunlarda ve kendi programlarınızda kullanın.");

    // ------------------------------------------------------------------ Araçlar

    private void MemoryViewer_Click(object sender, RoutedEventArgs e) => ShowMemoryViewer(null);

    private void ShowMemoryViewer(ulong? address)
    {
        if (!RequireSession()) return;
        var w = new MemoryViewerWindow(Vm.Session!, Vm) { Owner = this };
        w.Show();
        if (address.HasValue) w.GoTo(address.Value);
    }

    private void AutoAssembler_Click(object sender, RoutedEventArgs e)
    {
        if (!RequireSession()) return;
        new AutoAssemblerWindow(Vm, null) { Owner = this }.Show();
    }

    private void Lua_Click(object sender, RoutedEventArgs e) => new LuaWindow(Vm) { Owner = this }.Show();

    private void PointerScan_Click(object sender, RoutedEventArgs e) => ShowPointerScan(null);

    private void ShowPointerScan(ulong? address)
    {
        if (!RequireSession()) return;
        new PointerScanWindow(Vm, address) { Owner = this }.Show();
    }

    private void ShowDebugger(ulong address, int size, WatchKind kind)
    {
        if (!RequireSession()) return;
        try
        {
            new DebuggerWindow(Vm, address, size, kind) { Owner = this }.Show();
        }
        catch (Exception ex) { Dialogs.Error(this, ex.Message); }
    }

    // ------------------------------------------------------------------ Çekirdek

    private void LoadDriver_Click(object sender, RoutedEventArgs e)
    {
        var defaultPath = Path.Combine(AppContext.BaseDirectory, KasifDriver.DefaultSysFile);
        var path = defaultPath;
        if (!File.Exists(defaultPath))
        {
            var dlg = new OpenFileDialog { Filter = "Sürücü (*.sys)|*.sys", Title = "kasifdrv.sys dosyasını seçin" };
            if (dlg.ShowDialog(this) != true) return;
            path = dlg.FileName;
        }
        var answer = MessageBox.Show(this,
            "Çekirdek sürücüsü yüklenecek. Sürücü hataları mavi ekrana yol açabilir; önce bir sanal makinede denemeniz önerilir.\n\n" +
            "Test imzalı bir sürücü için Windows'ta 'test signing' açık olmalıdır.\n\nDevam edilsin mi?",
            "Kaşif sürücüsü", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.Yes) return;
        try { Vm.LoadDriver(path); }
        catch (Exception ex) { Dialogs.Error(this, ex.Message); }
    }

    private void UnloadDriver_Click(object sender, RoutedEventArgs e)
    {
        try { Vm.UnloadDriver(); }
        catch (Exception ex) { Dialogs.Error(this, ex.Message); }
    }

    // ------------------------------------------------------------------ Tarama sonuçları

    private IEnumerable<ResultRow> SelectedResults => ResultsGrid.SelectedItems.Cast<ResultRow>().ToList();
    private ResultRow? SelectedResult => ResultsGrid.SelectedItem as ResultRow;

    private void ScanValue_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        if (sender is TextBox tb) tb.GetBindingExpression(TextBox.TextProperty)?.UpdateSource();
        if (Vm.HasResults) Vm.NextScanCommand.Execute(null);
        else Vm.FirstScanCommand.Execute(null);
    }

    private void ResultsGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (SelectedResult != null) Vm.AddResultsToTable([SelectedResult]);
    }

    private void AddSelectedResults_Click(object sender, RoutedEventArgs e) => Vm.AddResultsToTable(SelectedResults);

    private void ChangeResultValue_Click(object sender, RoutedEventArgs e)
    {
        var rows = SelectedResults.ToList();
        if (rows.Count == 0) return;
        var v = Dialogs.Prompt(this, "Değeri değiştir", $"{rows.Count} adres için yeni değer:", rows[0].Value);
        if (v == null) return;
        try { Vm.SetResultValue(rows, v); }
        catch (Exception ex) { Dialogs.Error(this, ex.Message); }
    }

    private void ResultWhatWrites_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedResult is { } r) ShowDebugger(r.Address, WatchSize(Vm.SelectedType), WatchKind.Write);
    }

    private void ResultWhatAccesses_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedResult is { } r) ShowDebugger(r.Address, WatchSize(Vm.SelectedType), WatchKind.Access);
    }

    private void ResultPointerScan_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedResult is { } r) ShowPointerScan(r.Address);
    }

    private void ResultMemoryView_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedResult is { } r) ShowMemoryViewer(r.Address);
    }

    private static int WatchSize(Core.Scanning.ValueType t) => t switch
    {
        Core.Scanning.ValueType.Byte => 1,
        Core.Scanning.ValueType.Int16 => 2,
        Core.Scanning.ValueType.Int64 or Core.Scanning.ValueType.Double => 8,
        _ => 4,
    };

    // ------------------------------------------------------------------ Adres tablosu

    private EntryRow? SelectedEntry => EntriesGrid.SelectedItem as EntryRow;

    private void AddAddress_Click(object sender, RoutedEventArgs e)
    {
        var r = Dialogs.EditAddress(this, "Adres ekle", "Açıklama yok", "", Vm.SelectedType, 32);
        if (r == null) return;
        Vm.AddEntry(new CheatEntry { Description = r.Value.Description, AddressExpression = r.Value.Address, Type = r.Value.Type, StringLength = r.Value.Length });
    }

    private void AddScript_Click(object sender, RoutedEventArgs e)
    {
        if (!RequireSession()) return;
        new AutoAssemblerWindow(Vm, null) { Owner = this }.Show();
    }

    private void EntriesGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (SelectedEntry is not { } row) return;
        var header = EntriesGrid.CurrentColumn?.Header as string;
        switch (header)
        {
            case "Açıklama": EntryChangeDescription_Click(sender, e); break;
            case "Adres" or "Tür": EntryEdit_Click(sender, e); break;
            case "Değer" when !row.IsScript: EntryChangeValue_Click(sender, e); break;
            default:
                if (row.IsScript) EntryEditScript_Click(sender, e);
                break;
        }
    }

    private void EntriesGrid_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Delete) EntryDelete_Click(sender, e);
        else if (e.Key == Key.Space && SelectedEntry is { } row) { row.Active = !row.Active; e.Handled = true; }
    }

    private void EntryChangeValue_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedEntry is not { IsScript: false } row) return;
        var v = Dialogs.Prompt(this, "Değeri değiştir", $"'{row.Description}' için yeni değer:", row.Value);
        if (v == null) return;
        try { Vm.SetEntryValue(row, v); }
        catch (Exception ex) { Dialogs.Error(this, ex.Message); }
    }

    private void EntryChangeDescription_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedEntry is not { } row) return;
        var v = Dialogs.Prompt(this, "Açıklama", "Yeni açıklama:", row.Description);
        if (v != null) row.Description = v;
    }

    private void EntryEdit_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedEntry is not { IsScript: false } row) return;
        var r = Dialogs.EditAddress(this, "Adresi düzenle", row.Description, row.Entry.AddressExpression, row.Type, row.Entry.StringLength);
        if (r == null) return;
        row.Description = r.Value.Description;
        row.AddressExpression = r.Value.Address;
        row.Entry.StringLength = r.Value.Length;
        row.Type = r.Value.Type;
        row.Refresh(Vm.Session);
    }

    private void EntryEditScript_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedEntry is not { IsScript: true } row || !RequireSession()) return;
        new AutoAssemblerWindow(Vm, row) { Owner = this }.Show();
    }

    private bool TryEntryAddress(out ulong address)
    {
        address = 0;
        if (SelectedEntry is not { IsScript: false } row || !RequireSession()) return false;
        if (Vm.Session!.TryResolve(row.Entry.AddressExpression, out address)) return true;
        Dialogs.Error(this, "Adres çözülemedi: " + row.Entry.AddressExpression);
        return false;
    }

    private void EntryWhatWrites_Click(object sender, RoutedEventArgs e)
    {
        if (TryEntryAddress(out var a)) ShowDebugger(a, WatchSize(SelectedEntry!.Type), WatchKind.Write);
    }

    private void EntryWhatAccesses_Click(object sender, RoutedEventArgs e)
    {
        if (TryEntryAddress(out var a)) ShowDebugger(a, WatchSize(SelectedEntry!.Type), WatchKind.Access);
    }

    private void EntryPointerScan_Click(object sender, RoutedEventArgs e)
    {
        if (TryEntryAddress(out var a)) ShowPointerScan(a);
    }

    private void EntryMemoryView_Click(object sender, RoutedEventArgs e)
    {
        if (TryEntryAddress(out var a)) ShowMemoryViewer(a);
    }

    private void EntryDelete_Click(object sender, RoutedEventArgs e)
    {
        foreach (var row in EntriesGrid.SelectedItems.Cast<EntryRow>().ToList())
        {
            if (row.IsScript && row.Active) row.Active = false; // betiği önce geri al
            Vm.Entries.Remove(row);
        }
    }
}

/// <summary>KeyBinding için basit ICommand.</summary>
public sealed class RelayAction(Action action) : ICommand
{
    public event EventHandler? CanExecuteChanged { add { } remove { } }
    public bool CanExecute(object? parameter) => true;
    public void Execute(object? parameter) => action();
}
