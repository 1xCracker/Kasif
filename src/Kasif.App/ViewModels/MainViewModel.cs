using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Kasif.Core.Assembly;
using Kasif.Core.Driver;
using Kasif.Core.Memory;
using Kasif.Core.Processes;
using Kasif.Core.Scanning;
using Kasif.Core.Table;
using ValueType = Kasif.Core.Scanning.ValueType;

namespace Kasif.App.ViewModels;

public sealed partial class MainViewModel : ObservableObject, IDisposable
{
    /// <summary>Listede gösterilecek en fazla sonuç (CE de çok sonuçta yalnızca sayıyı gösterir).</summary>
    private const int MaxDisplayedResults = 2000;

    private readonly DispatcherTimer _refreshTimer;
    private readonly Freezer _freezer;
    private CancellationTokenSource? _scanCts;
    private ScanResults? _results;

    public MainViewModel()
    {
        _freezer = new Freezer(() => Entries.Select(e => e.Entry), () => Session);
        _refreshTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(400), DispatcherPriority.Background, (_, _) => RefreshValues(), Dispatcher.CurrentDispatcher);
        _refreshTimer.Start();
        UpdateCompareOptions();
    }

    // ------------------------------------------------------------------ Durum

    [ObservableProperty, NotifyPropertyChangedFor(nameof(ProcessTitle), nameof(HasSession))]
    private ProcessSession? _session;

    public KasifDriver? Driver { get; private set; }
    public bool KernelMode => Driver?.IsLoaded == true;

    public bool HasSession => Session != null;

    public string ProcessTitle => Session == null
        ? "Process seçilmedi"
        : $"{Session.Process.Name}  (PID {Session.Process.Id}, {(Session.Memory.Is64Bit ? "64" : "32")} bit) · {Session.Memory.ModeName}";

    public ObservableCollection<ResultRow> Results { get; } = [];
    public ObservableCollection<EntryRow> Entries { get; } = [];

    [ObservableProperty] private string _status = "Hazır. Başlamak için bir process seçin.";
    [ObservableProperty] private string _resultCountText = "Sonuç: 0";
    [ObservableProperty] private double _progress;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanFirstScan), nameof(CanNextScan), nameof(FirstScanText))]
    private bool _isScanning;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanNextScan), nameof(FirstScanText), nameof(IsTypeEditable))]
    private bool _hasResults;

    public bool CanFirstScan => !IsScanning;
    public bool CanNextScan => !IsScanning && HasResults;
    public bool IsTypeEditable => !HasResults;
    public string FirstScanText => HasResults ? "Yeni tarama" : "İlk tarama";

    // ------------------------------------------------------------------ Tarama ayarları

    public IReadOnlyList<ValueType> ValueTypeList { get; } = ValueTypes.All;
    public ObservableCollection<ScanCompare> CompareOptions { get; } = [];

    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsNumericType))]
    private ValueType _selectedType = ValueType.Int32;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(NeedsValue), nameof(NeedsSecondValue))]
    private ScanCompare _selectedCompare = ScanCompare.Exact;

    [ObservableProperty] private string _scanValue = "";
    [ObservableProperty] private string _scanValue2 = "";
    [ObservableProperty] private bool _hex;
    [ObservableProperty] private bool _writableOnly = true;
    [ObservableProperty] private bool _fastScan = true;
    [ObservableProperty] private bool _includeMapped;

    public bool IsNumericType => SelectedType.IsNumeric();
    public bool NeedsValue => SelectedCompare.NeedsValue();
    public bool NeedsSecondValue => SelectedCompare == ScanCompare.Between;

    partial void OnSelectedTypeChanged(ValueType value) => UpdateCompareOptions();

    private void UpdateCompareOptions()
    {
        var keep = SelectedCompare;
        IEnumerable<ScanCompare> list;
        if (!SelectedType.IsNumeric())
            list = HasResults ? [ScanCompare.Exact, ScanCompare.Changed, ScanCompare.Unchanged] : [ScanCompare.Exact];
        else if (!HasResults)
            list = [ScanCompare.Exact, ScanCompare.Bigger, ScanCompare.Smaller, ScanCompare.Between, ScanCompare.Unknown];
        else
            list = Enum.GetValues<ScanCompare>().Where(c => c != ScanCompare.Unknown);
        if (CompareOptions.SequenceEqual(list)) return;
        CompareOptions.Clear();
        foreach (var c in list) CompareOptions.Add(c);
        // Liste temizlenince ComboBox seçimi kaybeder; değer aynı kalsa bile bildirimi zorla
#pragma warning disable MVVMTK0034 // seçim aynı değerle yeniden bildirilmeli, bu yüzden alan doğrudan atanıyor
        _selectedCompare = CompareOptions.Contains(keep) ? keep : ScanCompare.Exact;
#pragma warning restore MVVMTK0034
        OnPropertyChanged(nameof(SelectedCompare));
        OnPropertyChanged(nameof(NeedsValue));
        OnPropertyChanged(nameof(NeedsSecondValue));
    }

    // ------------------------------------------------------------------ Process

    public void OpenProcess(ProcessInfo info)
    {
        CloseSession();
        IMemoryAccess memory = KernelMode ? new KernelMemory(Driver!, info.Id) : new WinApiMemory(info.Id);
        Session = new ProcessSession(info, memory);
        Status = $"{info.Name} açıldı. {Session.Modules.Count} modül yüklü.";
        foreach (var e in Entries) e.ScriptState.Allocs.Clear();
    }

    private void CloseSession()
    {
        CancelScan();
        ClearResults();
        Session?.Dispose();
        Session = null;
    }

    public void LoadDriver(string sysPath)
    {
        Driver ??= new KasifDriver();
        Driver.Load(sysPath);
        OnPropertyChanged(nameof(KernelMode));
        if (Session != null) OpenProcess(Session.Process); // çekirdek modunda yeniden aç
        Status = $"Kaşif sürücüsü yüklendi (sürüm {Driver.Version}). Okuma/yazma artık çekirdekten yapılıyor.";
    }

    public void UnloadDriver()
    {
        Driver?.Unload();
        Driver?.Dispose();
        Driver = null;
        OnPropertyChanged(nameof(KernelMode));
        if (Session != null) OpenProcess(Session.Process);
        Status = "Sürücü kaldırıldı, kullanıcı moduna dönüldü.";
    }

    // ------------------------------------------------------------------ Tarama komutları

    [RelayCommand]
    private async Task FirstScanAsync()
    {
        if (HasResults)
        {
            ClearResults();
            return;
        }
        if (!EnsureSession()) return;
        await RunScan(isFirst: true);
    }

    [RelayCommand]
    private async Task NextScanAsync()
    {
        if (!EnsureSession() || _results == null) return;
        await RunScan(isFirst: false);
    }

    [RelayCommand]
    private void CancelScan() => _scanCts?.Cancel();

    private async Task RunScan(bool isFirst)
    {
        var options = new ScanOptions
        {
            Type = SelectedType,
            Compare = SelectedCompare,
            Value1 = ScanValue,
            Value2 = NeedsSecondValue ? ScanValue2 : null,
            Hex = Hex,
            WritableOnly = WritableOnly,
            FastScan = FastScan,
            IncludeMapped = IncludeMapped,
        };
        if (options.Compare.NeedsValue() && string.IsNullOrWhiteSpace(options.Value1))
        {
            Status = "Aranacak değeri girin.";
            return;
        }

        var scanner = new MemoryScanner(Session!.Memory);
        _scanCts = new CancellationTokenSource();
        IsScanning = true;
        Progress = 0;
        Status = isFirst ? "Taranıyor..." : "Sonraki tarama yapılıyor...";
        var progress = new Progress<double>(p => Progress = p * 100);
        try
        {
            _results = isFirst
                ? await scanner.FirstScanAsync(options, progress, _scanCts.Token)
                : await scanner.NextScanAsync(_results!, options, progress, _scanCts.Token);
            HasResults = true;
            UpdateCompareOptions();
            ShowResults();
            Status = $"Tarama bitti: {_results.Count:N0} sonuç, {_results.Elapsed.TotalSeconds:0.00} sn.";
        }
        catch (OperationCanceledException)
        {
            Status = "Tarama iptal edildi.";
        }
        catch (Exception ex)
        {
            Status = "Tarama hatası: " + ex.Message;
        }
        finally
        {
            IsScanning = false;
            Progress = 0;
        }
    }

    private void ShowResults()
    {
        Results.Clear();
        if (_results == null || Session == null) return;
        ResultCountText = $"Sonuç: {_results.Count:N0}";
        if (_results.IsSnapshot)
        {
            ResultCountText += "  (bilinmeyen değer: listelemek için sonraki taramayı yapın)";
            return;
        }
        var n = (int)Math.Min(_results.Count, MaxDisplayedResults);
        for (var i = 0; i < n; i++)
        {
            var a = _results.GetAddress(i);
            Results.Add(new ResultRow(a, Session.Describe(a), ValueTypes.Format(_results.Type, _results.GetPreviousValue(i), Hex)));
        }
        if (_results.Count > n) ResultCountText += $"  (ilk {n:N0} gösteriliyor)";
    }

    private void ClearResults()
    {
        _results = null;
        Results.Clear();
        HasResults = false;
        ResultCountText = "Sonuç: 0";
        UpdateCompareOptions();
    }

    private bool EnsureSession()
    {
        if (Session != null) return true;
        Status = "Önce bir process seçin.";
        return false;
    }

    // ------------------------------------------------------------------ Adres tablosu

    public EntryRow AddEntry(CheatEntry entry)
    {
        var row = new EntryRow(entry) { Toggle = ToggleEntry };
        Entries.Add(row);
        row.Refresh(Session);
        return row;
    }

    public void AddResultsToTable(IEnumerable<ResultRow> rows)
    {
        var type = _results?.Type ?? SelectedType;
        foreach (var r in rows)
        {
            AddEntry(new CheatEntry
            {
                Description = "Açıklama yok",
                AddressExpression = r.AddressText.Contains('+') ? $"\"{r.AddressText.Split('+')[0]}\"+{r.AddressText.Split('+')[1]}" : r.Address.ToString("X"),
                Type = type,
                StringLength = Math.Max(1, _results?.ValueSize ?? 32) / (type == ValueType.UnicodeString ? 2 : 1),
                ShowAsHex = Hex,
            });
        }
    }

    private bool ToggleEntry(EntryRow row, bool active)
    {
        if (Session == null)
        {
            Status = "Önce bir process seçin.";
            return false;
        }
        if (row.IsScript)
        {
            try
            {
                new AutoAssembler(Session).Execute(row.Entry.Script!, active, row.ScriptState);
                Status = $"'{row.Description}' {(active ? "etkinleştirildi" : "devre dışı bırakıldı")}.";
                return true;
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "Auto Assembler hatası", MessageBoxButton.OK, MessageBoxImage.Error);
                return false;
            }
        }
        row.Entry.FrozenValue = active ? row.Entry.ReadValue(Session) : null;
        return !active || row.Entry.FrozenValue != "??";
    }

    public void SetEntryValue(EntryRow row, string value)
    {
        if (Session == null) return;
        if (!row.Entry.WriteValue(Session, value))
            Status = "Değer yazılamadı.";
        if (row.Active) row.Entry.FrozenValue = value;
        row.Refresh(Session);
    }

    public void SetResultValue(IEnumerable<ResultRow> rows, string value)
    {
        if (Session == null || _results == null) return;
        var bytes = ValueTypes.ToBytes(_results.Type, value, Hex);
        foreach (var r in rows) Session.Memory.Write(r.Address, bytes);
    }

    public void SaveTable(string path)
    {
        new CheatTableFile { ProcessName = Session?.Process.Name, Entries = Entries.Select(e => e.Entry).ToList() }.Save(path);
        Status = $"Tablo kaydedildi: {Path.GetFileName(path)}";
    }

    public void LoadTable(string path)
    {
        var file = CheatTableFile.Load(path);
        Entries.Clear();
        foreach (var e in file.Entries)
        {
            e.Frozen = false; // betikler/dondurmalar otomatik başlamasın
            AddEntry(e);
        }
        Status = $"Tablo yüklendi: {file.Entries.Count} kayıt" + (file.ProcessName != null ? $" (process: {file.ProcessName})" : "");
    }

    // ------------------------------------------------------------------ Yenileme

    private void RefreshValues()
    {
        var session = Session;
        if (session == null) return;
        if (_results != null && !IsScanning)
        {
            Span<byte> buf = stackalloc byte[Math.Min(_results.ValueSize, 256)];
            foreach (var r in Results)
            {
                var text = session.Memory.Read(r.Address, buf) ? ValueTypes.Format(_results.Type, buf, Hex) : "??";
                r.Value = text;
                r.Changed = text != r.Previous;
            }
        }
        foreach (var e in Entries) e.Refresh(session);
    }

    public void Dispose()
    {
        _refreshTimer.Stop();
        _freezer.Dispose();
        foreach (var e in Entries.Where(e => e.IsScript && e.Active && Session != null))
        {
            try { new AutoAssembler(Session!).Execute(e.Entry.Script!, false, e.ScriptState); } catch { }
        }
        Session?.Dispose();
        Driver?.Dispose();
    }
}
