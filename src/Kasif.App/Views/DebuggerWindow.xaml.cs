using System.ComponentModel;
using System.Windows;
using System.Windows.Threading;
using Kasif.App.ViewModels;
using Kasif.Core.Debugging;
using Kasif.Core.Disassembly;

namespace Kasif.App.Views;

/// <summary>"Bu adrese ne yazıyor / erişiyor" ve "bu komut çalıştığında" sonuçları.</summary>
public partial class DebuggerWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly HardwareBreakpointDebugger _debugger;
    private readonly DispatcherTimer _timer;

    public DebuggerWindow(MainViewModel vm, ulong address, int size, WatchKind kind)
    {
        InitializeComponent();
        _vm = vm;
        var session = vm.Session ?? throw new InvalidOperationException("Process açık değil.");
        _debugger = new HardwareBreakpointDebugger(session);
        _debugger.Error += msg => Dispatcher.Invoke(() => StatusText.Text = "Hata: " + msg);

        Header.Text = kind switch
        {
            WatchKind.Write => $"{session.Describe(address)} adresine yazan komutlar",
            WatchKind.Access => $"{session.Describe(address)} adresine erişen (okuyan/yazan) komutlar",
            _ => $"{session.Describe(address)} komutu her çalıştığında yazmaçlar",
        };
        Title = kind == WatchKind.Execute ? "Komut izleme" : "Bu adrese ne " + (kind == WatchKind.Write ? "yazıyor?" : "erişiyor?");

        _debugger.Start(address, size, kind);
        StatusText.Text = "Dinleniyor... Oyunda değeri değiştirecek bir şey yapın.";

        _timer = new DispatcherTimer(TimeSpan.FromMilliseconds(300), DispatcherPriority.Background, (_, _) => RefreshHits(), Dispatcher);
        _timer.Start();
    }

    private void RefreshHits()
    {
        var selected = (HitsGrid.SelectedItem as AccessHit)?.InstructionAddress;
        var hits = _debugger.Hits.OrderBy(h => h.InstructionAddress).ToList();
        HitsGrid.ItemsSource = hits;
        if (selected.HasValue) HitsGrid.SelectedItem = hits.FirstOrDefault(h => h.InstructionAddress == selected);
        if (!_debugger.IsRunning) StopButton.IsEnabled = false;
    }

    private void Hits_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (HitsGrid.SelectedItem is AccessHit h) RegistersBox.Text = h.Registers.ToString();
    }

    private void Stop_Click(object sender, RoutedEventArgs e)
    {
        _debugger.Stop();
        StopButton.IsEnabled = false;
        StatusText.Text = "Durduruldu. Hata ayıklayıcı process'ten ayrıldı.";
    }

    private void Show_Click(object sender, RoutedEventArgs e)
    {
        if (HitsGrid.SelectedItem is not AccessHit h || _vm.Session == null) return;
        var w = new MemoryViewerWindow(_vm.Session, _vm) { Owner = Owner };
        w.Show();
        w.GoTo(h.InstructionAddress);
    }

    private void Inject_Click(object sender, RoutedEventArgs e)
    {
        if (HitsGrid.SelectedItem is not AccessHit h || _vm.Session == null) return;
        try
        {
            var script = new Disassembler(_vm.Session).CreateInjectionTemplate(h.InstructionAddress, h.Instruction);
            new AutoAssemblerWindow(_vm, null, script) { Owner = Owner }.Show();
        }
        catch (Exception ex) { Dialogs.Error(this, ex.Message); }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        _timer.Stop();
        _debugger.Dispose();
        base.OnClosing(e);
    }
}
