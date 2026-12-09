using System.Text;
using System.Windows;
using System.Windows.Input;
using Iced.Intel;
using Kasif.App.ViewModels;
using Kasif.Core.Debugging;
using Kasif.Core.Disassembly;
using Kasif.Core.Processes;

namespace Kasif.App.Views;

public partial class MemoryViewerWindow : Window
{
    private const int Lines = 60;
    private readonly ProcessSession _session;
    private readonly MainViewModel _vm;
    private readonly Disassembler _disassembler;
    private readonly Stack<ulong> _history = new();
    private ulong _address;
    private ulong _hexAddress;
    private bool _initialized;

    public MemoryViewerWindow(ProcessSession session, MainViewModel vm)
    {
        InitializeComponent();
        _session = session;
        _vm = vm;
        _disassembler = new Disassembler(session);
        Loaded += (_, _) =>
        {
            if (!_initialized) GoTo((session.MainModule?.BaseAddress ?? 0) + 0x1000, remember: false);
        };
    }

    public void GoTo(ulong address, bool remember = true)
    {
        _initialized = true;
        if (remember && _address != 0) _history.Push(_address);
        _address = address;
        _hexAddress = address & ~0xFUL;
        AddressBox.Text = address.ToString("X");
        Render();
    }

    private void Render()
    {
        DisasmGrid.ItemsSource = _disassembler.Disassemble(_address, Lines);
        RenderHex();
        Title = $"Bellek görüntüleyici - {_session.Describe(_address)}";
    }

    private void RenderHex()
    {
        var sb = new StringBuilder();
        var buf = new byte[16];
        for (var row = 0; row < 24; row++)
        {
            var a = _hexAddress + (ulong)(row * 16);
            sb.Append(a.ToString("X12")).Append("  ");
            if (_session.Memory.Read(a, buf))
            {
                foreach (var b in buf) sb.Append(b.ToString("X2")).Append(' ');
                sb.Append(' ');
                foreach (var b in buf) sb.Append(b is >= 32 and < 127 ? (char)b : '.');
            }
            else sb.Append(string.Join(' ', Enumerable.Repeat("??", 16)));
            sb.AppendLine();
        }
        HexBox.Text = sb.ToString();
    }

    private DisassembledLine? Selected => DisasmGrid.SelectedItem as DisassembledLine;

    private void Go_Click(object sender, RoutedEventArgs e)
    {
        if (_session.TryResolve(AddressBox.Text, out var a)) GoTo(a);
        else Dialogs.Error(this, "Adres çözülemedi.");
    }

    private void Back_Click(object sender, RoutedEventArgs e)
    {
        if (_history.Count > 0) GoTo(_history.Pop(), remember: false);
    }

    private void Refresh_Click(object sender, RoutedEventArgs e) => Render();

    private void Disasm_MouseWheel(object sender, MouseWheelEventArgs e)
    {
        if (DisasmGrid.ItemsSource is not List<DisassembledLine> lines) return;
        if (e.Delta < 0 && lines.Count > 3) _address = lines[3].Address;
        else if (e.Delta > 0)
            for (var i = 0; i < 3; i++) _address = _disassembler.FindPreviousInstruction(_address);
        DisasmGrid.ItemsSource = _disassembler.Disassemble(_address, Lines);
        e.Handled = true;
    }

    private void Hex_MouseWheel(object sender, MouseWheelEventArgs e)
    {
        _hexAddress = e.Delta < 0 ? _hexAddress + 0x30 : _hexAddress - 0x30;
        RenderHex();
        e.Handled = true;
    }

    private void Disasm_DoubleClick(object sender, MouseButtonEventArgs e) => Follow_Click(sender, e);

    private void Follow_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } l) return;
        var i = l.Instruction;
        if (i.FlowControl is FlowControl.UnconditionalBranch or FlowControl.ConditionalBranch or FlowControl.Call
            && i.Op0Kind is OpKind.NearBranch16 or OpKind.NearBranch32 or OpKind.NearBranch64)
        {
            GoTo(i.NearBranchTarget);
        }
        else if (i.IsIPRelativeMemoryOperand)
        {
            _hexAddress = i.IPRelativeMemoryAddress & ~0xFUL;
            RenderHex();
        }
    }

    private void Inject_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } l) return;
        try
        {
            var script = _disassembler.CreateInjectionTemplate(l.Address);
            new AutoAssemblerWindow(_vm, null, script) { Owner = Owner }.Show();
        }
        catch (Exception ex) { Dialogs.Error(this, ex.Message); }
    }

    private void Execute_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } l) return;
        try { new DebuggerWindow(_vm, l.Address, 1, WatchKind.Execute) { Owner = Owner }.Show(); }
        catch (Exception ex) { Dialogs.Error(this, ex.Message); }
    }

    private void Nop_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } l) return;
        var ok = MessageBox.Show(this,
            $"'{l.Text}' komutu {l.Length} adet NOP ile değiştirilsin mi?\n\nGeri almak için orijinal baytlar:\n{l.Bytes}",
            "NOP", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (ok != MessageBoxResult.Yes) return;
        _session.Memory.Write(l.Address, Enumerable.Repeat((byte)0x90, l.Length).ToArray());
        Render();
    }

    private void CopyAddress_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is { } l) Clipboard.SetText(l.AddressText);
    }
}
