using System.Windows;
using System.Windows.Input;
using Kasif.App.ViewModels;
using Kasif.Core.Scripting;

namespace Kasif.App.Views;

public partial class LuaWindow : Window
{
    private readonly LuaEngine _engine;

    public LuaWindow(MainViewModel vm)
    {
        InitializeComponent();
        _engine = new LuaEngine(() => vm.Session);
        _engine.Output += s => Dispatcher.Invoke(() => Append(s));
        Code.Text = """
            -- CE ile uyumlu fonksiyonlar: readInteger, writeInteger, readFloat, writeFloat, readBytes,
            -- writeBytes, readString, getAddress, registerSymbol, autoAssemble, AOBScan, allocateMemory ...
            -- Örnek:
            --   local can = getAddress("[[oyun.exe+1234]+10]+8")
            --   writeInteger(can, 999)
            print(string.format("Açık process: %d", getOpenedProcessID()))
            """;
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter && Keyboard.Modifiers == ModifierKeys.Control)
            {
                Run_Click(this, new RoutedEventArgs());
                e.Handled = true;
            }
        };
    }

    private void Append(string s)
    {
        Output.AppendText(s + Environment.NewLine);
        Output.ScrollToEnd();
    }

    private void Run_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var result = _engine.Run(Code.SelectionLength > 0 ? Code.SelectedText : Code.Text);
            if (result.Length > 0) Append("→ " + result);
        }
        catch (Exception ex)
        {
            Append("Hata: " + ex.Message);
        }
    }

    private void Clear_Click(object sender, RoutedEventArgs e) => Output.Clear();
}
