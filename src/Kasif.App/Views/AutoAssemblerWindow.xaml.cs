using System.Windows;
using Kasif.App.ViewModels;
using Kasif.Core.Assembly;
using Kasif.Core.Table;

namespace Kasif.App.Views;

public partial class AutoAssemblerWindow : Window
{
    private readonly MainViewModel _vm;
    private readonly EntryRow? _entry;
    private readonly AutoAssemblerState _oneShotState = new();

    private const string EmptyTemplate = """
        [ENABLE]
        // Etkinleştirildiğinde çalışır. Örnekler:
        // aobscanmodule(INJECT,oyun.exe,89 83 ?? ?? 00 00)
        // alloc(newmem,$1000,INJECT)

        [DISABLE]
        // Devre dışı bırakıldığında çalışır
        """;

    public AutoAssemblerWindow(MainViewModel vm, EntryRow? entry, string? initialScript = null)
    {
        InitializeComponent();
        _vm = vm;
        _entry = entry;
        DescriptionBox.Text = entry?.Description ?? "Yeni betik";
        ScriptBox.Text = entry?.Entry.Script ?? initialScript ?? EmptyTemplate;
        if (entry != null) Title = $"Auto Assembler - {entry.Description}";
    }

    private void Template_Click(object sender, RoutedEventArgs e)
    {
        if (ScriptBox.Text == EmptyTemplate ||
            MessageBox.Show(this, "Mevcut betik boş şablonla değiştirilsin mi?", "Şablon", MessageBoxButton.YesNo) == MessageBoxResult.Yes)
            ScriptBox.Text = EmptyTemplate;
    }

    private void Check_Click(object sender, RoutedEventArgs e)
    {
        if (_vm.Session == null) return;
        try
        {
            var aa = new AutoAssembler(_vm.Session);
            aa.Execute(ScriptBox.Text, true, new AutoAssemblerState(), syntaxCheckOnly: true);
            StatusText.Text = "[ENABLE] bölümü derlendi, sözdizimi geçerli.";
        }
        catch (Exception ex)
        {
            StatusText.Text = ex.Message;
            Dialogs.Error(this, ex.Message);
        }
    }

    private void Execute_Click(object sender, RoutedEventArgs e)
    {
        if (_vm.Session == null) return;
        try
        {
            new AutoAssembler(_vm.Session).Execute(ScriptBox.Text, true, _oneShotState);
            StatusText.Text = "Betik çalıştırıldı.";
        }
        catch (Exception ex)
        {
            StatusText.Text = ex.Message;
            Dialogs.Error(this, ex.Message);
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (_entry != null)
        {
            if (_entry.Active)
            {
                Dialogs.Info(this, "Etkin bir betik düzenlenemez. Önce tablodan devre dışı bırakın.");
                return;
            }
            _entry.Entry.Script = ScriptBox.Text;
            _entry.Description = DescriptionBox.Text;
            _entry.NotifyAll();
        }
        else
        {
            _vm.AddEntry(new CheatEntry { Description = DescriptionBox.Text, Script = ScriptBox.Text });
        }
        Close();
    }
}
