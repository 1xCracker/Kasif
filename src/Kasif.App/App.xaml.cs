using System.Windows;
using System.Windows.Threading;

namespace Kasif.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        Core.Native.Win32.EnableDebugPrivilege();
        DispatcherUnhandledException += OnUnhandled;
    }

    private static void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        MessageBox.Show(e.Exception.Message, "Kaşif - Hata", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }
}
