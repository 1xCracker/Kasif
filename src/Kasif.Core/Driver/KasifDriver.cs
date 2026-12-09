using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using static Kasif.Core.Native.Win32;

namespace Kasif.Core.Driver;


public sealed unsafe class KasifDriver : IDisposable
{
    public const string DefaultServiceName = "KasifDrv";
    public const string DefaultSysFile = "kasifdrv.sys";

    public const uint ExpectedVersion = 2000027;

    // IOPLDispatcher.h: CTL_CODE(FILE_DEVICE_UNKNOWN, fn, METHOD_BUFFERED, FILE_READ_ACCESS|FILE_WRITE_ACCESS)
    private static uint CtlCode(uint function) => (0x22u << 16) | (3u << 14) | (function << 2);
    private static readonly uint IOCTL_READMEMORY = CtlCode(0x0800);
    private static readonly uint IOCTL_WRITEMEMORY = CtlCode(0x0801);
    private static readonly uint IOCTL_OPENPROCESS = CtlCode(0x0802);
    private static readonly uint IOCTL_QUERY_VIRTUAL_MEMORY = CtlCode(0x0803);
    private static readonly uint IOCTL_INITIALIZE = CtlCode(0x080d);
    private static readonly uint IOCTL_GETVERSION = CtlCode(0x0816);
    private static readonly uint IOCTL_OPENTHREAD = CtlCode(0x0818);

    private SafeFileHandle? _device;
    private nint _processEvent, _threadEvent;

    public string ServiceName { get; }
    public bool IsLoaded => _device is { IsInvalid: false, IsClosed: false };
    public uint Version { get; private set; }

    public KasifDriver(string serviceName = DefaultServiceName) => ServiceName = serviceName;


    public void Load(string sysPath)
    {
        if (IsLoaded) return;
        if (!File.Exists(sysPath))
            throw new FileNotFoundException(
                "Sürücü dosyası bulunamadı. DBKKernel projesini WDK ile derleyip çıktıyı bu ada kopyalayın.", sysPath);

        EnableDebugPrivilege(); // Sürücü, SeDebugPrivilege olmayan process'lerin bağlanmasını reddeder

        var scm = OpenSCManagerW(null, null, SC_MANAGER_ALL_ACCESS);
        if (scm == 0) throw new Win32Exception("Servis yöneticisi açılamadı (yönetici yetkisi gerekli).");
        try
        {
            var service = OpenServiceW(scm, ServiceName, SERVICE_ALL_ACCESS);
            if (service == 0)
            {
                service = CreateServiceW(scm, ServiceName, ServiceName, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, sysPath, null, 0, null, null, null);
                if (service == 0) throw new Win32Exception("Sürücü servisi oluşturulamadı.");
            }
            else
            {
                ChangeServiceConfigW(service, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                    sysPath, null, 0, null, null, null, ServiceName);
            }

            try
            {
                var processEventName = ServiceName + "_ProcEvent";
                var threadEventName = ServiceName + "_ThreadEvent";
                using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + ServiceName, true)
                                 ?? throw new InvalidOperationException("Sürücü kayıt anahtarı açılamadı."))
                {
                    key.SetValue("A", @"\Device\" + ServiceName);
                    key.SetValue("B", @"\DosDevices\" + ServiceName);
                    key.SetValue("C", @"\BaseNamedObjects\" + processEventName);
                    key.SetValue("D", @"\BaseNamedObjects\" + threadEventName);
                }

                if (!StartServiceW(service, 0, 0))
                {
                    var err = Marshal.GetLastWin32Error();
                    switch (err)
                    {
                        case 1056: break; // zaten çalışıyor
                        case 577:
                            throw new Win32Exception(err,
                                "Sürücü imzası doğrulanamadı. Test imzalı sürücü için 'bcdedit /set testsigning on' " +
                                "komutunu çalıştırıp yeniden başlatın (Secure Boot kapalı olmalı).");
                        case unchecked((int)0x800B010C):
                            throw new Win32Exception(err,
                                "Sürücü, Windows'un 'Vulnerable Driver Blocklist' listesine takıldı.");
                        default:
                            throw new Win32Exception(err, "Sürücü başlatılamadı.");
                    }
                }

                _device = CreateFileW(@"\\.\" + ServiceName, GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
                if (_device.IsInvalid)
                    throw new Win32Exception("Sürücü cihazı açılamadı. Yeniden başlatıp tekrar deneyin.");

                Version = GetVersion();
                if (Version != ExpectedVersion)
                {
                    Unload();
                    throw new InvalidOperationException(
                        $"Yüklü sürücünün sürümü ({Version}) beklenen sürümle ({ExpectedVersion}) uyuşmuyor.");
                }

                Initialize(processEventName, threadEventName);
            }
            finally
            {
                // CE de başlatma sonrası bu değerleri siler
                try
                {
                    using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + ServiceName, true);
                    foreach (var v in new[] { "A", "B", "C", "D" }) key?.DeleteValue(v, false);
                }
                catch { /* önemsiz */ }
                CloseServiceHandle(service);
            }
        }
        finally { CloseServiceHandle(scm); }
    }

    private void Initialize(string processEventName, string threadEventName)
    {
        _processEvent = CreateEventW(0, false, false, processEventName);
        _threadEvent = CreateEventW(0, false, false, threadEventName);

        // IOPLDispatcher.c IOCTL_CE_INITIALIZE: 11 adet UINT64
        var input = stackalloc ulong[11];
        new Span<ulong>(input, 11).Clear();
        input[9] = (ulong)_processEvent;
        input[10] = (ulong)_threadEvent;
        DeviceIoControl(_device!, IOCTL_INITIALIZE, input, 88, input, 8, out _, 0);
    }

    public uint GetVersion()
    {
        uint v = 0;
        return Ioctl(IOCTL_GETVERSION, &v, 4, &v, 4) ? v : 0;
    }

    /// <summary>
    /// Çekirdekten PROCESS_ALL_ACCESS handle alır. Kullanıcı modu OpenProcess'in engellendiği
    /// (ObRegisterCallbacks ile korunan) process'lerde işe yarar.
    /// </summary>
    public nint OpenProcess(int pid)
    {
        var buf = stackalloc byte[16];
        *(uint*)buf = (uint)pid;
        return Ioctl(IOCTL_OPENPROCESS, buf, 4, buf, 9) ? (nint)(*(ulong*)buf) : 0;
    }

    public nint OpenThread(int tid)
    {
        var buf = stackalloc byte[16];
        *(uint*)buf = (uint)tid;
        return Ioctl(IOCTL_OPENTHREAD, buf, 4, buf, 8) ? (nint)(*(ulong*)buf) : 0;
    }

    /// <summary>Çekirdek modunda okuma. Sürücü sayfa sınırını geçmeyen parçalar bekler (CE'deki gibi 4 KB).</summary>
    public bool ReadMemory(int pid, ulong address, Span<byte> buffer)
    {
        // input: UINT64 processid, UINT64 startaddress, WORD bytestoread. Çıktı aynı tampona yazılır.
        var scratch = stackalloc byte[4096 + 32];
        var done = 0;
        while (done < buffer.Length)
        {
            var current = address + (ulong)done;
            var chunk = (int)Math.Min(4096 - (current & 0xFFF), (ulong)(buffer.Length - done));
            *(ulong*)scratch = (ulong)pid;
            *(ulong*)(scratch + 8) = current;
            *(ushort*)(scratch + 16) = (ushort)chunk;
            if (!Ioctl(IOCTL_READMEMORY, scratch, 18, scratch, Math.Max(chunk, 18)))
                return false;
            new ReadOnlySpan<byte>(scratch, chunk).CopyTo(buffer[done..]);
            done += chunk;
        }
        return true;
    }

    /// <summary>
    /// Çekirdek modunda yazma. Sürücüdeki "struct input" hizalamasız tanımlandığı için (sizeof = 24)
    /// veri 24. bayttan başlar.
    /// </summary>
    public bool WriteMemory(int pid, ulong address, ReadOnlySpan<byte> data)
    {
        const int header = 24, max = 512 - header;
        var scratch = stackalloc byte[512];
        var done = 0;
        while (done < data.Length)
        {
            var chunk = Math.Min(max, data.Length - done);
            new Span<byte>(scratch, 512).Clear();
            *(ulong*)scratch = (ulong)pid;
            *(ulong*)(scratch + 8) = address + (ulong)done;
            *(ushort*)(scratch + 16) = (ushort)chunk;
            data.Slice(done, chunk).CopyTo(new Span<byte>(scratch + header, chunk));
            if (!Ioctl(IOCTL_WRITEMEMORY, scratch, 512, scratch, 512))
                return false;
            done += chunk;
        }
        return true;
    }

    /// <summary>Bölge bilgisi: sürücü yalnızca uzunluk ve koruma döner (CE VirtualQueryExx ile aynı yorum).</summary>
    public bool QueryMemory(int pid, ulong address, out ulong length, out uint protection)
    {
        var buf = stackalloc byte[16];
        *(ulong*)buf = (ulong)pid;
        *(ulong*)(buf + 8) = address;
        if (Ioctl(IOCTL_QUERY_VIRTUAL_MEMORY, buf, 16, buf, 16))
        {
            length = *(ulong*)buf;
            protection = *(uint*)(buf + 8);
            return true;
        }
        length = 0;
        protection = 0;
        return false;
    }

    private bool Ioctl(uint code, void* input, int inSize, void* output, int outSize) =>
        _device != null && DeviceIoControl(_device, code, input, inSize, output, outSize, out _, 0);

    /// <summary>Servisi durdurur ve kaydını siler.</summary>
    public void Unload()
    {
        _device?.Dispose();
        _device = null;
        var scm = OpenSCManagerW(null, null, SC_MANAGER_ALL_ACCESS);
        if (scm == 0) return;
        var service = OpenServiceW(scm, ServiceName, SERVICE_ALL_ACCESS);
        if (service != 0)
        {
            ControlService(service, SERVICE_CONTROL_STOP, out _);
            DeleteService(service);
            CloseServiceHandle(service);
        }
        CloseServiceHandle(scm);
    }

    public void Dispose()
    {
        _device?.Dispose();
        _device = null;
        if (_processEvent != 0) CloseHandle(_processEvent);
        if (_threadEvent != 0) CloseHandle(_threadEvent);
        _processEvent = _threadEvent = 0;
    }
}
