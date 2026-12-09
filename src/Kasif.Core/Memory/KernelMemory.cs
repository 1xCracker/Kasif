using Kasif.Core.Driver;
using static Kasif.Core.Native.Win32;

namespace Kasif.Core.Memory;


/// Okuma/yazmayı Kaşif sürücüsü ile çekirdekten yapar. Bölge sorgulama, ayırma ve koruma değişikliği için
/// sürücünün verdiği tam yetkili handle kullanılır 

public sealed class KernelMemory : IMemoryAccess
{
    private readonly KasifDriver _driver;
    private readonly WinApiMemory? _api;

    public int ProcessId { get; }
    public nint Handle => _api?.Handle ?? 0;
    public bool Is64Bit { get; }
    public string ModeName => "Çekirdek modu (Kaşif sürücüsü)";

    public KernelMemory(KasifDriver driver, int pid)
    {
        if (!driver.IsLoaded) throw new InvalidOperationException("Sürücü yüklü değil.");
        _driver = driver;
        ProcessId = pid;

        var handle = driver.OpenProcess(pid);
        if (handle == 0) handle = OpenProcess(PROCESS_ALL_ACCESS, false, pid);
        if (handle != 0)
        {
            _api = new WinApiMemory(pid, handle, ownsHandle: true);
            Is64Bit = _api.Is64Bit;
        }
        else Is64Bit = true;
    }

    public bool Read(ulong address, Span<byte> buffer) => _driver.ReadMemory(ProcessId, address, buffer);

    public bool Write(ulong address, ReadOnlySpan<byte> data) =>
        _driver.WriteMemory(ProcessId, address, data) || (_api?.Write(address, data) ?? false);

    public bool Query(ulong address, out MemoryRegion region)
    {
        if (_api != null && _api.Query(address, out region)) return true;

        if (_driver.QueryMemory(ProcessId, address, out var length, out var protection) && length > 0)
        {
            var baseAddress = address & ~0xFFFUL;
            region = new MemoryRegion(baseAddress, length, protection,
                protection == PAGE_NOACCESS ? 0x10000u : MEM_COMMIT, MEM_PRIVATE);
            return true;
        }
        region = default;
        return false;
    }

    public ulong Allocate(ulong size, ulong preferredAddress = 0, uint protect = PAGE_EXECUTE_READWRITE) =>
        _api?.Allocate(size, preferredAddress, protect) ?? 0;

    public bool Free(ulong address) => _api?.Free(address) ?? false;

    public bool Protect(ulong address, ulong size, uint newProtect, out uint oldProtect)
    {
        oldProtect = 0;
        return _api?.Protect(address, size, newProtect, out oldProtect) ?? false;
    }

    public void Dispose() => _api?.Dispose();
}
