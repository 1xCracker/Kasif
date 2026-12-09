using System.ComponentModel;
using static Kasif.Core.Native.Win32;

namespace Kasif.Core.Memory;

/// Kullanıcı modunda, standart Windows API ile bellek erişimi.
public sealed unsafe class WinApiMemory : IMemoryAccess
{
    private readonly bool _ownsHandle;

    public int ProcessId { get; }
    public nint Handle { get; private set; }
    public bool Is64Bit { get; }
    public string ModeName => "Kullanıcı modu (WinAPI)";

    public WinApiMemory(int pid)
    {
        ProcessId = pid;
        Handle = OpenProcess(PROCESS_ALL_ACCESS, false, pid);
        if (Handle == 0)
            throw new Win32Exception($"Process açılamadı (PID {pid}). Yönetici olarak çalıştırdığınızdan emin olun.");
        _ownsHandle = true;
        Is64Bit = DetectIs64(Handle);
    }

    ///Başka bir yerden (ör. sürücüden) alınmış bir handle ile çalışır.
    public WinApiMemory(int pid, nint handle, bool ownsHandle)
    {
        ProcessId = pid;
        Handle = handle;
        _ownsHandle = ownsHandle;
        Is64Bit = DetectIs64(handle);
    }

    internal static bool DetectIs64(nint handle) =>
        Environment.Is64BitOperatingSystem && IsWow64Process(handle, out var wow64) && !wow64;

    public bool Read(ulong address, Span<byte> buffer)
    {
        fixed (byte* p = buffer)
            return ReadProcessMemory(Handle, (nint)address, p, buffer.Length, out var read) && read == buffer.Length;
    }

    public bool Write(ulong address, ReadOnlySpan<byte> data)
    {
        fixed (byte* p = data)
        {
            if (WriteProcessMemory(Handle, (nint)address, p, data.Length, out var written) && written == data.Length)
                return true;

            // Salt okunur sayfa ise korumayı geçici olarak kaldırıp tekrar dene 
            if (!VirtualProtectEx(Handle, (nint)address, data.Length, PAGE_EXECUTE_READWRITE, out var old))
                return false;
            var ok = WriteProcessMemory(Handle, (nint)address, p, data.Length, out written) && written == data.Length;
            VirtualProtectEx(Handle, (nint)address, data.Length, old, out _);
            if (ok && IsExecutable(old)) FlushInstructionCache(Handle, (nint)address, data.Length);
            return ok;
        }
    }

    public bool Query(ulong address, out MemoryRegion region)
    {
        if (VirtualQueryEx(Handle, (nint)address, out var mbi, sizeof(MEMORY_BASIC_INFORMATION)) == 0)
        {
            region = default;
            return false;
        }
        region = new MemoryRegion((ulong)mbi.BaseAddress, (ulong)mbi.RegionSize, mbi.Protect, mbi.State, mbi.Type);
        return true;
    }

    public ulong Allocate(ulong size, ulong preferredAddress = 0, uint protect = PAGE_EXECUTE_READWRITE) =>
        (ulong)VirtualAllocEx(Handle, (nint)preferredAddress, (nint)size, MEM_COMMIT | MEM_RESERVE, protect);

    public bool Free(ulong address) => VirtualFreeEx(Handle, (nint)address, 0, MEM_RELEASE);

    public bool Protect(ulong address, ulong size, uint newProtect, out uint oldProtect) =>
        VirtualProtectEx(Handle, (nint)address, (nint)size, newProtect, out oldProtect);

    public void Dispose()
    {
        if (_ownsHandle && Handle != 0) CloseHandle(Handle);
        Handle = 0;
    }
}
