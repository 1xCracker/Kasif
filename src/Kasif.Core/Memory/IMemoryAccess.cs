namespace Kasif.Core.Memory;

/// Bir bellek bölgesi (VirtualQueryEx sonucu).
public readonly record struct MemoryRegion(ulong BaseAddress, ulong Size, uint Protect, uint State, uint Type)
{
    public ulong End => BaseAddress + Size;
    public bool IsCommitted => State == Native.Win32.MEM_COMMIT;
    public bool IsReadable => IsCommitted && Native.Win32.IsReadable(Protect);
    public bool IsWritable => Native.Win32.IsWritable(Protect);
    public bool IsExecutable => Native.Win32.IsExecutable(Protect);
    public bool IsImage => Type == Native.Win32.MEM_IMAGE;
    public bool IsMapped => Type == Native.Win32.MEM_MAPPED;
}


/// Hedef process belleğine erişim. Kullanıcı modu (WinAPI) veya çekirdek modu (Kaşif sürücüsü)
/// arkasında aynı arabirimle çalışır.

public interface IMemoryAccess : IDisposable
{
    int ProcessId { get; }
    nint Handle { get; }
    bool Is64Bit { get; }
    string ModeName { get; }

    bool Read(ulong address, Span<byte> buffer);
    bool Write(ulong address, ReadOnlySpan<byte> data);
    bool Query(ulong address, out MemoryRegion region);

    ulong Allocate(ulong size, ulong preferredAddress = 0, uint protect = Native.Win32.PAGE_EXECUTE_READWRITE);
    bool Free(ulong address);
    bool Protect(ulong address, ulong size, uint newProtect, out uint oldProtect);
}
