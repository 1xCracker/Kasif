using System.Runtime.InteropServices;
using System.Text;
using Kasif.Core.Native;

namespace Kasif.Core.Memory;

public static class MemoryExtensions
{
    public static T? ReadValue<T>(this IMemoryAccess mem, ulong address) where T : unmanaged
    {
        Span<byte> buf = stackalloc byte[Marshal.SizeOf<T>()];
        return mem.Read(address, buf) ? MemoryMarshal.Read<T>(buf) : null;
    }

    public static bool WriteValue<T>(this IMemoryAccess mem, ulong address, T value) where T : unmanaged
    {
        Span<byte> buf = stackalloc byte[Marshal.SizeOf<T>()];
        MemoryMarshal.Write(buf, in value);
        return mem.Write(address, buf);
    }

    public static byte[]? ReadBytes(this IMemoryAccess mem, ulong address, int count)
    {
        var buf = new byte[count];
        return mem.Read(address, buf) ? buf : null;
    }

    /// Hedef process'in pointer boyutunda değer okur (32 bit hedefte 4 bayt).
    public static ulong? ReadPointer(this IMemoryAccess mem, ulong address) =>
        mem.Is64Bit ? mem.ReadValue<ulong>(address) : mem.ReadValue<uint>(address);

    public static string? ReadString(this IMemoryAccess mem, ulong address, int maxLength = 256, bool unicode = false)
    {
        var bytes = mem.ReadBytes(address, unicode ? maxLength * 2 : maxLength);
        if (bytes == null) return null;
        var s = unicode ? Encoding.Unicode.GetString(bytes) : Encoding.UTF8.GetString(bytes);
        var zero = s.IndexOf('\0');
        return zero >= 0 ? s[..zero] : s;
    }

    /// Process'in tüm bellek bölgelerini sırayla döner.
    public static IEnumerable<MemoryRegion> EnumerateRegions(this IMemoryAccess mem, ulong start = 0, ulong end = 0)
    {
        if (end == 0) end = mem.Is64Bit ? 0x7FFF_FFFF_FFFFUL : 0xFFFF_FFFFUL;
        var address = start;
        while (address < end && mem.Query(address, out var region))
        {
            if (region.Size == 0) yield break;
            yield return region;
            var next = region.BaseAddress + region.Size;
            if (next <= address) yield break;
            address = next;
        }
    }


    /// Verilen adrese ±2 GB mesafede bellek ayırır. x64'te 5 baytlık "jmp rel32" ile kod enjeksiyonu
    /// yapabilmek için gerekli 

    public static ulong AllocateNear(this IMemoryAccess mem, ulong near, ulong size, uint protect = Win32.PAGE_EXECUTE_READWRITE)
    {
        if (near == 0 || !mem.Is64Bit) return mem.Allocate(size, 0, protect);

        const ulong granularity = 0x10000;
        const ulong range = 0x7FF0_0000;
        var min = near > range ? near - range : granularity;
        var max = near + range;

        // Önce aşağı, sonra yukarı doğru boş bölge ara
        foreach (var region in mem.EnumerateRegions(min, max))
        {
            if (region.State != 0x10000 /* MEM_FREE */) continue;
            var candidate = (region.BaseAddress + granularity - 1) & ~(granularity - 1);
            if (candidate < min || candidate + size > region.End) continue;
            var result = mem.Allocate(size, candidate, protect);
            if (result != 0) return result;
        }
        return mem.Allocate(size, 0, protect);
    }
}
