using System.Collections.Concurrent;
using System.Globalization;
using System.Numerics;
using System.Runtime.InteropServices;
using Kasif.Core.Memory;

namespace Kasif.Core.Scanning;

public sealed class ScanOptions
{
    public ValueType Type { get; set; } = ValueType.Int32;
    public ScanCompare Compare { get; set; } = ScanCompare.Exact;
    public string Value1 { get; set; } = "";
    public string? Value2 { get; set; }
    public bool Hex { get; set; }

    public bool WritableOnly { get; set; } = true;
    public bool IncludeMapped { get; set; }
    public bool FastScan { get; set; } = true;
    public ulong StartAddress { get; set; }
    public ulong EndAddress { get; set; }
}


public sealed class ScanResults
{
    internal ulong[] Addresses = [];
    internal byte[] Values = [];
    internal List<RegionSnapshot>? Snapshots;

    public ValueType Type { get; internal init; }
    public int ValueSize { get; internal init; }
    public int Alignment { get; internal init; }
    public long Count { get; internal set; }
    public bool IsSnapshot => Snapshots != null;
    public TimeSpan Elapsed { get; internal set; }

    public ulong GetAddress(long index) => Addresses[index];
    public ReadOnlySpan<byte> GetPreviousValue(long index) => Values.AsSpan((int)(index * ValueSize), ValueSize);

    internal sealed record RegionSnapshot(ulong BaseAddress, byte[] Data);
}

public sealed class MemoryScanner(IMemoryAccess memory)
{
    private const int ChunkSize = 4 * 1024 * 1024;
    private const int NextScanWindow = 64 * 1024;

    // ------------------------------------------------------------------ İlk tarama

    public Task<ScanResults> FirstScanAsync(ScanOptions o, IProgress<double>? progress = null, CancellationToken ct = default) =>
        Task.Run(() => FirstScan(o, progress, ct), ct);

    public ScanResults FirstScan(ScanOptions o, IProgress<double>? progress, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var regions = GetScanRegions(o);
        var total = regions.Sum(r => (double)r.Size);
        double done = 0;

        AobPattern? pattern = o.Type.IsNumeric() ? null : BuildPattern(o);
        var valueSize = pattern?.Length ?? o.Type.Size();
        var alignment = o.FastScan && o.Type.IsNumeric() ? valueSize : 1;

        if (o.Compare == ScanCompare.Unknown)
        {
            if (!o.Type.IsNumeric()) throw new InvalidOperationException("Bilinmeyen değer taraması yalnızca sayısal türlerde yapılabilir.");
            var snaps = new ConcurrentBag<ScanResults.RegionSnapshot>();
            Parallel.ForEach(regions, new ParallelOptions { CancellationToken = ct }, r =>
            {
                var data = new byte[r.Size];
                if (memory.Read(r.BaseAddress, data)) snaps.Add(new(r.BaseAddress, data));
                progress?.Report(Add(ref done, r.Size) / total);
            });
            var list = snaps.OrderBy(s => s.BaseAddress).ToList();
            return new ScanResults
            {
                Type = o.Type, ValueSize = valueSize, Alignment = alignment, Snapshots = list,
                Count = list.Sum(s => (long)(s.Data.Length / alignment)), Elapsed = sw.Elapsed,
            };
        }

        var criteria = pattern == null ? Criteria.Create(o) : null;
        var chunks = SplitChunks(regions, valueSize);
        var bag = new ConcurrentBag<ChunkResult>();

        Parallel.ForEach(chunks, new ParallelOptions { CancellationToken = ct },
            () => new byte[ChunkSize + 64],
            (chunk, _, buffer) =>
            {
                var span = buffer.AsSpan(0, (int)chunk.Size);
                if (memory.Read(chunk.Address, span))
                {
                    var result = new ChunkResult(chunk.Address, valueSize);
                    if (pattern != null)
                        foreach (var off in pattern.FindAll(span, 1))
                            result.Add(chunk.Address + (ulong)off, span.Slice(off, valueSize));
                    else
                        ScanBlock(o.Type, span, chunk.Address, alignment, criteria!, result);
                    if (result.Count > 0) bag.Add(result);
                }
                var newDone = Add(ref done, chunk.Size - chunk.Overlap);
                progress?.Report(newDone / total);
                return buffer;
            },
            _ => { });

        var results = Merge(bag, o.Type, valueSize, alignment);
        results.Elapsed = sw.Elapsed;
        return results;
    }

    // ------------------------------------------------------------------ Sonraki tarama

    public Task<ScanResults> NextScanAsync(ScanResults previous, ScanOptions o, IProgress<double>? progress = null, CancellationToken ct = default) =>
        Task.Run(() => NextScan(previous, o, progress, ct), ct);

    public ScanResults NextScan(ScanResults previous, ScanOptions o, IProgress<double>? progress, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        if (o.Compare == ScanCompare.Unknown) o.Compare = ScanCompare.Unchanged;
        var type = previous.Type;
        var valueSize = previous.ValueSize;
        var criteria = type.IsNumeric() ? Criteria.Create(o) : null;
        AobPattern? pattern = type.IsNumeric() ? null : (o.Compare == ScanCompare.Exact ? BuildPattern(o) : null);
        var bag = new ConcurrentBag<ChunkResult>();

        if (previous.Snapshots is { } snaps)
        {
            var total = snaps.Sum(s => (double)s.Data.Length);
            double done = 0;
            Parallel.ForEach(snaps, new ParallelOptions { CancellationToken = ct }, snap =>
            {
                var current = new byte[snap.Data.Length];
                if (memory.Read(snap.BaseAddress, current))
                {
                    var result = new ChunkResult(snap.BaseAddress, valueSize);
                    ScanBlock(type, current, snap.BaseAddress, previous.Alignment, criteria!, result, snap.Data);
                    if (result.Count > 0) bag.Add(result);
                }
                progress?.Report(Add(ref done, snap.Data.Length) / total);
            });
        }
        else
        {
            var count = previous.Count;
            var partitions = Partition(count, Math.Max(1, (int)(count / 50_000) + 1));
            long processed = 0;
            Parallel.ForEach(partitions, new ParallelOptions { CancellationToken = ct }, part =>
            {
                var result = new ChunkResult(previous.Addresses.Length > 0 ? previous.Addresses[part.Start] : 0, valueSize);
                var window = new byte[NextScanWindow + valueSize];
                var single = new byte[valueSize];
                var i = part.Start;
                while (i < part.End)
                {
                    // Birbirine yakın adresleri tek okumada topla
                    var first = previous.Addresses[i];
                    var j = i;
                    while (j + 1 < part.End && previous.Addresses[j + 1] + (ulong)valueSize - first <= NextScanWindow) j++;
                    var length = (int)(previous.Addresses[j] - first) + valueSize;
                    var span = window.AsSpan(0, length);

                    if (memory.Read(first, span))
                    {
                        for (var k = i; k <= j; k++) CheckOne(k, span[(int)(previous.Addresses[k] - first)..]);
                    }
                    else
                    {
                        // Pencere okunamadıysa tek tek dene
                        for (var k = i; k <= j; k++)
                            if (memory.Read(previous.Addresses[k], single)) CheckOne(k, single);
                    }
                    i = j + 1;
                }
                if (result.Count > 0) bag.Add(result);
                progress?.Report((double)Interlocked.Add(ref processed, part.End - part.Start) / count);

                void CheckOne(long k, ReadOnlySpan<byte> current)
                {
                    current = current[..valueSize];
                    var prev = previous.GetPreviousValue(k);
                    bool ok = criteria != null
                        ? MatchBytes(type, current, prev, criteria)
                        : o.Compare switch
                        {
                            ScanCompare.Exact => pattern!.IsMatch(current),
                            ScanCompare.Changed => !current.SequenceEqual(prev),
                            ScanCompare.Unchanged => current.SequenceEqual(prev),
                            _ => false,
                        };
                    if (ok) result.Add(previous.Addresses[k], current);
                }
            });
        }

        var results = Merge(bag, type, valueSize, previous.Alignment);
        results.Elapsed = sw.Elapsed;
        return results;
    }

    // ------------------------------------------------------------------ Yardımcılar

    public List<MemoryRegion> GetScanRegions(ScanOptions o)
    {
        var end = o.EndAddress != 0 ? o.EndAddress : (memory.Is64Bit ? 0x7FFF_FFFF_FFFFUL : 0xFFFF_FFFFUL);
        var list = new List<MemoryRegion>();
        foreach (var r in memory.EnumerateRegions(o.StartAddress, end))
        {
            if (!r.IsReadable) continue;
            if (o.WritableOnly && !r.IsWritable) continue;
            if (r.IsMapped && !o.IncludeMapped) continue;
            var start = Math.Max(r.BaseAddress, o.StartAddress);
            var stop = Math.Min(r.End, end);
            if (stop > start) list.Add(r with { BaseAddress = start, Size = stop - start });
        }
        return list;
    }

    private static AobPattern BuildPattern(ScanOptions o) => o.Type switch
    {
        ValueType.ByteArray => AobPattern.Parse(o.Value1),
        _ => AobPattern.Parse(Convert.ToHexString(ValueTypes.ToBytes(o.Type, o.Value1))),
    };

    private readonly record struct Chunk(ulong Address, ulong Size, ulong Overlap);

    private static List<Chunk> SplitChunks(List<MemoryRegion> regions, int valueSize)
    {
        var overlap = (ulong)Math.Max(0, valueSize - 1);
        var chunks = new List<Chunk>();
        foreach (var r in regions)
        {
            for (var a = r.BaseAddress; a < r.End; a += ChunkSize)
            {
                var size = Math.Min((ulong)ChunkSize, r.End - a);
                var extra = a + size < r.End ? Math.Min(overlap, r.End - a - size) : 0;
                chunks.Add(new Chunk(a, size + extra, extra));
            }
        }
        return chunks;
    }

    private static IEnumerable<(long Start, long End)> Partition(long count, int parts)
    {
        var size = (count + parts - 1) / parts;
        for (long s = 0; s < count; s += size) yield return (s, Math.Min(count, s + size));
    }

    private static double Add(ref double target, double value)
    {
        double initial, computed;
        do
        {
            initial = target;
            computed = initial + value;
        } while (Interlocked.CompareExchange(ref target, computed, initial) != initial);
        return computed;
    }

    private static ScanResults Merge(IEnumerable<ChunkResult> parts, ValueType type, int valueSize, int alignment)
    {
        var ordered = parts.OrderBy(p => p.FirstAddress).ToList();
        var count = ordered.Sum(p => (long)p.Count);
        var addresses = new ulong[count];
        var values = new byte[count * valueSize];
        long index = 0;
        foreach (var p in ordered)
        {
            Array.Copy(p.Addresses, 0, addresses, index, p.Count);
            Array.Copy(p.Values, 0, values, index * valueSize, (long)p.Count * valueSize);
            index += p.Count;
        }
        // Parçalar sıralı ama çakışan bölümlerden gelen tekrarları ve sırayı garanti altına al
        if (count > 1 && !IsSorted(addresses))
        {
            var idx = Enumerable.Range(0, (int)count).OrderBy(i => addresses[i]).ToArray();
            var a2 = new ulong[count];
            var v2 = new byte[values.Length];
            for (var i = 0; i < idx.Length; i++)
            {
                a2[i] = addresses[idx[i]];
                Array.Copy(values, (long)idx[i] * valueSize, v2, (long)i * valueSize, valueSize);
            }
            addresses = a2;
            values = v2;
        }
        return new ScanResults { Type = type, ValueSize = valueSize, Alignment = alignment, Addresses = addresses, Values = values, Count = count };
    }

    private static bool IsSorted(ulong[] a)
    {
        for (var i = 1; i < a.Length; i++) if (a[i] < a[i - 1]) return false;
        return true;
    }

    // ------------------------------------------------------------------ Karşılaştırma

    internal sealed class Criteria
    {
        public ScanCompare Compare;
        public double V1, V2, Tolerance;
        public long L1, L2;
        public bool IsFloat;

        public static Criteria Create(ScanOptions o)
        {
            var c = new Criteria { Compare = o.Compare, IsFloat = o.Type is ValueType.Float or ValueType.Double };
            if (!o.Compare.NeedsValue()) return c;
            if (string.IsNullOrWhiteSpace(o.Value1)) throw new FormatException("Aranacak değeri girin.");

            if (c.IsFloat)
            {
                c.V1 = double.Parse(ValueTypes.NormalizeDecimal(o.Value1), CultureInfo.InvariantCulture);
                if (o.Value2 != null && o.Compare == ScanCompare.Between)
                    c.V2 = double.Parse(ValueTypes.NormalizeDecimal(o.Value2), CultureInfo.InvariantCulture);
                // CE "yuvarlanmış" eşleşme: 1.5 yazılırsa 1.45..1.55 arası eşleşir
                c.Tolerance = 0.5 * Math.Pow(10, -ValueTypes.DecimalPlaces(o.Value1)) + 1e-9;
            }
            else
            {
                c.L1 = ParseLong(o.Value1, o.Hex);
                if (o.Value2 != null && o.Compare == ScanCompare.Between) c.L2 = ParseLong(o.Value2, o.Hex);
            }
            return c;
        }

        private static long ParseLong(string s, bool hex)
        {
            s = s.Trim();
            if (hex || s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                return (long)ulong.Parse(s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? s[2..] : s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return long.Parse(s, CultureInfo.InvariantCulture);
        }
    }

    private static void ScanBlock(ValueType type, ReadOnlySpan<byte> data, ulong baseAddress, int alignment,
        Criteria c, ChunkResult result, ReadOnlySpan<byte> previous = default)
    {
        switch (type)
        {
            case ValueType.Byte: ScanBlockT<byte>(data, previous, baseAddress, alignment, c, result); break;
            case ValueType.Int16: ScanBlockT<short>(data, previous, baseAddress, alignment, c, result); break;
            case ValueType.Int32: ScanBlockT<int>(data, previous, baseAddress, alignment, c, result); break;
            case ValueType.Int64: ScanBlockT<long>(data, previous, baseAddress, alignment, c, result); break;
            case ValueType.Float: ScanBlockT<float>(data, previous, baseAddress, alignment, c, result); break;
            case ValueType.Double: ScanBlockT<double>(data, previous, baseAddress, alignment, c, result); break;
        }
    }

    private static void ScanBlockT<T>(ReadOnlySpan<byte> data, ReadOnlySpan<byte> previous, ulong baseAddress,
        int alignment, Criteria c, ChunkResult result) where T : unmanaged, INumber<T>
    {
        var size = Marshal.SizeOf<T>();
        var hasPrev = !previous.IsEmpty;
        var last = data.Length - size;

        // En sık kullanılan durum için hızlı yol: tam sayı eşitliği
        if (c.Compare == ScanCompare.Exact && !c.IsFloat)
        {
            var target = T.CreateTruncating(c.L1);
            for (var i = 0; i <= last; i += alignment)
                if (MemoryMarshal.Read<T>(data[i..]) == target)
                    result.Add(baseAddress + (ulong)i, data.Slice(i, size));
            return;
        }

        for (var i = 0; i <= last; i += alignment)
        {
            var cur = MemoryMarshal.Read<T>(data[i..]);
            var prev = hasPrev ? MemoryMarshal.Read<T>(previous[i..]) : default;
            if (Match(cur, prev, c)) result.Add(baseAddress + (ulong)i, data.Slice(i, size));
        }
    }

    private static bool MatchBytes(ValueType type, ReadOnlySpan<byte> cur, ReadOnlySpan<byte> prev, Criteria c) => type switch
    {
        ValueType.Byte => Match(cur[0], prev[0], c),
        ValueType.Int16 => Match(MemoryMarshal.Read<short>(cur), MemoryMarshal.Read<short>(prev), c),
        ValueType.Int32 => Match(MemoryMarshal.Read<int>(cur), MemoryMarshal.Read<int>(prev), c),
        ValueType.Int64 => Match(MemoryMarshal.Read<long>(cur), MemoryMarshal.Read<long>(prev), c),
        ValueType.Float => Match(MemoryMarshal.Read<float>(cur), MemoryMarshal.Read<float>(prev), c),
        ValueType.Double => Match(MemoryMarshal.Read<double>(cur), MemoryMarshal.Read<double>(prev), c),
        _ => false,
    };

    private static bool Match<T>(T cur, T prev, Criteria c) where T : unmanaged, INumber<T>
    {
        if (c.IsFloat)
        {
            var d = double.CreateTruncating(cur);
            if (double.IsNaN(d) || double.IsInfinity(d)) return false;
            var p = double.CreateTruncating(prev);
            return c.Compare switch
            {
                ScanCompare.Exact => Math.Abs(d - c.V1) < c.Tolerance,
                ScanCompare.Bigger => d > c.V1,
                ScanCompare.Smaller => d < c.V1,
                ScanCompare.Between => d >= c.V1 && d <= c.V2,
                ScanCompare.Unknown => true,
                ScanCompare.Increased => d > p,
                ScanCompare.Decreased => d < p,
                ScanCompare.IncreasedBy => Math.Abs(d - p - c.V1) < c.Tolerance,
                ScanCompare.DecreasedBy => Math.Abs(p - d - c.V1) < c.Tolerance,
                ScanCompare.Changed => d != p,
                ScanCompare.Unchanged => d == p,
                _ => false,
            };
        }

        var v1 = T.CreateTruncating(c.L1);
        return c.Compare switch
        {
            ScanCompare.Exact => cur == v1,
            ScanCompare.Bigger => cur > v1,
            ScanCompare.Smaller => cur < v1,
            ScanCompare.Between => cur >= v1 && cur <= T.CreateTruncating(c.L2),
            ScanCompare.Unknown => true,
            ScanCompare.Increased => cur > prev,
            ScanCompare.Decreased => cur < prev,
            ScanCompare.IncreasedBy => cur - prev == v1,
            ScanCompare.DecreasedBy => prev - cur == v1,
            ScanCompare.Changed => cur != prev,
            ScanCompare.Unchanged => cur == prev,
            _ => false,
        };
    }

    private sealed class ChunkResult(ulong firstAddress, int valueSize)
    {
        public ulong FirstAddress { get; } = firstAddress;
        public ulong[] Addresses = new ulong[64];
        public byte[] Values = new byte[64 * valueSize];
        public int Count;

        public void Add(ulong address, ReadOnlySpan<byte> value)
        {
            if (Count == Addresses.Length)
            {
                Array.Resize(ref Addresses, Count * 2);
                Array.Resize(ref Values, Count * 2 * valueSize);
            }
            Addresses[Count] = address;
            value[..valueSize].CopyTo(Values.AsSpan(Count * valueSize));
            Count++;
        }
    }
}
