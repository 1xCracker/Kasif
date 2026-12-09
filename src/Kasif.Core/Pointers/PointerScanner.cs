using System.Collections.Concurrent;
using Kasif.Core.Memory;
using Kasif.Core.Processes;

namespace Kasif.Core.Pointers;

public sealed class PointerScanOptions
{
    public ulong TargetAddress { get; set; }
    public int MaxLevel { get; set; } = 4;
    public int MaxOffset { get; set; } = 0x1000;
    public int MaxResults { get; set; } = 100_000;
    /// Yalnızca hizalı pointer'ları say  Kapatılırsa tarama çok yavaşlar.
    public bool AlignedOnly { get; set; } = true;
    ///Sadece bu modüllerden başlayan yollar boşsa tüm modüller
    public string[] BaseModules { get; set; } = [];
}

/// >Bir pointer zinciri: [[[modül+ofset]+o1]+o2]+o3
public sealed record PointerPath(string Module, ulong ModuleOffset, ulong[] Offsets)
{
    public string BaseText => $"\"{Module}\"+{ModuleOffset:X}";

    public string Expression
    {
        get
        {
            var expr = BaseText;
            foreach (var off in Offsets) expr = $"[{expr}]+{off:X}";
            return expr;
        }
    }

    public string OffsetsText => string.Join(" → ", Offsets.Select(o => o.ToString("X")));
}


public sealed class PointerScanner(ProcessSession session)
{
    private ulong[] _values = [];     // sıralı: pointer'ın gösterdiği değer
    private ulong[] _addresses = [];  // _values ile paralel: pointer'ın bulunduğu adres
    private ModuleInfo[] _modules = [];

    public long PointerCount => _values.Length;

    public Task<List<PointerPath>> ScanAsync(PointerScanOptions o, IProgress<string>? progress, CancellationToken ct) =>
        Task.Run(() => Scan(o, progress, ct), ct);

    public List<PointerPath> Scan(PointerScanOptions o, IProgress<string>? progress, CancellationToken ct)
    {
        session.RefreshModules();
        _modules = session.Modules.OrderBy(m => m.BaseAddress).ToArray();
        progress?.Report("Pointer haritası oluşturuluyor...");
        BuildPointerMap(o.AlignedOnly, ct);
        progress?.Report($"{PointerCount:N0} pointer bulundu. Yollar aranıyor...");

        var results = new ConcurrentBag<PointerPath>();
        var dead = new ConcurrentDictionary<(ulong, int), byte>();
        var baseFilter = o.BaseModules.Length == 0 ? null : new HashSet<string>(o.BaseModules, StringComparer.OrdinalIgnoreCase);
        var found = 0;

        // İlk seviye paralel
        var (lo, hi) = Range(o.TargetAddress, o.MaxOffset);
        Parallel.For(lo, hi, new ParallelOptions { CancellationToken = ct }, i =>
        {
            var offset = o.TargetAddress - _values[i];
            Walk(_addresses[i], 1, [offset]);
        });

        progress?.Report($"{results.Count:N0} yol bulundu.");
        return results.OrderBy(p => p.Offsets.Length).ThenBy(p => p.Module).ThenBy(p => p.ModuleOffset).ToList();

        bool Walk(ulong address, int level, ulong[] offsetsFromHere)
        {
            if (Volatile.Read(ref found) >= o.MaxResults || ct.IsCancellationRequested) return false;

            var any = false;
            var module = ModuleAt(address);
            if (module != null && (baseFilter == null || baseFilter.Contains(module.Name)))
            {
                results.Add(new PointerPath(module.Name, address - module.BaseAddress, offsetsFromHere));
                Interlocked.Increment(ref found);
                return true;
            }

            if (level >= o.MaxLevel || dead.ContainsKey((address, level))) return false;

            var (start, end) = Range(address, o.MaxOffset);
            for (var i = start; i < end; i++)
            {
                var offset = address - _values[i];
                if (Walk(_addresses[i], level + 1, [offset, .. offsetsFromHere])) any = true;
            }
            if (!any) dead.TryAdd((address, level), 0);
            return any;
        }
    }


    /// Oyun yeniden başlatıldıktan sonra yolları yeni hedefe göre süzer 

    public List<PointerPath> Rescan(IEnumerable<PointerPath> paths, ulong newTarget) =>
        paths.Where(p => session.TryResolve(p.Expression, out var a) && a == newTarget).ToList();

    // ------------------------------------------------------------------

    private void BuildPointerMap(bool aligned, CancellationToken ct)
    {
        var mem = session.Memory;
        var ptrSize = mem.Is64Bit ? 8 : 4;
        var step = aligned ? ptrSize : 1;

        var regions = mem.EnumerateRegions().Where(r => r.IsReadable && !r.IsMapped).ToArray();
        var valid = regions.Select(r => (r.BaseAddress, r.End)).ToArray(); // sıralı
        var minValid = valid.Length > 0 ? valid[0].BaseAddress : 0;
        var maxValid = valid.Length > 0 ? valid[^1].End : 0;

        // Taranacak bölgeler: yazılabilir ya da modül (statik) bölgeleri
        var scanRegions = regions.Where(r => r.IsWritable || r.IsImage).ToArray();
        var parts = new ConcurrentBag<(ulong[] V, ulong[] A, int N)>();

        Parallel.ForEach(scanRegions, new ParallelOptions { CancellationToken = ct }, r =>
        {
            if (r.Size > 1UL << 31) return;
            var buf = new byte[r.Size];
            if (!mem.Read(r.BaseAddress, buf)) return;
            var vals = new List<ulong>();
            var addrs = new List<ulong>();
            for (var i = 0; i + ptrSize <= buf.Length; i += step)
            {
                var v = ptrSize == 8 ? BitConverter.ToUInt64(buf, i) : BitConverter.ToUInt32(buf, i);
                if (v < minValid || v >= maxValid || !IsValid(v)) continue;
                vals.Add(v);
                addrs.Add(r.BaseAddress + (ulong)i);
            }
            if (vals.Count > 0) parts.Add((vals.ToArray(), addrs.ToArray(), vals.Count));
        });

        var total = parts.Sum(p => p.N);
        _values = new ulong[total];
        _addresses = new ulong[total];
        var idx = 0;
        foreach (var p in parts)
        {
            Array.Copy(p.V, 0, _values, idx, p.N);
            Array.Copy(p.A, 0, _addresses, idx, p.N);
            idx += p.N;
        }
        Array.Sort(_values, _addresses);

        bool IsValid(ulong v)
        {
            int lo = 0, hi = valid.Length - 1;
            while (lo <= hi)
            {
                var mid = (lo + hi) >> 1;
                if (v < valid[mid].BaseAddress) hi = mid - 1;
                else if (v >= valid[mid].End) lo = mid + 1;
                else return true;
            }
            return false;
        }
    }

    /// Değeri [target - maxOffset, target] aralığında olan pointer'ların indeks aralığı.
    private (int Start, int End) Range(ulong target, int maxOffset)
    {
        var low = target > (ulong)maxOffset ? target - (ulong)maxOffset : 0;
        return (LowerBound(low), LowerBound(target + 1));
    }

    private int LowerBound(ulong value)
    {
        int lo = 0, hi = _values.Length;
        while (lo < hi)
        {
            var mid = (lo + hi) >> 1;
            if (_values[mid] < value) lo = mid + 1; else hi = mid;
        }
        return lo;
    }

    private ModuleInfo? ModuleAt(ulong address)
    {
        int lo = 0, hi = _modules.Length - 1;
        while (lo <= hi)
        {
            var mid = (lo + hi) >> 1;
            if (address < _modules[mid].BaseAddress) hi = mid - 1;
            else if (address >= _modules[mid].End) lo = mid + 1;
            else return _modules[mid];
        }
        return null;
    }
}
