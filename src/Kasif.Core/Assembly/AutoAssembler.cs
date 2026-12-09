using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Kasif.Core.Memory;
using Kasif.Core.Native;
using Kasif.Core.Processes;
using Kasif.Core.Scanning;

namespace Kasif.Core.Assembly;

/// <summary>Bir betiğin etkinleştirildiği andaki durumu: ayrılan bellekler, devre dışı bırakırken lazım olur.</summary>
public sealed class AutoAssemblerState
{
    public Dictionary<string, ulong> Allocs { get; } = new(StringComparer.OrdinalIgnoreCase);
    public bool Enabled { get; set; }
}

public sealed class AutoAssemblerException(string message, int line = 0) : Exception(line > 0 ? $"Satır {line}: {message}" : message)
{
    public int Line { get; } = line;
}



/// Komutların makine koduna çevrilmesi FASM ile yapılır; 
/// (onaltılık varsayılan sayılar, "dword ptr", "db 90 90", modül+ofset adresleri) önce FASM'ın anlayacağı biçime çevrilir.
///
/// Desteklenen yönergeler:
///   [ENABLE] / [DISABLE]
///   alloc(ad, boyut[, yakın_adres])     dealloc(ad)
///   label(ad)                           define(ad, değer)
///   registersymbol(ad)                  unregistersymbol(ad)
///   aobscanmodule(ad, modül, desen)     aobscan(ad, desen)
///   assert(adres, baytlar)              fullaccess(adres, boyut)
///   createthread(adres)
///   adres:  /  etiket:                  db / dw / dd / dq,  nop N

public sealed partial class AutoAssembler(ProcessSession session)
{
    private static readonly object FasmLock = new();
    private static Reloaded.Assembler.Assembler? _fasm;

    private readonly ProcessSession _session = session;

    public static (string Enable, string Disable) SplitSections(string script)
    {
        var enable = new StringBuilder();
        var disable = new StringBuilder();
        StringBuilder? current = null;
        var hasSections = false;
        foreach (var raw in script.Split('\n'))
        {
            var t = raw.Trim().ToUpperInvariant();
            if (t == "[ENABLE]") { current = enable; hasSections = true; enable.AppendLine(); disable.AppendLine(); continue; }
            if (t == "[DISABLE]") { current = disable; hasSections = true; enable.AppendLine(); disable.AppendLine(); continue; }
            // Satır numaraları korunsun diye diğer bölüme boş satır ekleniyor
            if (current == null) { enable.AppendLine(raw.TrimEnd('\r')); disable.AppendLine(raw.TrimEnd('\r')); }
            else if (current == enable) { enable.AppendLine(raw.TrimEnd('\r')); disable.AppendLine(); }
            else { disable.AppendLine(raw.TrimEnd('\r')); enable.AppendLine(); }
        }
        return hasSections ? (enable.ToString(), disable.ToString()) : (script, "");
    }


    public void Execute(string script, bool enable, AutoAssemblerState state, bool syntaxCheckOnly = false)
    {
        var (en, dis) = SplitSections(script);
        Run(enable ? en : dis, enable, state, syntaxCheckOnly);
        if (!syntaxCheckOnly) state.Enabled = enable;
    }

    // ------------------------------------------------------------------ Ana akış

    private sealed class Segment
    {
        public required string Header;   // "newmem", "oyun.exe+1234", ya da otomatik (önceki segmentin devamı)
        public required int Line;
        public bool Continues;           // başlığı label(...) ile tanımlanmış bir etiket mi
        public List<(string Text, int Line)> Lines { get; } = [];
        public ulong Address;
        public byte[] Bytes = [];
    }

    private void Run(string text, bool enabling, AutoAssemblerState state, bool syntaxOnly)
    {
        var locals = new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase);
        var defines = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var labels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var newAllocs = new List<(string Name, ulong Size, string? Near, int Line)>();
        var deallocs = new List<string>();
        var registers = new List<string>();
        var unregisters = new List<string>();
        var threads = new List<(string Expr, int Line)>();
        var segments = new List<Segment>();
        Segment? current = null;


        foreach (var kv in state.Allocs) locals[kv.Key] = kv.Value;

        var lines = StripComments(text).Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var lineNo = i + 1;
            var line = lines[i].Trim();
            if (line.Length == 0) continue;
            foreach (var kv in defines) line = ReplaceWord(line, kv.Key, kv.Value);

            if (TryDirective(line, out var name, out var args))
            {
                switch (name)
                {
                    case "ALLOC" or "GLOBALALLOC":
                        Need(args, 2, line, lineNo);
                        newAllocs.Add((args[0], ParseSize(args[1], lineNo), args.Length > 2 ? args[2] : null, lineNo));
                        if (name == "GLOBALALLOC") registers.Add(args[0]);
                        continue;
                    case "DEALLOC":
                        Need(args, 1, line, lineNo);
                        deallocs.Add(args[0]);
                        continue;
                    case "LABEL":
                        foreach (var a in args) labels.Add(a);
                        continue;
                    case "DEFINE":
                        Need(args, 2, line, lineNo);
                        defines[args[0]] = args[1];
                        continue;
                    case "REGISTERSYMBOL":
                        registers.AddRange(args);
                        continue;
                    case "UNREGISTERSYMBOL":
                        unregisters.AddRange(args);
                        continue;
                    case "AOBSCANMODULE":
                        Need(args, 3, line, lineNo);
                        locals[args[0]] = AobScan(args[2], args[1], lineNo);
                        continue;
                    case "AOBSCAN":
                        Need(args, 2, line, lineNo);
                        locals[args[0]] = AobScan(args[1], null, lineNo);
                        continue;
                    case "ASSERT":
                        Need(args, 2, line, lineNo);
                        Assert(args[0], args[1], locals, lineNo);
                        continue;
                    case "FULLACCESS":
                        Need(args, 2, line, lineNo);
                        if (!syntaxOnly)
                            _session.Memory.Protect(ResolveExpr(args[0], locals, lineNo), ParseSize(args[1], lineNo),
                                Win32.PAGE_EXECUTE_READWRITE, out _);
                        continue;
                    case "CREATETHREAD":
                        Need(args, 1, line, lineNo);
                        threads.Add((args[0], lineNo));
                        continue;
                }
            }

            // "adres:" ya da "etiket:" satırı
            var m = SegmentHeaderRegex().Match(line);
            if (m.Success && !IsSegmentRegisterPrefix(m.Groups[1].Value))
            {
                var header = m.Groups[1].Value.Trim();
                current = new Segment { Header = header, Line = lineNo, Continues = labels.Contains(header) };
                segments.Add(current);
                var rest = m.Groups[2].Value.Trim();
                if (rest.Length > 0) current.Lines.Add((rest, lineNo));
                continue;
            }

            if (current == null) throw new AutoAssemblerException("Komuttan önce bir adres ya da etiket belirtilmeli (ör. 'newmem:').", lineNo);
            current.Lines.Add((line, lineNo));
        }

        // ---- Bellek ayır (etkinleştirme sırasında) ----
        var allocatedNow = new List<ulong>();
        try
        {
            foreach (var a in newAllocs)
            {
                if (syntaxOnly) { locals[a.Name] = 0x10000000UL + (ulong)allocatedNow.Count * 0x10000; allocatedNow.Add(0); continue; }
                var near = a.Near != null ? ResolveExpr(a.Near, locals, a.Line) : 0;
                var addr = _session.Memory.AllocateNear(near, a.Size);
                if (addr == 0) throw new AutoAssemblerException($"'{a.Name}' için bellek ayrılamadı.", a.Line);
                locals[a.Name] = addr;
                allocatedNow.Add(addr);
            }

            // ---- Adresleri belirle ve derle (atlama boyutları oturana kadar tekrar et) ----
            foreach (var l in labels) locals.TryAdd(l, 0);
            Dictionary<Segment, int> previousSizes = [];
            for (var pass = 0; pass < 8; pass++)
            {
                ulong cursor = 0;
                foreach (var seg in segments)
                {
                    if (seg.Continues && cursor != 0)
                        seg.Address = cursor;
                    else if (!seg.Continues)
                        seg.Address = ResolveExpr(seg.Header, locals, seg.Line);
                    if (seg.Continues) locals[seg.Header] = seg.Address;
                    cursor = seg.Address + (ulong)seg.Bytes.Length;
                }

                foreach (var seg in segments)
                    seg.Bytes = AssembleSegment(seg, locals);

                var sizes = segments.ToDictionary(s => s, s => s.Bytes.Length);
                var stable = pass > 0 && sizes.All(kv => previousSizes.TryGetValue(kv.Key, out var v) && v == kv.Value)
                             && segments.Where(s => s.Continues).All(s => locals[s.Header] == s.Address);
                if (stable) break;
                previousSizes = sizes;
            }

            foreach (var l in labels)
                if (!segments.Any(s => s.Continues && s.Header.Equals(l, StringComparison.OrdinalIgnoreCase)))
                    throw new AutoAssemblerException($"'{l}' etiketi tanımlandı ama hiçbir yerde kullanılmadı.");

            if (syntaxOnly) return;

            // ---- Belleğe yaz ----
            foreach (var seg in segments)
            {
                if (seg.Bytes.Length == 0) continue;
                if (!_session.Memory.Write(seg.Address, seg.Bytes))
                    throw new AutoAssemblerException($"{seg.Address:X} adresine yazılamadı.", seg.Line);
                Win32.FlushInstructionCache(_session.Memory.Handle, (nint)seg.Address, seg.Bytes.Length);
            }
        }
        catch
        {
            foreach (var a in allocatedNow) if (a != 0) _session.Memory.Free(a);
            throw;
        }

        // ---- Sembol kaydı ----
        foreach (var r in registers)
        {
            if (!locals.TryGetValue(r, out var addr)) addr = ResolveExpr(r, locals, 0);
            _session.Symbols[r] = addr;
        }
        foreach (var u in unregisters) _session.Symbols.TryRemove(u, out _);

        foreach (var a in newAllocs) state.Allocs[a.Name] = locals[a.Name];
        foreach (var d in deallocs)
        {
            if (state.Allocs.Remove(d, out var addr) || locals.TryGetValue(d, out addr))
                _session.Memory.Free(addr);
        }

        foreach (var (expr, line) in threads)
        {
            var addr = ResolveExpr(expr, locals, line);
            var h = Win32.CreateRemoteThread(_session.Memory.Handle, 0, 0, (nint)addr, 0, 0, out _);
            if (h == 0) throw new AutoAssemblerException("createthread başarısız oldu.", line);
            Win32.CloseHandle(h);
        }
        _ = enabling;
    }

    // ------------------------------------------------------------------ Derleme

    private byte[] AssembleSegment(Segment seg, Dictionary<string, ulong> locals)
    {
        if (seg.Lines.Count == 0) return [];
        var src = new List<string> { _session.Memory.Is64Bit ? "use64" : "use32", $"org 0x{seg.Address:X}" };
        foreach (var (text, line) in seg.Lines)
            src.Add(TranslateLine(text, locals, line));

        lock (FasmLock)
        {
            _fasm ??= new Reloaded.Assembler.Assembler();
            try
            {
                return _fasm.Assemble(src);
            }
            catch (Exception ex)
            {
                // Hata hangi satırda? Tek tek derleyip bul
                foreach (var (text, line) in seg.Lines)
                {
                    try { _fasm.Assemble([src[0], src[1], TranslateLine(text, locals, line)]); }
                    catch { throw new AutoAssemblerException($"Derlenemedi: {text}", line); }
                }
                throw new AutoAssemblerException("Derleme hatası: " + ex.Message, seg.Line);
            }
        }
    }

    /// <summary>CE sözdizimini FASM sözdizimine çevirir.</summary>
    private string TranslateLine(string line, Dictionary<string, ulong> locals, int lineNo)
    {
        var mnemonicEnd = 0;
        while (mnemonicEnd < line.Length && !char.IsWhiteSpace(line[mnemonicEnd])) mnemonicEnd++;
        var mnemonic = line[..mnemonicEnd].ToLowerInvariant();
        var operands = line[mnemonicEnd..].Trim();

        switch (mnemonic)
        {
            case "db" when !operands.Contains('\'') && !operands.Contains('"'):
                return "db " + string.Join(",", SplitDataItems(operands).Select(b => "0x" + b));
            case "dw" or "dd" or "dq" when !operands.Contains('\'') && !operands.Contains('"'):
                return mnemonic + " " + string.Join(",", SplitDataItems(operands).Select(v => ConvertOperands(v, locals, lineNo)));
            case "nop" when operands.Length > 0:
                var count = int.Parse(operands, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                return "db " + string.Join(",", Enumerable.Repeat("0x90", count));
        }

        return operands.Length == 0 ? mnemonic : mnemonic + " " + ConvertOperands(operands, locals, lineNo);
    }

    private static IEnumerable<string> SplitDataItems(string s) =>
        s.Split([' ', ',', '\t'], StringSplitOptions.RemoveEmptyEntries);


    private string ConvertOperands(string operands, Dictionary<string, ulong> locals, int lineNo)
    {
        operands = PtrRegex().Replace(operands, "");
        return TokenRegex().Replace(operands, m =>
        {
            var tok = m.Value;
            if (tok.StartsWith('#')) return tok[1..];
            if (tok.StartsWith('$')) return "0x" + tok[1..];
            if (tok.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return tok;
            if (tok.StartsWith('"'))
            {
                var quoted = tok.Trim('"');
                var mod = _session.FindModule(quoted);
                if (mod != null) return "0x" + mod.BaseAddress.ToString("X");
                if (TryLookup(quoted, locals, out var qv)) return "0x" + qv.ToString("X");
                throw new AutoAssemblerException($"Bilinmeyen modül/sembol: {quoted}", lineNo);
            }
            if (IsReserved(tok)) return tok;
            if (TryLookup(tok, locals, out var value)) return "0x" + value.ToString("X");
            if (IsHex(tok)) return "0x" + tok;
            throw new AutoAssemblerException($"Bilinmeyen sembol: {tok}", lineNo);
        });
    }

    private bool TryLookup(string name, Dictionary<string, ulong> locals, out ulong value)
    {
        if (locals.TryGetValue(name, out value)) return true;
        if (_session.Symbols.TryGetValue(name, out value)) return true;
        var module = _session.FindModule(name);
        if (module != null && name.Contains('.')) { value = module.BaseAddress; return true; }
        value = 0;
        return false;
    }

    private ulong ResolveExpr(string expr, Dictionary<string, ulong> locals, int lineNo)
    {
        expr = expr.Trim().Trim('"');
        if (locals.TryGetValue(expr, out var direct)) return direct;
        // Yerel sembolleri sayıya çevirip genel çözücüye ver
        var replaced = TokenRegex().Replace(expr, m =>
        {
            var tok = m.Value;
            if (tok.StartsWith('$')) return tok[1..];
            return locals.TryGetValue(tok, out var v) ? v.ToString("X") : tok;
        });
        try { return _session.Resolve(replaced); }
        catch (Exception ex) { throw new AutoAssemblerException($"'{expr}' çözülemedi: {ex.Message}", lineNo); }
    }

    // ------------------------------------------------------------------ Yönergeler

    private ulong AobScan(string pattern, string? moduleName, int lineNo)
    {
        var aob = AobPattern.Parse(pattern);
        IEnumerable<MemoryRegion> regions;
        if (moduleName != null)
        {
            var mod = _session.FindModule(moduleName.Trim('"'))
                      ?? throw new AutoAssemblerException($"Modül bulunamadı: {moduleName}", lineNo);
            regions = _session.Memory.EnumerateRegions(mod.BaseAddress, mod.End).Where(r => r.IsReadable);
        }
        else
        {
            regions = _session.Memory.EnumerateRegions().Where(r => r.IsReadable && !r.IsMapped);
        }

        var found = new List<ulong>();
        foreach (var r in regions)
        {
            if (r.Size > 512UL * 1024 * 1024) continue;
            var buf = new byte[r.Size];
            if (!_session.Memory.Read(r.BaseAddress, buf)) continue;
            foreach (var off in aob.FindAll(buf, 1))
            {
                found.Add(r.BaseAddress + (ulong)off);
                if (found.Count > 1) break;
            }
            if (found.Count > 1) break;
        }
        return found.Count switch
        {
            0 => throw new AutoAssemblerException("AOB deseni bulunamadı. Oyun güncellenmiş olabilir.", lineNo),
            > 1 => throw new AutoAssemblerException("AOB deseni birden fazla yerde bulundu; deseni uzatın.", lineNo),
            _ => found[0],
        };
    }

    private void Assert(string addressExpr, string bytes, Dictionary<string, ulong> locals, int lineNo)
    {
        var address = ResolveExpr(addressExpr, locals, lineNo);
        var pattern = AobPattern.Parse(bytes);
        var actual = new byte[pattern.Length];
        if (!_session.Memory.Read(address, actual) || !pattern.IsMatch(actual))
            throw new AutoAssemblerException($"assert başarısız: {address:X} adresindeki baytlar beklenenden farklı.", lineNo);
    }

    // ------------------------------------------------------------------ Ayrıştırma yardımcıları

    private static bool TryDirective(string line, out string name, out string[] args)
    {
        var m = DirectiveRegex().Match(line);
        if (!m.Success)
        {
            name = "";
            args = [];
            return false;
        }
        name = m.Groups[1].Value.ToUpperInvariant();
        args = SplitArgs(m.Groups[2].Value);
        return name is "ALLOC" or "GLOBALALLOC" or "DEALLOC" or "LABEL" or "DEFINE" or "REGISTERSYMBOL" or "UNREGISTERSYMBOL"
            or "AOBSCANMODULE" or "AOBSCAN" or "ASSERT" or "FULLACCESS" or "CREATETHREAD";
    }

    private static string[] SplitArgs(string s)
    {
        var result = new List<string>();
        var depth = 0;
        var inQuote = false;
        var sb = new StringBuilder();
        foreach (var c in s)
        {
            if (c == '"') inQuote = !inQuote;
            if (!inQuote && c is '(' or '[') depth++;
            if (!inQuote && c is ')' or ']') depth--;
            if (c == ',' && depth == 0 && !inQuote)
            {
                result.Add(sb.ToString().Trim());
                sb.Clear();
            }
            else sb.Append(c);
        }
        if (sb.Length > 0) result.Add(sb.ToString().Trim());
        return result.ToArray();
    }

    private static void Need(string[] args, int count, string line, int lineNo)
    {
        if (args.Length < count) throw new AutoAssemblerException($"Eksik parametre: {line}", lineNo);
    }


    private static ulong ParseSize(string s, int lineNo)
    {
        s = s.Trim();
        try
        {
            if (s.StartsWith('$')) return ulong.Parse(s[1..], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return ulong.Parse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return ulong.Parse(s, CultureInfo.InvariantCulture);
        }
        catch (FormatException)
        {
            throw new AutoAssemblerException($"Geçersiz boyut: {s}", lineNo);
        }
    }

    private static string StripComments(string text)
    {
        var sb = new StringBuilder(text.Length);
        var inBlock = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (inBlock)
            {
                if (c == '}') inBlock = false;
                else if (c == '\n') sb.Append('\n'); // satır numaraları korunsun
                continue;
            }
            if (c == '{') { inBlock = true; continue; }
            if (c == '/' && i + 1 < text.Length && text[i + 1] == '/')
            {
                while (i < text.Length && text[i] != '\n') i++;
                if (i < text.Length) sb.Append('\n');
                continue;
            }
            sb.Append(c);
        }
        return sb.ToString();
    }

    private static string ReplaceWord(string line, string word, string replacement) =>
        Regex.Replace(line, $@"(?<![\w.@]){Regex.Escape(word)}(?![\w@])", replacement.Replace("$", "$$"), RegexOptions.IgnoreCase);

    private static bool IsSegmentRegisterPrefix(string s) =>
        s.Trim().ToLowerInvariant() is "cs" or "ds" or "es" or "fs" or "gs" or "ss";

    private static bool IsHex(string s) => s.All(Uri.IsHexDigit);

    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "byte", "word", "dword", "qword", "tword", "dqword", "xword", "yword", "zword", "far", "near", "short",
        "rel", "abs", "dup", "ah", "bh", "ch", "dh", // "ah" vb. zaten onaltılık değil ama açıkça koruyalım
    };

    private static bool IsReserved(string tok) => Reserved.Contains(tok) || IsRegister(tok);

    private static bool IsRegister(string tok) => RegisterRegex().IsMatch(tok);

    [GeneratedRegex(@"^\s*([A-Za-z_]+)\s*\((.*)\)\s*$")]
    private static partial Regex DirectiveRegex();

    [GeneratedRegex(@"^([^\s\[\],]+):(?!\[)(.*)$")]
    private static partial Regex SegmentHeaderRegex();

    [GeneratedRegex(@"\bptr\b", RegexOptions.IgnoreCase)]
    private static partial Regex PtrRegex();

    // "#123", "$FF", "0x10", "oyun.exe", "sembol", "1A2B"
    [GeneratedRegex(@"#\d+|\$[0-9A-Fa-f]+|0x[0-9A-Fa-f]+|""[^""]+""|[A-Za-z0-9_@][A-Za-z0-9_@.]*")]
    private static partial Regex TokenRegex();

    [GeneratedRegex(@"^(r[a-d]x|r[sd]i|r[sb]p|e[a-d]x|e[sd]i|e[sb]p|[a-d][xlh]|[sd]il?|[sb]pl?|r(8|9|1[0-5])[dwb]?|[xyz]mm([0-9]|[12][0-9]|3[01])|st[0-7]?|mm[0-7]|[c-gs]s|[cd]r[0-9]|rip|eip)$", RegexOptions.IgnoreCase)]
    private static partial Regex RegisterRegex();
}
