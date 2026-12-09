using System.Collections.Concurrent;
using System.Globalization;
using Kasif.Core.Memory;

namespace Kasif.Core.Processes;

/// <summary>
/// Açık bir hedef process: bellek erişimi, modüller ve kayıtlı semboller (registersymbol).
/// </summary>
public sealed class ProcessSession : IDisposable
{
    private IReadOnlyList<ModuleInfo> _modules = [];

    public ProcessInfo Process { get; }
    public IMemoryAccess Memory { get; }
    public ConcurrentDictionary<string, ulong> Symbols { get; } = new(StringComparer.OrdinalIgnoreCase);

    public ProcessSession(ProcessInfo process, IMemoryAccess memory)
    {
        Process = process;
        Memory = memory;
        RefreshModules();
    }

    public IReadOnlyList<ModuleInfo> Modules => _modules;
    public ModuleInfo? MainModule => _modules.Count > 0 ? _modules[0] : null;

    public void RefreshModules() => _modules = ProcessService.GetModules(Process.Id);

    public ModuleInfo? FindModule(string name) =>
        _modules.FirstOrDefault(m => m.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
        ?? _modules.FirstOrDefault(m => Path.GetFileNameWithoutExtension(m.Name).Equals(name, StringComparison.OrdinalIgnoreCase));

    public ModuleInfo? ModuleAt(ulong address) => _modules.FirstOrDefault(m => m.Contains(address));

    /// <summary>Adresi "modül+ofset" biçiminde gösterir (statik adresleri tanımak için).</summary>
    public string Describe(ulong address)
    {
        var m = ModuleAt(address);
        return m == null ? address.ToString("X") : $"{m.Name}+{address - m.BaseAddress:X}";
    }

    /// <summary>"oyun.exe+1A2B", "[[oyun.exe+100]+20]+8", "sembol+4" gibi ifadeleri çözer.</summary>
    public ulong Resolve(string expression) => new AddressParser(this, expression).Parse();

    public bool TryResolve(string expression, out ulong address)
    {
        try
        {
            address = Resolve(expression);
            return true;
        }
        catch
        {
            address = 0;
            return false;
        }
    }

    public void Dispose() => Memory.Dispose();

    /// <summary>
    /// CE'nin adres ayrıştırıcısının (addressparser.pas / symbolhandler) sade karşılığı.
    /// Sayılar varsayılan olarak onaltılıktır; "#123" onluk sayıdır.
    /// </summary>
    private sealed class AddressParser(ProcessSession session, string text)
    {
        private int _pos;

        public ulong Parse()
        {
            var v = Expr();
            SkipWs();
            if (_pos < text.Length) throw new FormatException($"Beklenmeyen karakter: '{text[_pos]}'");
            return v;
        }

        private ulong Expr()
        {
            var v = Term();
            while (true)
            {
                SkipWs();
                if (Eat('+')) v += Term();
                else if (Eat('-')) v -= Term();
                else return v;
            }
        }

        private ulong Term()
        {
            var v = Factor();
            while (true)
            {
                SkipWs();
                if (Eat('*')) v *= Factor();
                else return v;
            }
        }

        private ulong Factor()
        {
            SkipWs();
            if (Eat('['))
            {
                var addr = Expr();
                SkipWs();
                if (!Eat(']')) throw new FormatException("']' eksik");
                return session.Memory.ReadPointer(addr)
                       ?? throw new InvalidOperationException($"{addr:X} adresi okunamadı");
            }
            if (Eat('('))
            {
                var v = Expr();
                SkipWs();
                if (!Eat(')')) throw new FormatException("')' eksik");
                return v;
            }
            if (Eat('#'))
                return ulong.Parse(ReadToken(), CultureInfo.InvariantCulture);

            var quoted = Eat('"');
            var token = quoted ? ReadUntil('"') : ReadToken();
            if (token.Length == 0) throw new FormatException("Adres ifadesi bekleniyordu");

            if (session.Symbols.TryGetValue(token, out var sym)) return sym;
            var module = session.FindModule(token);
            if (module != null) return module.BaseAddress;

            var hex = token.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? token[2..] : token;
            if (ulong.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var n)) return n;

            throw new FormatException($"Bilinmeyen sembol: {token}");
        }

        private string ReadToken()
        {
            var start = _pos;
            while (_pos < text.Length && (char.IsLetterOrDigit(text[_pos]) || text[_pos] is '_' or '.' or '@' or '$'))
                _pos++;
            return text[start.._pos];
        }

        private string ReadUntil(char end)
        {
            var start = _pos;
            while (_pos < text.Length && text[_pos] != end) _pos++;
            var s = text[start.._pos];
            Eat(end);
            return s;
        }

        private bool Eat(char c)
        {
            if (_pos < text.Length && text[_pos] == c) { _pos++; return true; }
            return false;
        }

        private void SkipWs()
        {
            while (_pos < text.Length && char.IsWhiteSpace(text[_pos])) _pos++;
        }
    }
}
