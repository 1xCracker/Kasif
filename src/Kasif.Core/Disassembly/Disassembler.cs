using Iced.Intel;
using Kasif.Core.Processes;

namespace Kasif.Core.Disassembly;

public sealed record DisassembledLine(ulong Address, string AddressText, string Bytes, string Text, int Length, Instruction Instruction);


public sealed class Disassembler(ProcessSession session)
{
    private readonly ProcessSession _session = session;

    private int Bitness => _session.Memory.Is64Bit ? 64 : 32;

    public List<DisassembledLine> Disassemble(ulong address, int count)
    {
        var lines = new List<DisassembledLine>(count);
        var buffer = ReadAsMuchAsPossible(address, count * 15);
        var decoder = Decoder.Create(Bitness, new ByteArrayCodeReader(buffer), address);
        var formatter = CreateFormatter();
        var output = new StringOutput();

        while (lines.Count < count && decoder.IP < address + (ulong)buffer.Length)
        {
            var offset = (int)(decoder.IP - address);
            decoder.Decode(out var instr);
            if (instr.IsInvalid && instr.Length == 0) break;
            formatter.Format(instr, output);
            var bytes = buffer.AsSpan(offset, Math.Min(instr.Length, buffer.Length - offset));
            lines.Add(new DisassembledLine(instr.IP, _session.Describe(instr.IP),
                string.Join(' ', bytes.ToArray().Select(b => b.ToString("X2"))),
                instr.IsInvalid ? "??" : output.ToStringAndReset(), instr.Length, instr));
            if (instr.IsInvalid) output.Reset();
        }
        return lines;
    }

   
    public static string FormatForAssembler(in Instruction instruction)
    {
        var f = new IntelFormatter();
        f.Options.HexPrefix = "";
        f.Options.HexSuffix = "";
        f.Options.UppercaseHex = true;
        f.Options.AddLeadingZeroToHexNumbers = false;
        f.Options.SpaceAfterOperandSeparator = true;
        f.Options.RipRelativeAddresses = false; // RIP-göreli adresleri mutlak adres olarak yaz
        f.Options.ShowBranchSize = false;
        var output = new StringOutput();
        f.Format(instruction, output);
        return output.ToStringAndReset();
    }


    public string CreateInjectionTemplate(ulong address, string description = "Kod enjeksiyonu")
    {
        var lines = Disassemble(address, 8);
        var taken = new List<DisassembledLine>();
        var total = 0;
        foreach (var l in lines)
        {
            taken.Add(l);
            total += l.Length;
            if (total >= 5) break;
        }
        if (total < 5) throw new InvalidOperationException("Bu adreste yeterli komut çözülemedi.");

        var addrExpr = _session.Describe(address);
        if (addrExpr.Contains('+'))
        {
            var parts = addrExpr.Split('+');
            addrExpr = $"\"{parts[0]}\"+{parts[1]}";
        }
        var original = string.Join(Environment.NewLine, taken.Select(l => "  " + FormatForAssembler(l.Instruction)));
        var originalComment = string.Join(Environment.NewLine, taken.Select(l => $"  // {l.Bytes,-24} {l.Text}"));
        var bytes = string.Join(' ', taken.Select(l => l.Bytes));
        var nop = total > 5 ? $"{Environment.NewLine}  nop {total - 5:X}" : "";
        var jmpTarget = _session.Memory.Is64Bit ? "alloc(newmem,$1000," + addrExpr + ")" : "alloc(newmem,$1000)";

        return $$"""
            // {{description}}
            // Adres: {{_session.Describe(address)}}
            [ENABLE]
            {{jmpTarget}}
            label(code)
            label(return)

            newmem:
              // buraya kendi kodunuzu yazın

            code:
            {{original}}
              jmp return

            {{addrExpr}}:
              jmp newmem{{nop}}
            return:

            [DISABLE]
            {{addrExpr}}:
              db {{bytes}}
            // Orijinal kod:
            {{originalComment}}
            dealloc(newmem)
            """;
    }


    public DisassembledLine? DisassembleOne(ulong address) => Disassemble(address, 1).FirstOrDefault();


    public ulong FindPreviousInstruction(ulong address)
    {
        // 1..15 bayt geriden başlayan ve tam olarak 'address'te biten geçerli bir komut ara.
        // Önce uzun geriden çözmeyi dene ki senkronizasyon daha güvenilir olsun.
        for (var back = 32; back >= 1; back--)
        {
            var start = address - (ulong)back;
            var buffer = ReadAsMuchAsPossible(start, back);
            if (buffer.Length < back) continue;
            var decoder = Decoder.Create(Bitness, new ByteArrayCodeReader(buffer), start);
            ulong lastStart = 0;
            while (decoder.IP < address)
            {
                lastStart = decoder.IP;
                decoder.Decode(out var instr);
                if (instr.IsInvalid) break;
            }
            if (decoder.IP == address && lastStart != 0) return lastStart;
        }
        return address;
    }

    private byte[] ReadAsMuchAsPossible(ulong address, int size)
    {
        var buf = new byte[size];
        if (_session.Memory.Read(address, buf)) return buf;
        // Sayfa sınırına kadar olan kısmı okumayı dene
        var untilPage = (int)(0x1000 - (address & 0xFFF));
        if (untilPage < size)
        {
            var part = new byte[untilPage];
            if (_session.Memory.Read(address, part)) return part;
        }
        return [];
    }

    private Formatter CreateFormatter()
    {
        var f = new IntelFormatter(new SymbolResolverAdapter(_session));
        f.Options.HexPrefix = "";
        f.Options.HexSuffix = "";
        f.Options.UppercaseHex = true;
        f.Options.AddLeadingZeroToHexNumbers = false;
        f.Options.FirstOperandCharIndex = 8;
        f.Options.SpaceAfterOperandSeparator = true;
        return f;
    }


    private sealed class SymbolResolverAdapter(ProcessSession session) : ISymbolResolver
    {
        public bool TryGetSymbol(in Instruction instruction, int operand, int instructionOperand, ulong address,
            int addressSize, out SymbolResult symbol)
        {
            foreach (var kv in session.Symbols)
                if (kv.Value == address)
                {
                    symbol = new SymbolResult(address, kv.Key);
                    return true;
                }

            var module = address > 0x10000 ? session.ModuleAt(address) : null;
            if (module != null)
            {
                symbol = new SymbolResult(address, $"{module.Name}+{address - module.BaseAddress:X}");
                return true;
            }
            symbol = default;
            return false;
        }
    }
}
