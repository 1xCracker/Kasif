using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Kasif.Core.Scanning;

public enum ValueType
{
    Byte,
    Int16,
    Int32,
    Int64,
    Float,
    Double,
    String,
    UnicodeString,
    ByteArray,
}

public enum ScanCompare
{
    Exact,
    Bigger,
    Smaller,
    Between,
    Unknown,
    Increased,
    Decreased,
    IncreasedBy,
    DecreasedBy,
    Changed,
    Unchanged,
}

public static class ValueTypes
{
    public static readonly ValueType[] All = Enum.GetValues<ValueType>();

    public static string DisplayName(this ValueType t) => t switch
    {
        ValueType.Byte => "Byte",
        ValueType.Int16 => "2 Bayt",
        ValueType.Int32 => "4 Bayt",
        ValueType.Int64 => "8 Bayt",
        ValueType.Float => "Float",
        ValueType.Double => "Double",
        ValueType.String => "Metin (ASCII/UTF-8)",
        ValueType.UnicodeString => "Metin (Unicode)",
        ValueType.ByteArray => "Bayt dizisi (AoB)",
        _ => t.ToString(),
    };

    public static string DisplayName(this ScanCompare c) => c switch
    {
        ScanCompare.Exact => "Tam değer",
        ScanCompare.Bigger => "Şundan büyük",
        ScanCompare.Smaller => "Şundan küçük",
        ScanCompare.Between => "Arasında",
        ScanCompare.Unknown => "Bilinmeyen başlangıç değeri",
        ScanCompare.Increased => "Arttı",
        ScanCompare.Decreased => "Azaldı",
        ScanCompare.IncreasedBy => "Şu kadar arttı",
        ScanCompare.DecreasedBy => "Şu kadar azaldı",
        ScanCompare.Changed => "Değişti",
        ScanCompare.Unchanged => "Değişmedi",
        _ => c.ToString(),
    };

    public static bool NeedsValue(this ScanCompare c) =>
        c is ScanCompare.Exact or ScanCompare.Bigger or ScanCompare.Smaller or ScanCompare.Between
            or ScanCompare.IncreasedBy or ScanCompare.DecreasedBy;

    public static bool NeedsPrevious(this ScanCompare c) =>
        c is ScanCompare.Increased or ScanCompare.Decreased or ScanCompare.IncreasedBy or ScanCompare.DecreasedBy
            or ScanCompare.Changed or ScanCompare.Unchanged;

    public static bool IsNumeric(this ValueType t) => t is not (ValueType.String or ValueType.UnicodeString or ValueType.ByteArray);

    /// <summary>Sayısal türlerin bayt boyutu; değişken boyutlularda 0.</summary>
    public static int Size(this ValueType t) => t switch
    {
        ValueType.Byte => 1,
        ValueType.Int16 => 2,
        ValueType.Int32 => 4,
        ValueType.Int64 => 8,
        ValueType.Float => 4,
        ValueType.Double => 8,
        _ => 0,
    };

    /// <summary>Kullanıcının yazdığı değeri hedef belleğe yazılacak baytlara çevirir.</summary>
    public static byte[] ToBytes(ValueType type, string text, bool hex = false)
    {
        text = text.Trim();
        var style = hex ? NumberStyles.HexNumber : NumberStyles.Integer;
        var ci = CultureInfo.InvariantCulture;
        if (hex && text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) text = text[2..];

        switch (type)
        {
            case ValueType.Byte:
                return [(byte)ParseInteger(text, style, ci)];
            case ValueType.Int16:
                return BitConverter.GetBytes((short)ParseInteger(text, style, ci));
            case ValueType.Int32:
                return BitConverter.GetBytes((int)ParseInteger(text, style, ci));
            case ValueType.Int64:
                return BitConverter.GetBytes(ParseInteger(text, style, ci));
            case ValueType.Float:
                return BitConverter.GetBytes(float.Parse(NormalizeDecimal(text), ci));
            case ValueType.Double:
                return BitConverter.GetBytes(double.Parse(NormalizeDecimal(text), ci));
            case ValueType.String:
                return Encoding.UTF8.GetBytes(text);
            case ValueType.UnicodeString:
                return Encoding.Unicode.GetBytes(text);
            case ValueType.ByteArray:
                return AobPattern.Parse(text).Bytes;
            default:
                throw new ArgumentOutOfRangeException(nameof(type));
        }
    }

    private static long ParseInteger(string text, NumberStyles style, CultureInfo ci) =>
        style == NumberStyles.HexNumber
            ? (long)ulong.Parse(text, style, ci)
            : text.StartsWith('-') ? long.Parse(text, style, ci) : (long)ulong.Parse(text, style, ci);

    /// <summary>Türkçe klavyede "1,5" yazılabilsin diye virgülü noktaya çevirir.</summary>
    public static string NormalizeDecimal(string text) => text.Trim().Replace(',', '.');

    /// <summary>Ondalık basamak sayısı: CE'nin "yuvarlanmış" float karşılaştırması için.</summary>
    public static int DecimalPlaces(string text)
    {
        text = NormalizeDecimal(text);
        var dot = text.IndexOf('.');
        return dot < 0 ? 0 : text.Length - dot - 1;
    }

    public static string Format(ValueType type, ReadOnlySpan<byte> data, bool hex = false)
    {
        var ci = CultureInfo.InvariantCulture;
        if (type.IsNumeric() && data.Length < type.Size()) return "??";
        return type switch
        {
            ValueType.Byte => hex ? data[0].ToString("X2") : data[0].ToString(ci),
            ValueType.Int16 => hex ? BinaryPrimitives.ReadUInt16LittleEndian(data).ToString("X") : BinaryPrimitives.ReadInt16LittleEndian(data).ToString(ci),
            ValueType.Int32 => hex ? BinaryPrimitives.ReadUInt32LittleEndian(data).ToString("X") : BinaryPrimitives.ReadInt32LittleEndian(data).ToString(ci),
            ValueType.Int64 => hex ? BinaryPrimitives.ReadUInt64LittleEndian(data).ToString("X") : BinaryPrimitives.ReadInt64LittleEndian(data).ToString(ci),
            ValueType.Float => BinaryPrimitives.ReadSingleLittleEndian(data).ToString("0.#####", ci),
            ValueType.Double => BinaryPrimitives.ReadDoubleLittleEndian(data).ToString("0.##########", ci),
            ValueType.String => Printable(Encoding.UTF8.GetString(data)),
            ValueType.UnicodeString => Printable(Encoding.Unicode.GetString(data)),
            ValueType.ByteArray => Convert.ToHexString(data).Chunk(2).Select(c => new string(c)).Aggregate((a, b) => a + " " + b),
            _ => "",
        };
    }

    private static string Printable(string s)
    {
        var zero = s.IndexOf('\0');
        if (zero >= 0) s = s[..zero];
        return new string(s.Select(c => char.IsControl(c) ? '.' : c).ToArray());
    }
}

/// <summary>"48 8B ?? 05 ? 90" biçiminde joker karakterli bayt deseni.</summary>
public sealed class AobPattern
{
    public byte[] Bytes { get; }
    public bool[] Mask { get; } // true = karşılaştır, false = joker

    private AobPattern(byte[] bytes, bool[] mask) { Bytes = bytes; Mask = mask; }

    public int Length => Bytes.Length;

    public static AobPattern Parse(string text)
    {
        var parts = text.Replace(",", " ").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        // Boşluksuz yazılmışsa ("488B05") ikişer ikişer böl
        if (parts.Length == 1 && parts[0].Length > 2)
            parts = parts[0].Chunk(2).Select(c => new string(c)).ToArray();

        var bytes = new byte[parts.Length];
        var mask = new bool[parts.Length];
        for (var i = 0; i < parts.Length; i++)
        {
            var p = parts[i];
            if (p.All(c => c is '?' or '*' or 'x' or 'X'))
                continue;
            bytes[i] = byte.Parse(p, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            mask[i] = true;
        }
        if (bytes.Length == 0) throw new FormatException("Boş bayt deseni");
        return new AobPattern(bytes, mask);
    }

    public bool IsMatch(ReadOnlySpan<byte> data)
    {
        if (data.Length < Bytes.Length) return false;
        for (var i = 0; i < Bytes.Length; i++)
            if (Mask[i] && data[i] != Bytes[i]) return false;
        return true;
    }

    /// <summary>İlk sabit baytı bulup hızlıca atlayarak tüm eşleşmelerin ofsetlerini döner.</summary>
    public List<int> FindAll(ReadOnlySpan<byte> data, int alignment)
    {
        var matches = new List<int>();
        var anchor = Array.IndexOf(Mask, true);
        if (anchor < 0)
        {
            for (var i = 0; i + Length <= data.Length; i += alignment) matches.Add(i);
            return matches;
        }
        var anchorByte = Bytes[anchor];
        var pos = 0;
        while (pos + Length <= data.Length)
        {
            var idx = data[(pos + anchor)..].IndexOf(anchorByte);
            if (idx < 0) break;
            var start = pos + idx;
            if (start + Length > data.Length) break;
            if (start % alignment == 0 && IsMatch(data[start..])) matches.Add(start);
            pos = start + 1;
        }
        return matches;
    }
}
