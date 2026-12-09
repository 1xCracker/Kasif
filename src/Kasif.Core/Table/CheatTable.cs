using System.Text.Json;
using System.Text.Json.Serialization;
using Kasif.Core.Processes;
using Kasif.Core.Scanning;
using ValueType = Kasif.Core.Scanning.ValueType;

namespace Kasif.Core.Table;

public sealed class CheatEntry
{
    public string Description { get; set; } = "Açıklama yok";
    public string AddressExpression { get; set; } = "";
    public ValueType Type { get; set; } = ValueType.Int32;
    public int StringLength { get; set; } = 32;
    public bool ShowAsHex { get; set; }
    public bool Frozen { get; set; }
    public string? FrozenValue { get; set; }
    public string? Script { get; set; }

    [JsonIgnore] public bool IsScript => !string.IsNullOrWhiteSpace(Script);

    public int ByteSize => Type.IsNumeric() ? Type.Size()
        : Type == ValueType.UnicodeString ? StringLength * 2 : StringLength;

    public string ReadValue(ProcessSession session)
    {
        if (IsScript) return Frozen ? "<etkin>" : "<betik>";
        if (!session.TryResolve(AddressExpression, out var address)) return "??";
        var bytes = new byte[ByteSize];
        return session.Memory.Read(address, bytes) ? ValueTypes.Format(Type, bytes, ShowAsHex) : "??";
    }

    public bool WriteValue(ProcessSession session, string value)
    {
        if (!session.TryResolve(AddressExpression, out var address)) return false;
        var bytes = ValueTypes.ToBytes(Type, value, ShowAsHex);
        if (!Type.IsNumeric() && Type != ValueType.ByteArray)
            bytes = [.. bytes, .. new byte[Type == ValueType.UnicodeString ? 2 : 1]]; // sonlandırıcı
        return session.Memory.Write(address, bytes);
    }
}

public sealed class CheatTableFile
{
    public string Format { get; set; } = "Kasif.Table/1";
    public string? ProcessName { get; set; }
    public List<CheatEntry> Entries { get; set; } = [];

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Options));

    public static CheatTableFile Load(string path) =>
        JsonSerializer.Deserialize<CheatTableFile>(File.ReadAllText(path), Options)
        ?? throw new InvalidDataException("Tablo dosyası okunamadı.");
}
