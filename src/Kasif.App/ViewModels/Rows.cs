using CommunityToolkit.Mvvm.ComponentModel;
using Kasif.Core.Assembly;
using Kasif.Core.Processes;
using Kasif.Core.Scanning;
using Kasif.Core.Table;
using ValueType = Kasif.Core.Scanning.ValueType;

namespace Kasif.App.ViewModels;

/// <summary>Tarama sonuçları listesindeki satır.</summary>
public sealed partial class ResultRow(ulong address, string addressText, string previous) : ObservableObject
{
    public ulong Address { get; } = address;
    public string AddressText { get; } = addressText;
    public string Previous { get; } = previous;
    public bool IsStatic => AddressText.Contains('+');

    [ObservableProperty] private string _value = previous;
    [ObservableProperty] private bool _changed;
}

/// <summary>Adres tablosundaki satır: <see cref="CheatEntry"/> sarmalayıcısı.</summary>
public sealed partial class EntryRow : ObservableObject
{
    public CheatEntry Entry { get; }
    public AutoAssemblerState ScriptState { get; } = new();

    public EntryRow(CheatEntry entry) => Entry = entry;

    public string Description
    {
        get => Entry.Description;
        set { Entry.Description = value; OnPropertyChanged(); }
    }

    public string AddressExpression
    {
        get => Entry.IsScript ? "<betik>" : Entry.AddressExpression;
        set { Entry.AddressExpression = value; OnPropertyChanged(); }
    }

    public ValueType Type
    {
        get => Entry.Type;
        set { Entry.Type = value; OnPropertyChanged(); OnPropertyChanged(nameof(TypeText)); }
    }

    public string TypeText => Entry.IsScript ? "Auto Assembler" : Entry.Type.DisplayName();

    public bool IsScript => Entry.IsScript;

    /// <summary>İşaret kutusu: değeri dondurur ya da betiği etkinleştirir.</summary>
    public bool Active
    {
        get => Entry.Frozen;
        set
        {
            if (value == Entry.Frozen) return;
            // Dondurma/betik çalıştırma ana görünüm modelinde yapılır; başarısızsa işaret geri alınır
            if (Toggle != null && !Toggle(this, value))
            {
                OnPropertyChanged();
                return;
            }
            Entry.Frozen = value;
            OnPropertyChanged();
        }
    }

    public Func<EntryRow, bool, bool>? Toggle { get; set; }

    [ObservableProperty] private string _value = "";

    public void Refresh(ProcessSession? session)
    {
        Value = session == null ? "" : Entry.ReadValue(session);
    }

    public void NotifyAll()
    {
        OnPropertyChanged(string.Empty);
    }
}
