using System.Text;
using Kasif.Core.Assembly;
using Kasif.Core.Memory;
using Kasif.Core.Processes;
using Kasif.Core.Scanning;
using MoonSharp.Interpreter;
using LuaTable = MoonSharp.Interpreter.Table;

namespace Kasif.Core.Scripting;



public sealed class LuaEngine
{
    private readonly Func<ProcessSession?> _session;
    private readonly Script _script;
    private readonly Dictionary<string, AutoAssemblerState> _aaStates = new();

    public event Action<string>? Output;

    public LuaEngine(Func<ProcessSession?> session)
    {
        _session = session;
        _script = new Script(CoreModules.Preset_SoftSandbox | CoreModules.LoadMethods);
        _script.Options.DebugPrint = s => Output?.Invoke(s);
        Register();
    }

    public string Run(string code)
    {
        try
        {
            var result = _script.DoString(code);
            return result.IsNil() || result.IsVoid() ? "" : result.ToPrintString();
        }
        catch (InterpreterException ex)
        {
            throw new InvalidOperationException(ex.DecoratedMessage ?? ex.Message, ex);
        }
    }

    private ProcessSession S => _session() ?? throw new ScriptRuntimeException("Önce bir process açın.");

    private ulong Addr(DynValue v) => v.Type switch
    {
        DataType.Number => (ulong)v.Number,
        DataType.String => S.Resolve(v.String),
        _ => throw new ScriptRuntimeException("Adres sayı ya da metin olmalı."),
    };

    private void Register()
    {
        var g = _script.Globals;

        // ---- Okuma ----
        g["readBytes"] = (Func<DynValue, int, LuaTable?>)((a, n) =>
        {
            var b = S.Memory.ReadBytes(Addr(a), n);
            if (b == null) return null;
            var t = new LuaTable(_script);
            foreach (var x in b) t.Append(DynValue.NewNumber(x));
            return t;
        });
        g["readByte"] = (Func<DynValue, double?>)(a => S.Memory.ReadValue<byte>(Addr(a)));
        g["readSmallInteger"] = (Func<DynValue, double?>)(a => S.Memory.ReadValue<short>(Addr(a)));
        g["readInteger"] = (Func<DynValue, double?>)(a => S.Memory.ReadValue<int>(Addr(a)));
        g["readQword"] = (Func<DynValue, double?>)(a => S.Memory.ReadValue<long>(Addr(a)));
        g["readPointer"] = (Func<DynValue, double?>)(a => S.Memory.ReadPointer(Addr(a)));
        g["readFloat"] = (Func<DynValue, double?>)(a => S.Memory.ReadValue<float>(Addr(a)));
        g["readDouble"] = (Func<DynValue, double?>)(a => S.Memory.ReadValue<double>(Addr(a)));
        g["readString"] = (Func<DynValue, int?, bool?, string?>)((a, max, wide) =>
            S.Memory.ReadString(Addr(a), max ?? 256, wide ?? false));

        // ---- Yazma ----
        g["writeBytes"] = (Func<DynValue, LuaTable, bool>)((a, t) =>
            S.Memory.Write(Addr(a), t.Values.Select(v => (byte)v.Number).ToArray()));
        g["writeByte"] = (Func<DynValue, double, bool>)((a, v) => S.Memory.WriteValue(Addr(a), (byte)(long)v));
        g["writeSmallInteger"] = (Func<DynValue, double, bool>)((a, v) => S.Memory.WriteValue(Addr(a), (short)(long)v));
        g["writeInteger"] = (Func<DynValue, double, bool>)((a, v) => S.Memory.WriteValue(Addr(a), (int)(long)v));
        g["writeQword"] = (Func<DynValue, double, bool>)((a, v) => S.Memory.WriteValue(Addr(a), (long)v));
        g["writeFloat"] = (Func<DynValue, double, bool>)((a, v) => S.Memory.WriteValue(Addr(a), (float)v));
        g["writeDouble"] = (Func<DynValue, double, bool>)((a, v) => S.Memory.WriteValue(Addr(a), v));
        g["writeString"] = (Func<DynValue, string, bool?, bool>)((a, s, wide) =>
            S.Memory.Write(Addr(a), (wide ?? false) ? Encoding.Unicode.GetBytes(s) : Encoding.UTF8.GetBytes(s)));

        // ---- Semboller ve adresler ----
        g["getAddress"] = (Func<string, double>)(s => S.Resolve(s));
        g["getAddressSafe"] = (Func<string, double?>)(s => S.TryResolve(s, out var a) ? a : null);
        g["registerSymbol"] = (Action<string, DynValue>)((n, a) => S.Symbols[n] = Addr(a));
        g["unregisterSymbol"] = (Action<string>)(n => S.Symbols.TryRemove(n, out _));
        g["getOpenedProcessID"] = (Func<double>)(() => S.Process.Id);
        g["getModuleSize"] = (Func<string, double?>)(n => S.FindModule(n)?.Size);
        g["targetIs64Bit"] = (Func<bool>)(() => S.Memory.Is64Bit);

        // ---- Bellek ----
        g["allocateMemory"] = (Func<double, DynValue, double>)((size, near) =>
            near.IsNil() ? S.Memory.Allocate((ulong)size) : S.Memory.AllocateNear(Addr(near), (ulong)size));
        g["deAlloc"] = (Func<DynValue, bool>)(a => S.Memory.Free(Addr(a)));

        // ---- Auto Assembler ----
        g["autoAssemble"] = (Func<string, bool?, string?, DynValue>)((script, disable, id) =>
        {
            var key = id ?? script.GetHashCode().ToString();
            if (!_aaStates.TryGetValue(key, out var state)) _aaStates[key] = state = new AutoAssemblerState();
            try
            {
                new AutoAssembler(S).Execute(script, !(disable ?? false), state);
                return DynValue.True;
            }
            catch (Exception ex)
            {
                return DynValue.NewTuple(DynValue.False, DynValue.NewString(ex.Message));
            }
        });

        // ---- AOB tarama ----
        g["AOBScan"] = (Func<string, LuaTable>)(pattern =>
        {
            var aob = AobPattern.Parse(pattern);
            var t = new LuaTable(_script);
            foreach (var r in S.Memory.EnumerateRegions().Where(r => r.IsReadable && !r.IsMapped))
            {
                if (r.Size > 512UL * 1024 * 1024) continue;
                var buf = new byte[r.Size];
                if (!S.Memory.Read(r.BaseAddress, buf)) continue;
                foreach (var off in aob.FindAll(buf, 1))
                    t.Append(DynValue.NewString((r.BaseAddress + (ulong)off).ToString("X")));
            }
            return t;
        });

        // ---- Yardımcılar ----
        g["sleep"] = (Action<int>)(ms => Thread.Sleep(ms));
        g["showMessage"] = (Action<string>)(s => Output?.Invoke(s));
        g["string_hex"] = (Func<double, string>)(v => ((ulong)v).ToString("X"));
    }
}
