using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Kasif.Core.Disassembly;
using Kasif.Core.Processes;
using static Kasif.Core.Native.Win32;

namespace Kasif.Core.Debugging;

public enum WatchKind
{

    Write,

    Access,

    Execute,
}


public sealed class AccessHit
{
    public ulong InstructionAddress { get; init; }
    public string Instruction { get; set; } = "";
    public string Location { get; set; } = "";
    public int Count;
    public RegisterSnapshot Registers { get; set; } = new();
}

public sealed record RegisterSnapshot
{
    public ulong Rax, Rbx, Rcx, Rdx, Rsi, Rdi, Rbp, Rsp, R8, R9, R10, R11, R12, R13, R14, R15, Rip;

    public override string ToString() =>
        $"RAX={Rax:X16} RBX={Rbx:X16} RCX={Rcx:X16} RDX={Rdx:X16}\n" +
        $"RSI={Rsi:X16} RDI={Rdi:X16} RBP={Rbp:X16} RSP={Rsp:X16}\n" +
        $"R8 ={R8:X16} R9 ={R9:X16} R10={R10:X16} R11={R11:X16}\n" +
        $"R12={R12:X16} R13={R13:X16} R14={R14:X16} R15={R15:X16}\n" +
        $"RIP={Rip:X16}";
}


public sealed unsafe class HardwareBreakpointDebugger : IDisposable
{
    // x64 CONTEXT yerleşimi (winnt.h)
    private const int ContextSize = 1232;
    private const int OffContextFlags = 0x30, OffEFlags = 0x44;
    private const int OffDr0 = 0x48, OffDr6 = 0x68, OffDr7 = 0x70;
    private const int OffRax = 0x78, OffRip = 0xF8;
    private const uint CONTEXT_AMD64 = 0x00100000;
    private const uint CONTEXT_CONTROL = CONTEXT_AMD64 | 0x1;
    private const uint CONTEXT_INTEGER = CONTEXT_AMD64 | 0x2;
    private const uint CONTEXT_DEBUG_REGISTERS = CONTEXT_AMD64 | 0x10;

    private readonly ProcessSession _session;
    private readonly Disassembler _disassembler;
    private readonly ConcurrentDictionary<int, nint> _threads = new();
    private readonly ConcurrentDictionary<ulong, AccessHit> _hits = new();
    private Thread? _loop;
    private volatile bool _stop;
    private ulong _address;
    private int _size;
    private WatchKind _kind;
    private bool _initialBreakSeen;

    public event Action<AccessHit, bool>? HitRecorded; // (hit, yeni mi)
    public event Action<string>? Error;

    public bool IsRunning => _loop is { IsAlive: true };
    public IReadOnlyCollection<AccessHit> Hits => _hits.Values.ToList();

    public HardwareBreakpointDebugger(ProcessSession session)
    {
        _session = session;
        _disassembler = new Disassembler(session);
    }

    public void Start(ulong address, int size, WatchKind kind)
    {
        if (IsRunning) throw new InvalidOperationException("Hata ayıklayıcı zaten çalışıyor.");
        if (!_session.Memory.Is64Bit) throw new NotSupportedException("Şimdilik yalnızca 64 bit process'ler destekleniyor.");
        if (size is not (1 or 2 or 4 or 8)) throw new ArgumentException("Boyut 1, 2, 4 veya 8 olmalı.");
        if (address % (ulong)size != 0) throw new ArgumentException($"Adres {size} bayta hizalı olmalı.");

        _address = address;
        _size = size;
        _kind = kind;
        _stop = false;
        _hits.Clear();
        _initialBreakSeen = false;

        var started = new ManualResetEventSlim();
        Exception? startError = null;
        // Windows'ta debug olayları yalnızca DebugActiveProcess'i çağıran thread'e gelir
        _loop = new Thread(() =>
        {
            try
            {
                if (!DebugActiveProcess(_session.Process.Id))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Process'e hata ayıklayıcı bağlanamadı (başka bir debugger bağlı olabilir).");
                DebugSetProcessKillOnExit(false);
            }
            catch (Exception ex)
            {
                startError = ex;
                started.Set();
                return;
            }
            started.Set();
            DebugLoop();
        }) { IsBackground = true, Name = "Kaşif hata ayıklayıcı" };
        _loop.Start();
        started.Wait();
        if (startError != null) throw startError;
    }

    public void Stop()
    {
        _stop = true;
        _loop?.Join(3000);
    }

    private void DebugLoop()
    {
        var pid = _session.Process.Id;
        try
        {
            while (!_stop)
            {
                if (!WaitForDebugEvent(out var ev, 100)) continue;
                var status = DBG_CONTINUE;

                switch (ev.dwDebugEventCode)
                {
                    case CREATE_PROCESS_DEBUG_EVENT:
                    {
                        var hFile = *(nint*)ev.u;
                        if (hFile != 0) CloseHandle(hFile);
                        // Mevcut tüm thread'lere breakpoint koy
                        foreach (var tid in ProcessService.GetThreadIds(pid)) AddThread(tid);
                        break;
                    }
                    case CREATE_THREAD_DEBUG_EVENT:
                        AddThread(ev.dwThreadId);
                        break;
                    case EXIT_THREAD_DEBUG_EVENT:
                        if (_threads.TryRemove(ev.dwThreadId, out var h)) CloseHandle(h);
                        break;
                    case LOAD_DLL_DEBUG_EVENT:
                    {
                        var hFile = *(nint*)ev.u;
                        if (hFile != 0) CloseHandle(hFile);
                        break;
                    }
                    case EXIT_PROCESS_DEBUG_EVENT:
                        _stop = true;
                        break;
                    case EXCEPTION_DEBUG_EVENT:
                    {
                        var code = *(uint*)ev.u;
                        var exceptionAddress = *(ulong*)(ev.u + 16);
                        if (code == EXCEPTION_SINGLE_STEP && HandleSingleStep(ev.dwThreadId, exceptionAddress))
                            status = DBG_CONTINUE;
                        else if (code == EXCEPTION_BREAKPOINT && !_initialBreakSeen && (_initialBreakSeen = true))
                            status = DBG_CONTINUE; // bağlanırken gelen ilk breakpoint
                        else
                            status = DBG_EXCEPTION_NOT_HANDLED; //  kendi istisnaları
                        break;
                    }
                }
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
            }
        }
        catch (Exception ex)
        {
            Error?.Invoke(ex.Message);
        }
        finally
        {
            foreach (var (tid, h) in _threads)
            {
                SetDebugRegisters(h, clear: true);
                CloseHandle(h);
            }
            _threads.Clear();
            DebugActiveProcessStop(pid);
        }
    }

    private void AddThread(int tid)
    {
        if (_threads.ContainsKey(tid)) return;
        var h = OpenThread(THREAD_ALL_ACCESS, false, tid);
        if (h == 0) return;
        _threads[tid] = h;
        SetDebugRegisters(h, clear: false);
    }

    private bool HandleSingleStep(int tid, ulong exceptionAddress)
    {
        if (!_threads.TryGetValue(tid, out var h))
        {
            AddThread(tid);
            if (!_threads.TryGetValue(tid, out h)) return false;
        }

        var ctx = AllocContext();
        try
        {
            *(uint*)(ctx + OffContextFlags) = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
            if (!GetThreadContext(h, ctx)) return false;
            var dr6 = *(ulong*)(ctx + OffDr6);
            if ((dr6 & 0x1) == 0) return false; // bizim DR0 değil

            var rip = *(ulong*)(ctx + OffRip);
            // Veri breakpoint'i komuttan SONRA tetiklenir; önceki komutu bul
            var instrAddress = _kind == WatchKind.Execute ? rip : _disassembler.FindPreviousInstruction(rip);

            var isNew = false;
            var hit = _hits.GetOrAdd(instrAddress, a =>
            {
                isNew = true;
                var line = _disassembler.DisassembleOne(a);
                return new AccessHit
                {
                    InstructionAddress = a,
                    Instruction = line?.Text ?? "??",
                    Location = _session.Describe(a),
                };
            });
            Interlocked.Increment(ref hit.Count);
            hit.Registers = ReadRegisters(ctx);
            HitRecorded?.Invoke(hit, isNew);

            // DR6'yı temizle; Execute breakpoint'inde aynı komutta takılmamak için Resume Flag (RF) koy
            *(ulong*)(ctx + OffDr6) = 0;
            if (_kind == WatchKind.Execute) *(uint*)(ctx + OffEFlags) |= 0x10000;
            *(uint*)(ctx + OffContextFlags) = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
            SetThreadContext(h, ctx);
            _ = exceptionAddress;
            return true;
        }
        finally { NativeMemory.AlignedFree(ctx); }
    }

    private void SetDebugRegisters(nint hThread, bool clear)
    {
        var ctx = AllocContext();
        try
        {
            SuspendThread(hThread);
            *(uint*)(ctx + OffContextFlags) = CONTEXT_DEBUG_REGISTERS;
            if (!GetThreadContext(hThread, ctx)) { ResumeThread(hThread); return; }
            var dr7 = *(ulong*)(ctx + OffDr7);
            // DR0 için alanları temizle: L0 (bit 0), RW0 (bit 16-17), LEN0 (bit 18-19)
            dr7 &= ~(0x1UL | (0xFUL << 16));
            if (!clear)
            {
                ulong rw = _kind switch { WatchKind.Execute => 0b00, WatchKind.Write => 0b01, _ => 0b11 };
                ulong len = _kind == WatchKind.Execute ? 0UL : _size switch { 1 => 0b00UL, 2 => 0b01UL, 8 => 0b10UL, _ => 0b11UL };
                dr7 |= 0x1UL | (rw << 16) | (len << 18);
                *(ulong*)(ctx + OffDr0) = _address;
            }
            else *(ulong*)(ctx + OffDr0) = 0;
            *(ulong*)(ctx + OffDr7) = dr7;
            SetThreadContext(hThread, ctx);
            ResumeThread(hThread);
        }
        finally { NativeMemory.AlignedFree(ctx); }
    }

    private static byte* AllocContext()
    {
        var p = (byte*)NativeMemory.AlignedAlloc(ContextSize, 16);
        NativeMemory.Clear(p, ContextSize);
        return p;
    }

    private static RegisterSnapshot ReadRegisters(byte* ctx)
    {
        var r = (ulong*)(ctx + OffRax); // Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi, R8..R15, Rip
        return new RegisterSnapshot
        {
            Rax = r[0], Rcx = r[1], Rdx = r[2], Rbx = r[3], Rsp = r[4], Rbp = r[5], Rsi = r[6], Rdi = r[7],
            R8 = r[8], R9 = r[9], R10 = r[10], R11 = r[11], R12 = r[12], R13 = r[13], R14 = r[14], R15 = r[15],
            Rip = r[16],
        };
    }

    public void Dispose() => Stop();
}
