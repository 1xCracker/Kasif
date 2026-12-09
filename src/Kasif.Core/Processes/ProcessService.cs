using System.Diagnostics;
using System.Runtime.InteropServices;
using static Kasif.Core.Native.Win32;

namespace Kasif.Core.Processes;

public sealed record ProcessInfo(int Id, string Name, string? WindowTitle)
{
    public string Display => string.IsNullOrEmpty(WindowTitle)
        ? $"{Id:X8} - {Name}"
        : $"{Id:X8} - {Name}  [{WindowTitle}]";
}

public sealed record ModuleInfo(string Name, string Path, ulong BaseAddress, uint Size)
{
    public ulong End => BaseAddress + Size;
    public bool Contains(ulong address) => address >= BaseAddress && address < End;
}

public static class ProcessService
{
    public static IReadOnlyList<ProcessInfo> GetProcesses(bool windowsOnly = false)
    {
        var list = new List<ProcessInfo>();
        var self = Environment.ProcessId;
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (p.Id is 0 or 4 || p.Id == self) continue;
                string? title = null;
                try { title = p.MainWindowTitle; } catch { /* erişim yok */ }
                if (windowsOnly && string.IsNullOrEmpty(title)) continue;
                list.Add(new ProcessInfo(p.Id, p.ProcessName + ".exe", title));
            }
        }
        return list.OrderByDescending(p => p.Id).ToList();
    }

    public static IReadOnlyList<ModuleInfo> GetModules(int pid)
    {
        var result = new List<ModuleInfo>();
        var snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap == -1) return result;
        try
        {
            var entry = new MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf<MODULEENTRY32W>() };
            if (!Module32FirstW(snap, ref entry)) return result;
            do
            {
                result.Add(new ModuleInfo(entry.szModule, entry.szExePath, (ulong)entry.modBaseAddr, entry.modBaseSize));
            } while (Module32NextW(snap, ref entry));
        }
        finally { CloseHandle(snap); }
        return result;
    }

    public static IReadOnlyList<int> GetThreadIds(int pid)
    {
        var result = new List<int>();
        var snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == -1) return result;
        try
        {
            var entry = new THREADENTRY32 { dwSize = (uint)Marshal.SizeOf<THREADENTRY32>() };
            if (!Thread32First(snap, ref entry)) return result;
            do
            {
                if (entry.th32OwnerProcessID == pid) result.Add((int)entry.th32ThreadID);
            } while (Thread32Next(snap, ref entry));
        }
        finally { CloseHandle(snap); }
        return result;
    }
}
