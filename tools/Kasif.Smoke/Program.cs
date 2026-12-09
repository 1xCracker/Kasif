using System.Diagnostics;
using Kasif.Core.Assembly;
using Kasif.Core.Debugging;
using Kasif.Core.Disassembly;
using Kasif.Core.Memory;
using Kasif.Core.Pointers;
using Kasif.Core.Processes;
using Kasif.Core.Scanning;
using Kasif.Core.Scripting;
using ValueType = Kasif.Core.Scanning.ValueType;

var targetExe = args.Length > 0 ? args[0] : throw new ArgumentException("Test hedefinin exe yolunu verin.");
var workDir = Path.Combine(Path.GetTempPath(), "kasif-smoke-" + Guid.NewGuid().ToString("N")[..8]);
Directory.CreateDirectory(workDir);

var target = Process.Start(new ProcessStartInfo(targetExe, "--auto")
{
    WorkingDirectory = workDir, UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true,
})!;
var lastLine = "";
target.OutputDataReceived += (_, e) => { if (e.Data != null) lastLine = e.Data; };
target.BeginOutputReadLine();
Thread.Sleep(1500);

var failures = 0;
void Check(bool ok, string what)
{
    Console.WriteLine($"{(ok ? "[OK]  " : "[HATA]")} {what}");
    if (!ok) failures++;
}
void Send(string cmd)
{
    File.WriteAllText(Path.Combine(workDir, "cmd.txt"), cmd);
    var sw = Stopwatch.StartNew();
    while (File.Exists(Path.Combine(workDir, "cmd.txt")) && sw.ElapsedMilliseconds < 3000) Thread.Sleep(20);
    Thread.Sleep(300);
}

try
{
    var info = new ProcessInfo(target.Id, "Kasif.TestTarget.exe", null);
    using var session = new ProcessSession(info, new WinApiMemory(target.Id));
    Check(session.Memory.Is64Bit, $"Process açıldı (PID {target.Id}, 64 bit, {session.Modules.Count} modül)");

    var scanner = new MemoryScanner(session.Memory);

    // ---- 1. Tam değer taraması: can ----
    var r = scanner.FirstScan(new ScanOptions { Type = ValueType.Int32, Value1 = "100" }, null, default);
    Console.WriteLine($"       İlk tarama (100): {r.Count:N0} sonuç, {r.Elapsed.TotalMilliseconds:N0} ms");
    Send("h");
    r = scanner.NextScan(r, new ScanOptions { Type = ValueType.Int32, Value1 = "93" }, null, default);
    Send("h");
    r = scanner.NextScan(r, new ScanOptions { Type = ValueType.Int32, Value1 = "86" }, null, default);
    Check(r.Count is >= 1 and <= 5, $"Sonraki taramalar (93, 86): {r.Count} sonuç");
    var health = r.GetAddress(0);

    // ---- 2. Değer yazma ----
    session.Memory.WriteValue(health, 500);
    Thread.Sleep(400);
    Check(lastLine.Contains("Can:  500"), $"Can 500 yazıldı → hedef çıktısı: '{lastLine.Trim()}'");

    // ---- 3. Float + 'arttı' ----
    var f = scanner.FirstScan(new ScanOptions { Type = ValueType.Float, Value1 = "12,5" }, null, default);
    Send("g");
    f = scanner.NextScan(f, new ScanOptions { Type = ValueType.Float, Compare = ScanCompare.Increased }, null, default);
    f = scanner.NextScan(f, new ScanOptions { Type = ValueType.Float, Value1 = "15" }, null, default);
    Check(f.Count >= 1, $"Float tarama (12,5 → arttı → 15): {f.Count} sonuç");

    // ---- 4. Bilinmeyen başlangıç değeri + azaldı ----
    var u = scanner.FirstScan(new ScanOptions { Type = ValueType.Int32, Compare = ScanCompare.Unknown }, null, default);
    Console.WriteLine($"       Bilinmeyen değer: {u.Count:N0} aday, {u.Elapsed.TotalMilliseconds:N0} ms");
    Send("h");
    u = scanner.NextScan(u, new ScanOptions { Type = ValueType.Int32, Compare = ScanCompare.Decreased }, null, default);
    Send("h");
    u = scanner.NextScan(u, new ScanOptions { Type = ValueType.Int32, Compare = ScanCompare.DecreasedBy, Value1 = "7" }, null, default);
    var containsHealth = Enumerable.Range(0, (int)Math.Min(u.Count, 100000)).Any(i => u.GetAddress(i) == health);
    Check(containsHealth, $"Bilinmeyen → azaldı → 7 azaldı: {u.Count:N0} sonuç, can adresi içinde");

    // ---- 5. Unicode metin taraması ----
    var s = scanner.FirstScan(new ScanOptions { Type = ValueType.UnicodeString, Value1 = "Kahraman" }, null, default);
    Check(s.Count >= 1, $"Unicode metin taraması 'Kahraman': {s.Count} sonuç");

    // ---- 6. Adres ifadeleri ----
    var main = session.MainModule!;
    Check(session.Resolve($"{main.Name}+10") == main.BaseAddress + 0x10, $"Adres ifadesi '{main.Name}+10'");

    // ---- 7. Disassembler ----
    var clr = session.FindModule("coreclr.dll")!;
    var dis = new Disassembler(session).Disassemble(clr.BaseAddress + 0x1000, 4);
    Check(dis.Count == 4, "Disassembler (coreclr.dll+1000):");
    foreach (var l in dis) Console.WriteLine($"       {l.AddressText,-22} {l.Bytes,-24} {l.Text}");

    // ---- 8. Auto Assembler ----
    var script = $$"""
        [ENABLE]
        alloc(newmem,$1000)
        label(data)
        registersymbol(data)
        define(hp,{{health:X}})
        newmem:
          mov rcx,hp
          mov dword ptr [rcx],3E7      // CE gibi onaltılık: 999
          mov rax,data
          mov dword ptr [rax],#1234    // onluk
          ret
        data:
          dd 0
        createthread(newmem)
        [DISABLE]
        unregistersymbol(data)
        dealloc(newmem)
        """;
    var aa = new AutoAssembler(session);
    var state = new AutoAssemblerState();
    aa.Execute(script, true, state);
    Thread.Sleep(500);
    var dataAddr = session.Symbols["data"];
    Check(session.Memory.ReadValue<int>(health) == 999 && session.Memory.ReadValue<int>(dataAddr) == 1234,
        $"Auto Assembler: alloc/label/define/registersymbol/createthread (can={session.Memory.ReadValue<int>(health)}, data={session.Memory.ReadValue<int>(dataAddr)})");
    aa.Execute(script, false, state);
    Check(!session.Symbols.ContainsKey("data") && state.Allocs.Count == 0, "Auto Assembler [DISABLE]: unregistersymbol + dealloc");

    // ---- 9. Lua ----
    var lua = new LuaEngine(() => session);
    var luaOut = lua.Run($"writeInteger(0x{health:X}, 321) return readInteger('{health:X}')");
    Check(luaOut == "321", $"Lua writeInteger/readInteger → {luaOut}");

    // ---- 10. Pointer tarama ----
    var ps = new PointerScanner(session);
    var swp = Stopwatch.StartNew();
    var paths = ps.Scan(new PointerScanOptions { TargetAddress = health, MaxLevel = 4, MaxOffset = 0x800, MaxResults = 200 }, null, default);
    var validPaths = paths.Count(p => session.TryResolve(p.Expression, out var a) && a == health);
    Check(paths.Count == validPaths, $"Pointer tarama: {ps.PointerCount:N0} pointer, {paths.Count} yol ({swp.ElapsedMilliseconds} ms), hepsi doğrulandı: {validPaths}");
    foreach (var p in paths.Take(3)) Console.WriteLine($"       {p.Expression}");

    // ---- 11. Hata ayıklayıcı: bu adrese ne yazıyor ----
    using var dbg = new HardwareBreakpointDebugger(session);
    dbg.Start(health, 4, WatchKind.Write);
    Thread.Sleep(500);
    Send("h");
    Send("h");
    Thread.Sleep(500);
    dbg.Stop();
    var hits = dbg.Hits.ToList();
    Check(hits.Count >= 1, $"Ne yazıyor: {hits.Count} komut bulundu");
    foreach (var h in hits) Console.WriteLine($"       {h.Count}x  {h.Location}  {h.Instruction}");
    Send("h");
    Check(!target.HasExited, "Hata ayıklayıcı ayrıldıktan sonra hedef hâlâ çalışıyor");

    // ---- 12. Kod enjeksiyonu şablonu (CE iş akışı) ----
    if (hits.Count > 0)
    {
        var template = new Disassembler(session).CreateInjectionTemplate(hits[0].InstructionAddress);
        Console.WriteLine("       --- oluşturulan şablon ---");
        foreach (var l in template.Split('\n')) Console.WriteLine("       " + l.TrimEnd());
        // Hasar komutundan önce canı 1007 yap: hasar sonrası 1000 olmalı
        var injected = template.Replace("  // buraya kendi kodunuzu yazın", "  mov dword ptr [rax+10],#1007");
        var injState = new AutoAssemblerState();
        var origBytes = session.Memory.ReadBytes(hits[0].InstructionAddress, 8)!;
        aa.Execute(injected, true, injState);
        Send("h");
        var hpAfter = session.Memory.ReadValue<int>(health);
        Check(hpAfter == 1000, $"Enjeksiyon etkin: hasar sonrası can = {hpAfter} (beklenen 1000)");
        aa.Execute(injected, false, injState);
        var restored = session.Memory.ReadBytes(hits[0].InstructionAddress, 8)!;
        Send("h");
        Check(restored.SequenceEqual(origBytes) && session.Memory.ReadValue<int>(health) == 993,
            $"Enjeksiyon devre dışı: orijinal baytlar geri yazıldı, can = {session.Memory.ReadValue<int>(health)} (beklenen 993)");
    }
}
catch (Exception ex)
{
    Console.WriteLine("[HATA] Beklenmeyen istisna: " + ex);
    failures++;
}
finally
{
    if (!target.HasExited) target.Kill();
    try { Directory.Delete(workDir, true); } catch { }
}

Console.WriteLine(failures == 0 ? "\nTÜM TESTLER GEÇTİ" : $"\n{failures} TEST BAŞARISIZ");
return failures;
