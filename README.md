# Kaşif

.NET 10 + WPF ile yazılmış bellek inceleme ve düzenleme aracı. Cheat Engine'in açık kaynak kodundan yararlanır:
Pascal (Lazarus) arayüz ve çekirdek C# ile yeniden yazıldı, kernel sürücüsü ise CE'nin C kaynağından derlenir.

> Yalnızca tek oyunculu oyunlarda ve kendi programlarınızda kullanın. Online oyunlardaki anti-cheat sistemleri
> bu tür araçları tespit eder ve hesabınız kapatılabilir.

## Özellikler

| Özellik | Dosya | CE'deki karşılığı |
|---|---|---|
| Değer tarama (tam, büyük/küçük, arasında, bilinmeyen, arttı/azaldı, değişti...) | `Scanning/MemoryScanner.cs` | `memscan.pas` |
| Türler: Byte, 2/4/8 bayt, Float, Double, metin (UTF-8/Unicode), bayt dizisi (`?? ` jokerli) | `Scanning/ValueTypes.cs` | |
| Adres tablosu, değer dondurma, `.kasif` tablo dosyası | `Table/` | `addresslist.pas` |
| Adres ifadeleri: `oyun.exe+1234`, `[[oyun.exe+10]+8]+4`, sembol adları | `Processes/ProcessSession.cs` | `addressparser.pas` |
| Disassembler (x86/x64) | `Disassembly/Disassembler.cs` | `disassembler.pas` (yerine Iced) |
| Auto Assembler: `[ENABLE]/[DISABLE]`, `alloc`, `label`, `define`, `aobscanmodule`, `registersymbol`, `assert`, `createthread`, `db`, `nop N` | `Assembly/AutoAssembler.cs` | `autoassembler.pas` (derleyici FASM) |
| Kod enjeksiyonu şablonu | `Disassembler.CreateInjectionTemplate` | "Code injection" şablonu |
| Pointer tarayıcı + yeni adrese göre süzme | `Pointers/PointerScanner.cs` | `pointerscannerfrm.pas` |
| "Bu adrese ne yazıyor / erişiyor", "bu komut çalışınca" (donanım breakpoint'leri) | `Debugging/HardwareBreakpointDebugger.cs` | `debughelper.pas` |
| Lua konsolu (CE fonksiyon adlarıyla: `readInteger`, `writeFloat`, `autoAssemble`, `AOBScan`...) | `Scripting/LuaEngine.cs` | `LuaHandler.pas` (yerine MoonSharp) |
| Kernel modu okuma/yazma | `Driver/KasifDriver.cs`, `Memory/KernelMemory.cs` | `dbk32/DBK32functions.pas` + `DBKKernel/` |

## Proje yapısı

```
Kasif/
 ├─ src/Kasif.Core       Çekirdek kütüphane (arayüzden bağımsız)
 ├─ src/Kasif.App        WPF arayüzü (Kasif.exe)
 ├─ tools/Kasif.TestTarget  Denemek için küçük bir "oyun"
 ├─ tools/Kasif.Smoke       Çekirdeği test hedefi üzerinde uçtan uca deneyen test
 └─ native/DBKKernel        Kernel sürücüsünün C kaynağı (Cheat Engine DBKKernel, WDK ile derlenir)
```

## Derleme ve çalıştırma

```powershell
cd Kasif
dotnet build -c Release
.\src\Kasif.App\bin\Release\net10.0-windows\Kasif.exe
```

Uygulama yönetici izni ister (başka process'lerin belleğine erişmek için gerekli).

Çekirdek testini çalıştırmak için:

```powershell
dotnet run --project tools\Kasif.Smoke -- "$PWD\tools\Kasif.TestTarget\bin\Release\net10.0\Kasif.TestTarget.exe"
```

## Kernel sürücüsü (isteğe bağlı)

Kullanıcı modu çoğu oyun için yeterlidir. Kernel modu, `OpenProcess`'in engellendiği korumalı process'ler içindir.

1. Visual Studio 2022'ye **Windows Driver Kit (WDK)** kurun.
2. `native\DBKKernel\DBKKernel.sln` dosyasını açın (Cheat Engine'in DBKKernel kaynağının kopyası).
3. Yapılandırmayı **`Release without sig` / `x64`** seçin.
   `Release` yapılandırması `TOBESIGNED` ile derlenir ve yalnızca Cheat Engine'in imzalı exe'sini kabul eder.
4. Derleyin, çıkan `.sys` dosyasını `kasifdrv.sys` adıyla `Kasif.exe`'nin yanına kopyalayın.
5. Windows'ta test imzalı sürücülere izin verin (Secure Boot BIOS'ta kapalı olmalı), sonra bilgisayarı yeniden başlatın:
   ```powershell
   bcdedit /set testsigning on
   ```
6. Kaşif'te **Çekirdek → Kaşif sürücüsünü yükle**.

**Uyarı:** Kernel sürücüsündeki bir hata mavi ekrana yol açar. Önce bir sanal makinede deneyin. Sürücü, CE sürümüyle
aynı `dbkversion` değerini (`2000027`) döner. Kaynakta değiştirirseniz `KasifDriver.ExpectedVersion` değerini de güncelleyin.

## Bilinen sınırlar

- Hata ayıklayıcı şimdilik yalnızca 64 bit hedefleri destekliyor.
- "Bilinmeyen başlangıç değeri" taraması belleğin anlık görüntüsünü RAM'de tutar (CE diske yazar).
- Auto Assembler'da `{$lua}` blokları ve bazı az kullanılan yönergeler (`readmem`, `loadlibrary`...) yok.
- CE'nin `.CT` tablo dosyaları doğrudan açılmıyor; Kaşif kendi JSON tabanlı `.kasif` biçimini kullanıyor.

## Lisans notu

Cheat Engine'in kaynak kodu kendi lisansıyla dağıtılır. Sürücüyü ya da ondan türetilmiş kodu dağıtmadan önce
orijinal lisans koşullarını okuyun.
