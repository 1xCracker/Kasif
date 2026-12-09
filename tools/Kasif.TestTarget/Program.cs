// Kaşif'i denemek için basit bir "oyun". Kendi değerlerini bellekte tutar ve ekrana yazar.
// Tuşlar: H = can azalt, G = altın ekle, Q = çık
using System.Runtime.CompilerServices;

Console.Title = "Kaşif Test Hedefi";
var player = new Player { Health = 100, Gold = 12.5f, Name = "Kahraman" };
Game.Current = new World { Player = player };

Console.WriteLine($"PID: {Environment.ProcessId}");
Console.WriteLine("H = can -7 | G = altın +2.5 | Q = çıkış");
var auto = args.Contains("--auto");

while (true)
{
    Console.WriteLine($"Can: {Game.Current.Player.Health,4}   Altın: {Game.Current.Player.Gold,8:0.00}   İsim: {Game.Current.Player.Name}");
    if (auto)
    {
        // Otomatik mod: dışarıdan komut dosyası ile yönetilir (testler için)
        Thread.Sleep(200);
        var cmd = File.Exists("cmd.txt") ? File.ReadAllText("cmd.txt").Trim() : "";
        if (cmd.Length > 0) File.Delete("cmd.txt");
        if (cmd == "h") Damage(player);
        else if (cmd == "g") player.Gold += 2.5f;
        else if (cmd == "q") break;
        continue;
    }
    var key = Console.ReadKey(true).Key;
    if (key == ConsoleKey.H) Damage(player);
    else if (key == ConsoleKey.G) player.Gold += 2.5f;
    else if (key == ConsoleKey.Q) break;
}

[MethodImpl(MethodImplOptions.NoInlining)]
static void Damage(Player p) => p.Health -= 7;

class Player
{
    public int Health;
    public float Gold;
    public string Name = "";
}

class World
{
    public Player Player = null!;
}

static class Game
{
    public static World Current = null!;
}
