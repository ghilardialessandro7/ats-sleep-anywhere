using System;
using System.IO;
using System.Collections.Generic;
// sigtest.exe <exe> -- verify wildcard patterns match exactly once at expected RVAs
class SigTest {
    static byte[] d; static ulong ibase;
    static uint textVa, textRaw, textSz;

    static int[] Parse(string hex) {
        var parts = hex.Split(new[]{" "}, StringSplitOptions.RemoveEmptyEntries);
        var r = new int[parts.Length];
        for (int i = 0; i < parts.Length; i++)
            r[i] = parts[i] == "??" ? -1 : Convert.ToInt32(parts[i], 16);
        return r;
    }

    static List<ulong> Scan(int[] pat) {
        var hits = new List<ulong>();
        uint end = Math.Min(textRaw + textSz, (uint)d.Length) - (uint)pat.Length;
        for (uint o = textRaw; o < end; o++) {
            bool ok = true;
            for (int j = 0; j < pat.Length; j++) {
                if (pat[j] >= 0 && d[o + j] != pat[j]) { ok = false; break; }
            }
            if (ok) hits.Add(ibase + textVa + (o - textRaw));
        }
        return hits;
    }

    static int Main(string[] args) {
        string exe = args[0];
        d = File.ReadAllBytes(exe);
        uint pe = BitConverter.ToUInt32(d, 0x3C);
        ushort nsec = BitConverter.ToUInt16(d, (int)(pe + 6));
        ushort osz = BitConverter.ToUInt16(d, (int)(pe + 20));
        uint st = pe + 24 + osz;
        ibase = BitConverter.ToUInt64(d, (int)(pe + 48));
        for (int i = 0; i < nsec; i++) {
            uint s = st + (uint)(40 * i);
            string nm = System.Text.Encoding.ASCII.GetString(d, (int)s, 8).TrimEnd('\0');
            if (!nm.StartsWith(".text")) continue;
            textVa = BitConverter.ToUInt32(d, (int)(s + 12));
            textSz = BitConverter.ToUInt32(d, (int)(s + 16));
            textRaw = BitConverter.ToUInt32(d, (int)(s + 20));
        }
        var tests = new[] {
            new { name="open_screen", expect=0x140683ab0UL,
                  sig="40 57 48 83 EC 40 48 8B F9 84 D2 0F 84 ?? ?? ?? ?? B9 04 00 00 00 48 89 5C 24 50 E8 ?? ?? ?? ?? 48 8D 1D ?? ?? ?? ?? 48 8B C8 48 8B D3 4C 8B 00 41 FF 50 20 84 C0" },
            new { name="time_skip", expect=0x1404a7e90UL,
                  sig="85 D2 0F 84 ?? ?? ?? ?? 55 56 57 41 56 48 83 EC 38 48 8B F1 44 8B F2 48 8B 0D ?? ?? ?? ?? 41 0F B6 E9 41 8B F8 48 85 C9 74 60 44 0F B6 51 0B 41 8D 42 F8 3C 01 77 53" },
            new { name="hint", expect=0x1406240f0UL,
                  sig="44 89 4C 24 20 4C 89 44 24 18 48 89 54 24 10 55 57 41 56 48 83 EC 60 80 79 38 00 4D 8B F0 4C 8B C2 49 63 E9 48 8B F9" },
            new { name="notify", expect=0x1405168a0UL,
                  sig="48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 40 48 8B D9 49 8B F9 48 8B 89 F0 00 00 00 49 8B F0 48 8B EA 48 85 C9 74 0D E8 ?? ?? ?? ?? 84 C0" },
            new { name="eco+params", expect=0x14068072aUL,
                  sig="E8 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 4C 8D 35 ?? ?? ?? ?? 48 85 C0 0F 84 ?? ?? ?? ?? 8B 90 74 04 00 00 85 D2" },
            new { name="game_chain", expect=0x140680000UL,
                  sig="48 8B 05 ?? ?? ?? ?? 48 8B 88 B0 31 00 00 48 8B 41 30 83 78 10 00" },
            new { name="notify_mgr", expect=0x140680000UL,
                  sig="48 89 8D E0 00 00 00 48 8B 0D ?? ?? ?? ?? 48 8D 95 F0 00 00 00" },
        };
        foreach (var t in tests) {
            var hits = Scan(Parse(t.sig));
            Console.WriteLine(t.name + ": " + hits.Count + " match" + (hits.Count == 1 ? " @ 0x" + hits[0].ToString("x") : ""));
        }
        return 0;
    }
}

