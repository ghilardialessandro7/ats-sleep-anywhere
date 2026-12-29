using System;
using System.IO;
using System.Collections.Generic;
class SigTest2 {
    static byte[] d; static ulong ibase;
    static uint textVa, textRaw, textSz;
    static int[] Parse(string hex) {
        var parts = hex.Split(new[]{" "}, StringSplitOptions.RemoveEmptyEntries);
        var r = new int[parts.Length];
        for (int i = 0; i < parts.Length; i++)
            r[i] = parts[i] == "??" ? -1 : Convert.ToInt32(parts[i], 16);
        return r;
    }
    static List<uint> Scan(int[] pat) {
        var hits = new List<uint>();
        uint end = Math.Min(textRaw + textSz, (uint)d.Length) - (uint)pat.Length;
        for (uint o = textRaw; o < end; o++) {
            bool ok = true;
            for (int j = 0; j < pat.Length; j++) {
                if (pat[j] >= 0 && d[o + j] != pat[j]) { ok = false; break; }
            }
            if (ok) hits.Add(o);
        }
        return hits;
    }
    static int Main(string[] args) {
        d = File.ReadAllBytes(args[0]);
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
        // open_screen: dove sono i 2 match?
        var open = Scan(Parse("40 57 48 83 EC 40 48 8B F9 84 D2 0F 84 ?? ?? ?? ?? B9 04 00 00 00 48 89 5C 24 50 E8 ?? ?? ?? ?? 48 8D 1D ?? ?? ?? ?? 48 8B C8 48 8B D3 4C 8B 00 41 FF 50 20 84 C0"));
        foreach (var o in open) Console.WriteLine("open match @ 0x" + (ibase + textVa + (o - textRaw)).ToString("x"));
        // open_screen esteso: aggiungo je + lea rip
        var open2 = Scan(Parse("40 57 48 83 EC 40 48 8B F9 84 D2 0F 84 ?? ?? ?? ?? B9 04 00 00 00 48 89 5C 24 50 E8 ?? ?? ?? ?? 48 8D 1D ?? ?? ?? ?? 48 8B C8 48 8B D3 4C 8B 00 41 FF 50 20 84 C0 0F 84 ?? ?? ?? ?? 48 8D 05"));
        foreach (var o in open2) Console.WriteLine("open-ext match @ 0x" + (ibase + textVa + (o - textRaw)).ToString("x"));
        // game_chain: estrazione slot da ogni match
        var gc = Scan(Parse("48 8B 05 ?? ?? ?? ?? 48 8B 88 B0 31 00 00 48 8B 41 30 83 78 10 00"));
        foreach (var o in gc) {
            int rel = BitConverter.ToInt32(d, (int)o + 3);
            ulong instrEnd = ibase + textVa + (o - textRaw) + 7;
            ulong slot = instrEnd + (ulong)rel;
            Console.WriteLine("chain match @ 0x" + (ibase + textVa + (o - textRaw)).ToString("x") + " -> slot 0x" + slot.ToString("x"));
        }
        // eco+params extraction check
        var ep = Scan(Parse("E8 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 4C 8D 35 ?? ?? ?? ?? 48 85 C0 0F 84 ?? ?? ?? ?? 8B 90 74 04 00 00 85 D2"));
        foreach (var o in ep) {
            ulong base_ = ibase + textVa + (o - textRaw);
            int relEco = BitConverter.ToInt32(d, (int)o + 8);   // 48 8B 05 at +5, rel32 at +8
            ulong ecoSlot = base_ + 5 + 7 + (ulong)relEco;
            int relPar = BitConverter.ToInt32(d, (int)o + 15);  // 4C 8D 35 at +12, rel32 at +15
            ulong paramsObj = base_ + 12 + 7 + (ulong)relPar;
            Console.WriteLine("eco slot 0x" + ecoSlot.ToString("x") + "  params obj 0x" + paramsObj.ToString("x"));
        }
        // notify_mgr extraction
        var nmx = Scan(Parse("48 89 8D E0 00 00 00 48 8B 0D ?? ?? ?? ?? 48 8D 95 F0 00 00 00"));
        foreach (var o in nmx) {
            ulong base_ = ibase + textVa + (o - textRaw);
            int rel = BitConverter.ToInt32(d, (int)o + 10);  // 48 8B 0D at +7, rel32 at +10
            ulong slot = base_ + 7 + 7 + (ulong)rel;
            Console.WriteLine("notify mgr slot 0x" + slot.ToString("x"));
        }
        // time_skip: session extraction ? mov rcx,[rip] at +23
        var ts = Scan(Parse("85 D2 0F 84 ?? ?? ?? ?? 55 56 57 41 56 48 83 EC 38 48 8B F1 44 8B F2 48 8B 0D ?? ?? ?? ?? 41 0F B6 E9 41 8B F8 48 85 C9 74 60 44 0F B6 51 0B 41 8D 42 F8 3C 01 77 53"));
        foreach (var o in ts) {
            ulong base_ = ibase + textVa + (o - textRaw);
            int rel = BitConverter.ToInt32(d, (int)o + 26);  // 48 8B 0D at +23, rel32 at +26
            ulong slot = base_ + 23 + 7 + (ulong)rel;
            Console.WriteLine("session slot 0x" + slot.ToString("x"));
        }
        return 0;
    }
}

