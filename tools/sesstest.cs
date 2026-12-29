using System;
using System.IO;
using System.Collections.Generic;
class SessTest {
    static int Main() {
        var d = File.ReadAllBytes(@"D:\SteamLibrary\steamapps\common\American Truck Simulator\bin\win_x64\amtrucks.exe");
        uint pe = BitConverter.ToUInt32(d, 0x3C);
        ushort nsec = BitConverter.ToUInt16(d, (int)(pe + 6));
        ushort osz = BitConverter.ToUInt16(d, (int)(pe + 20));
        uint st = pe + 24 + osz;
        ulong ibase = BitConverter.ToUInt64(d, (int)(pe + 48));
        uint textVa = 0, textRaw = 0, textSz = 0;
        for (int i = 0; i < nsec; i++) {
            uint s = st + (uint)(40 * i);
            string nm = System.Text.Encoding.ASCII.GetString(d, (int)s, 8).TrimEnd('\0');
            if (!nm.StartsWith(".text")) continue;
            textVa = BitConverter.ToUInt32(d, (int)(s + 12));
            textSz = BitConverter.ToUInt32(d, (int)(s + 16));
            textRaw = BitConverter.ToUInt32(d, (int)(s + 20));
        }
        // mov rax,[rip+x] ; test rax,rax ; jz +9 ; cmp byte [rax+0xb],1 ; jne +3 ; mov al,1 ; ret ; xor al,al ; ret
        int[] pat = { 0x48,0x8B,0x05,-1,-1,-1,-1, 0x48,0x85,0xC0,0x74,0x09, 0x80,0x78,0x0B,0x01, 0x75,0x03, 0xB0,0x01,0xC3, 0x32,0xC0,0xC3 };
        int hits = 0;
        for (uint o = textRaw; o + pat.Length < textRaw + textSz; o++) {
            if (d[o] != 0x48) continue;
            bool ok = true;
            for (int j = 1; j < pat.Length; j++) {
                if (pat[j] >= 0 && d[o + j] != pat[j]) { ok = false; break; }
            }
            if (ok) {
                hits++;
                ulong va = ibase + textVa + (o - textRaw);
                int rel = BitConverter.ToInt32(d, (int)o + 3);
                ulong slot = va + 7 + (ulong)rel;
                Console.WriteLine("match @ 0x" + va.ToString("x") + " -> slot 0x" + slot.ToString("x"));
            }
        }
        Console.WriteLine(hits + " total matches");
        return 0;
    }
}
