using System;
using System.IO;
// refs.exe - find rip-relative references to a target VA inside .text
class Refs {
    static int Main(string[] args) {
        string path = @"D:\SteamLibrary\steamapps\common\American Truck Simulator\bin\win_x64\amtrucks.exe";
        ulong target = 0x14371df50UL;   // session slot
        var d = File.ReadAllBytes(path);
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
        Console.WriteLine("scanning .text for refs to 0x" + target.ToString("x"));
        int hits = 0;
        for (uint o = textRaw; o + 32 < textRaw + textSz; o++) {
            // mov r64, [rip+x]: REX.W + 8B + ModRM(mod00,rm101)
            if (!(d[o] == 0x48 || d[o] == 0x4C)) continue;
            if (d[o+1] != 0x8B) continue;
            if ((d[o+2] & 0xC7) != 0x05) continue;
            ulong va = ibase + textVa + (o - textRaw);
            int rel = BitConverter.ToInt32(d, (int)o + 3);
            ulong tgt = va + 7 + (ulong)rel;
            if (tgt != target) continue;
            hits++;
            var sb = new System.Text.StringBuilder();
            for (int j = -16; j < 24; j++) {
                if (j == 0) sb.Append("| ");
                sb.Append(d[(int)o + j].ToString("x2") + " ");
            }
            Console.WriteLine("hit @ 0x" + va.ToString("x") + "  ctx: " + sb);
        }
        Console.WriteLine(hits + " hits");
        return 0;
    }
}
