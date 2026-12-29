using System;
using System.IO;
using System.Collections.Generic;
using System.Text;

// dumpcmd.exe <exe> <table-entry-VA-hex>
// Walks the console command table (48-byte entries: name_ptr, fn, queue, 0,0,0)
// in both directions and prints every command name + handler VA.
class DumpCmd
{
    class Section { public string name; public uint va, vsz, rawOff, rawSize; }
    static List<Section> sections = new List<Section>();
    static ulong imageBase;
    static byte[] data;

    static bool VaToOff(ulong va, out uint off)
    {
        foreach (var s in sections)
            if (va >= imageBase + s.va && va < imageBase + s.va + s.vsz)
            { off = s.rawOff + (uint)(va - imageBase - s.va); return true; }
        off = 0; return false;
    }

    static ulong OffToVa(uint off)
    {
        foreach (var s in sections)
            if (off >= s.rawOff && off < s.rawOff + s.rawSize)
                return imageBase + s.va + (off - s.rawOff);
        return 0;
    }

    static string TryStr(ulong va)
    {
        uint off;
        if (!VaToOff(va, out off) || off >= data.Length) return null;
        var sb = new StringBuilder();
        uint o = off;
        while (o < data.Length && data[o] >= 0x20 && data[o] <= 0x7E && sb.Length < 120)
            sb.Append((char)data[o++]);
        if (sb.Length < 1 || o >= data.Length || data[o] != 0) return null;
        return sb.ToString();
    }

    static int Main(string[] args)
    {
        data = File.ReadAllBytes(args[0]);
        uint pe = BitConverter.ToUInt32(data, 0x3C);
        ushort numSec = BitConverter.ToUInt16(data, (int)(pe + 6));
        ushort optSize = BitConverter.ToUInt16(data, (int)(pe + 20));
        uint secTable = pe + 24 + optSize;
        imageBase = BitConverter.ToUInt64(data, (int)(pe + 24 + 24));
        for (int i = 0; i < numSec; i++)
        {
            uint s = secTable + (uint)(40 * i);
            sections.Add(new Section {
                name = Encoding.ASCII.GetString(data, (int)s, 8).TrimEnd('\0'),
                vsz = BitConverter.ToUInt32(data, (int)(s + 8)),
                va = BitConverter.ToUInt32(data, (int)(s + 12)),
                rawSize = BitConverter.ToUInt32(data, (int)(s + 16)),
                rawOff = BitConverter.ToUInt32(data, (int)(s + 20)) });
        }

        ulong entryVa = ulong.Parse(args[1].Replace("0x",""), System.Globalization.NumberStyles.HexNumber);
        var entries = new List<ulong>();
        if (args.Length > 2 && args[2] == "scan")
        {
            // find every {name_ptr, fn_in_text, -1, 0, 0, 0} entry anywhere
            ulong tlo = 0, thi = 0;
            foreach (var s in sections) if (s.name == ".text") { tlo = imageBase + s.va; thi = tlo + s.vsz; }
            for (uint i = 8; i + 48 <= data.Length; i += 8)
            {
                ulong fn = BitConverter.ToUInt64(data, (int)i);
                if (fn < tlo || fn >= thi) continue;
                if (BitConverter.ToUInt64(data, (int)(i + 8)) != 0xffffffffUL) continue;
                if (BitConverter.ToUInt64(data, (int)(i + 16)) != 0) continue;
                if (BitConverter.ToUInt64(data, (int)(i + 24)) != 0) continue;
                if (BitConverter.ToUInt64(data, (int)(i + 32)) != 0) continue;
                string nm = TryStr(BitConverter.ToUInt64(data, (int)(i - 8)));
                if (nm == null) continue;
                entries.Add(OffToVa(i - 8));
            }
            entries.Sort();
            foreach (var e in entries)
            {
                uint off; VaToOff(e, out off);
                ulong np = BitConverter.ToUInt64(data, (int)off);
                ulong fn = BitConverter.ToUInt64(data, (int)(off + 8));
                Console.WriteLine("  0x{0:x}: fn=0x{1:x}  {2}", e, fn, TryStr(np));
            }
            Console.WriteLine("{0} command entries", entries.Count);
            return 0;
        }
        // walk backwards to table start
        for (ulong e = entryVa - 48; ; e -= 48)
        {
            uint off; if (!VaToOff(e, out off)) break;
            ulong np = BitConverter.ToUInt64(data, (int)off);
            if (TryStr(np) == null) break;
            entries.Insert(0, e);
        }
        for (ulong e = entryVa; ; e += 48)
        {
            uint off; if (!VaToOff(e, out off)) break;
            ulong np = BitConverter.ToUInt64(data, (int)off);
            if (TryStr(np) == null) break;
            entries.Add(e);
        }
        Console.WriteLine("{0} table entries:", entries.Count);
        foreach (var e in entries)
        {
            uint off; VaToOff(e, out off);
            ulong np = BitConverter.ToUInt64(data, (int)off);
            ulong fn = BitConverter.ToUInt64(data, (int)(off + 8));
            uint queue = BitConverter.ToUInt32(data, (int)(off + 16));
            Console.WriteLine("  0x{0:x}: fn=0x{1:x} q={2}  {3}", e, fn, queue == 0xffffffff ? "-1" : queue.ToString(), TryStr(np));
        }
        return 0;
    }
}
