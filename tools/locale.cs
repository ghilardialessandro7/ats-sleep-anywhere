using System;
using System.IO;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;

// locale.exe <exe> <keyword1> [keyword2 ...]
// Finds all @@key@@ strings containing any keyword, counts LEA xrefs for each,
// and prints xref addresses with the containing function (via .pdata).
class Locale
{
    class Section { public string name; public uint va, vsz, rawOff, rawSize; }
    static List<Section> sections = new List<Section>();
    static ulong imageBase;
    static byte[] data;
    static List<ulong> fnStarts = new List<ulong>();
    static List<ulong> fnEnds = new List<ulong>();

    static bool OffToVa(uint off, out ulong va)
    {
        foreach (var s in sections)
            if (off >= s.rawOff && off < s.rawOff + s.rawSize)
            { va = imageBase + s.va + (off - s.rawOff); return true; }
        va = 0; return false;
    }

    static bool VaToOff(ulong va, out uint off)
    {
        foreach (var s in sections)
            if (va >= imageBase + s.va && va < imageBase + s.va + s.vsz)
            { off = s.rawOff + (uint)(va - imageBase - s.va); return true; }
        off = 0; return false;
    }

    static bool FnOf(ulong va, out ulong start)
    {
        int lo = 0, hi = fnStarts.Count - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) / 2;
            if (va < fnStarts[mid]) hi = mid - 1;
            else if (va >= fnEnds[mid]) lo = mid + 1;
            else { start = fnStarts[mid]; return true; }
        }
        start = 0; return false;
    }

    static int Main(string[] args)
    {
        data = File.ReadAllBytes(args[0]);
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < args.Length; i++) keys.Add(args[i]);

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
        foreach (var s in sections)
        {
            if (s.name != ".pdata") continue;
            for (uint i = s.rawOff; i + 12 <= s.rawOff + s.rawSize; i += 12)
            {
                uint b = BitConverter.ToUInt32(data, (int)i);
                uint e = BitConverter.ToUInt32(data, (int)(i + 4));
                if (b == 0) continue;
                fnStarts.Add(imageBase + b); fnEnds.Add(imageBase + e);
            }
        }
        var idx = new List<int>();
        for (int i = 0; i < fnStarts.Count; i++) idx.Add(i);
        idx.Sort((a, b) => fnStarts[a].CompareTo(fnStarts[b]));
        var ss = new List<ulong>(); var ee = new List<ulong>();
        foreach (var k in idx) { ss.Add(fnStarts[k]); ee.Add(fnEnds[k]); }
        fnStarts = ss; fnEnds = ee;

        // find @@key@@ strings containing keywords
        var found = new Dictionary<ulong, string>();
        foreach (var s in sections)
        {
            if (s.name == ".text") continue;
            uint end = s.rawOff + s.rawSize;
            for (uint i = s.rawOff; i < end; i++)
            {
                if (data[i] != '@' || i + 1 >= end || data[i + 1] != '@') continue;
                uint j = i + 2;
                var sb = new StringBuilder();
                while (j < end && data[j] >= 0x21 && data[j] <= 0x7E && data[j] != '@')
                { sb.Append((char)data[j]); j++; }
                if (j >= end || data[j] != '@' || j + 1 >= end || data[j + 1] != '@') continue;
                string key = "@@" + sb.ToString() + "@@";
                bool match = false;
                foreach (var k in keys) if (key.IndexOf(k, StringComparison.OrdinalIgnoreCase) >= 0) { match = true; break; }
                if (!match) continue;
                // must be null-terminated after second @@
                if (j + 2 < end && data[j + 2] != 0) continue;
                ulong va; if (OffToVa(i, out va)) found[va] = key;
                i = j + 1;
            }
        }
        Console.WriteLine("{0} matching strings", found.Count);

        // collect all LEA targets once
        var leaMap = new Dictionary<ulong, List<ulong>>();
        foreach (var s in sections)
        {
            if (s.name != ".text") continue;
            uint end = s.rawOff + s.rawSize;
            for (uint i = s.rawOff; i + 8 < end; i++)
            {
                if ((data[i] != 0x48 && data[i] != 0x4C) || data[i + 1] != 0x8D) continue;
                if ((data[i + 2] & 0xC7) != 0x05) continue;
                ulong iv; OffToVa(i, out iv);
                int rel = BitConverter.ToInt32(data, (int)i + 3);
                ulong t = iv + 7 + (ulong)rel;
                List<ulong> lst;
                if (!leaMap.TryGetValue(t, out lst)) { lst = new List<ulong>(); leaMap[t] = lst; }
                lst.Add(iv);
            }
        }

        var sorted = new List<ulong>(found.Keys); sorted.Sort();
        foreach (var va in sorted)
        {
            List<ulong> xs;
            int n = leaMap.TryGetValue(va, out xs) ? xs.Count : 0;
            if (n == 0) { Console.WriteLine("  {0}   (0 xrefs)", found[va]); continue; }
            var fns = new List<string>();
            foreach (var x in xs)
            {
                ulong fs;
                fns.Add(FnOf(x, out fs) ? "0x" + fs.ToString("x") : "?");
            }
            Console.WriteLine("  {0}   ({1} xrefs in fns: {2})", found[va], n, string.Join(", ", fns));
        }
        return 0;
    }
}
