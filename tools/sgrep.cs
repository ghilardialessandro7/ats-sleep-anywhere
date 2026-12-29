using System;
using System.IO;
using System.Collections.Generic;
using System.Text;

// sgrep.exe <exe> <kw1> [kw2 ...]  -- dump standalone strings containing keyword(s)
// mode: append "ref" to also count LEA xrefs (grouped by containing function)
class SGrep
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
        bool withRefs = false;
        var keys = new List<string>();
        for (int i = 1; i < args.Length; i++)
            if (args[i] == "ref") withRefs = true; else keys.Add(args[i].ToLower());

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

        // collect unique strings (only identifiers/paths, skip long text)
        var found = new Dictionary<string, ulong>(StringComparer.Ordinal);
        foreach (var s in sections)
        {
            if (s.name == ".text") continue;
            uint end = s.rawOff + s.rawSize;
            for (uint i = s.rawOff; i < end; i++)
            {
                byte c = data[i];
                if (c < 0x20 || c > 0x7E) continue;
                uint j = i;
                while (j < end && data[j] >= 0x20 && data[j] <= 0x7E && j - i < 60) j++;
                int len = (int)(j - i);
                if (len < 3 || j >= end || data[j] != 0) { i = j; continue; }
                string str = Encoding.ASCII.GetString(data, (int)i, len);
                string low = str.ToLower();
                bool m = false;
                foreach (var k in keys) if (low.Contains(k)) { m = true; break; }
                if (m && !found.ContainsKey(str))
                { ulong va; if (OffToVa(i, out va)) found[str] = va; }
                i = j;
            }
        }
        Console.WriteLine("{0} unique strings", found.Count);

        if (withRefs)
        {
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
            var lines = new List<string>();
            foreach (var kv in found)
            {
                List<ulong> xs;
                if (!leaMap.TryGetValue(kv.Value, out xs)) continue;
                var fns = new SortedSet<ulong>();
                foreach (var x in xs) { ulong fs; if (FnOf(x, out fs)) fns.Add(fs); }
                var sb = new StringBuilder();
                foreach (var f in fns) sb.Append("0x").Append(f.ToString("x")).Append(" ");
                lines.Add("  \"" + kv.Key + "\"  -> " + sb.ToString());
            }
            lines.Sort();
            foreach (var l in lines) Console.WriteLine(l);
        }
        else
        {
            var lines = new List<string>(found.Keys); lines.Sort();
            foreach (var l in lines) Console.WriteLine("  " + l);
        }
        return 0;
    }
}
