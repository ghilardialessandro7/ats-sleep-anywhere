using System;
using System.IO;
using System.Collections.Generic;
using System.Text;

// rest.exe <exe> <xrefVA-hex>
// 1) find function containing xref via .pdata (RUNTIME_FUNCTION table)
// 2) scan data sections for pointers to fn_start -> candidate vtables
// 3) find LEA xrefs to each vtable base -> construction sites (object init)
// 4) find CALL sites to each construction-site function -> "open screen" callers
class Rest
{
    class Section { public string name; public uint va, vsz, rawOff, rawSize; }
    static List<Section> sections = new List<Section>();
    static ulong imageBase;
    static byte[] data;
    static List<ulong> fnStarts = new List<ulong>();   // sorted function starts (RVA->VA)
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

    static string TryStr(ulong va)
    {
        uint off;
        if (!VaToOff(va, out off) || off >= data.Length) return null;
        var sb = new StringBuilder();
        uint o = off;
        while (o < data.Length && data[o] >= 0x20 && data[o] <= 0x7E && sb.Length < 100)
            sb.Append((char)data[o++]);
        if (sb.Length < 2 || o >= data.Length || data[o] != 0) return null;
        return sb.ToString();
    }

    static bool InText(ulong va)
    {
        foreach (var s in sections)
            if (s.name == ".text")
                return va >= imageBase + s.va && va < imageBase + s.va + s.vsz;
        return false;
    }

    // function containing va, via .pdata
    static bool FnOf(ulong va, out ulong start, out ulong end)
    {
        int lo = 0, hi = fnStarts.Count - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) / 2;
            if (va < fnStarts[mid]) hi = mid - 1;
            else if (va >= fnEnds[mid]) lo = mid + 1;
            else { start = fnStarts[mid]; end = fnEnds[mid]; return true; }
        }
        start = end = 0; return false;
    }

    // all LEA instructions in .text pointing to target
    static List<ulong> LeaXrefs(ulong target)
    {
        var res = new List<ulong>();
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
                if (iv + 7 + (ulong)rel == target) res.Add(iv);
            }
        }
        return res;
    }

    // all E8 call sites to target
    static List<ulong> CallXrefs(ulong target)
    {
        var res = new List<ulong>();
        foreach (var s in sections)
        {
            if (s.name != ".text") continue;
            uint end = s.rawOff + s.rawSize;
            for (uint i = s.rawOff; i + 5 < end; i++)
            {
                if (data[i] != 0xE8) continue;
                ulong iv; OffToVa(i, out iv);
                int rel = BitConverter.ToInt32(data, (int)i + 1);
                if (iv + 5 + (ulong)rel == target) res.Add(iv);
            }
        }
        return res;
    }

    // qword pointers to va in non-text sections
    static List<ulong> PtrXrefs(ulong target)
    {
        var res = new List<ulong>();
        foreach (var s in sections)
        {
            if (s.name == ".text") continue;
            uint end = s.rawOff + s.rawSize;
            for (uint i = s.rawOff; i + 8 <= end; i += 4)
            {
                if (BitConverter.ToUInt64(data, (int)i) != target) continue;
                ulong va; if (OffToVa(i, out va)) res.Add(va);
            }
        }
        return res;
    }

    static int Main(string[] args)
    {
        data = File.ReadAllBytes(args[0]);
        ulong targetVa = ulong.Parse(args[1].Replace("0x", ""), System.Globalization.NumberStyles.HexNumber);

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

        // .pdata -> RUNTIME_FUNCTION {start,end,unwind} 12 bytes each
        foreach (var s in sections)
        {
            if (s.name != ".pdata") continue;
            for (uint i = s.rawOff; i + 12 <= s.rawOff + s.rawSize; i += 12)
            {
                uint b = BitConverter.ToUInt32(data, (int)i);
                uint e = BitConverter.ToUInt32(data, (int)(i + 4));
                if (b == 0) continue;
                fnStarts.Add(imageBase + b);
                fnEnds.Add(imageBase + e);
            }
        }
        // sort both together (they should already be sorted, but be safe)
        var idx = new List<int>();
        for (int i = 0; i < fnStarts.Count; i++) idx.Add(i);
        idx.Sort((a, b) => fnStarts[a].CompareTo(fnStarts[b]));
        var ss = new List<ulong>(); var ee = new List<ulong>();
        foreach (var k in idx) { ss.Add(fnStarts[k]); ee.Add(fnEnds[k]); }
        fnStarts = ss; fnEnds = ee;
        Console.WriteLine("{0} functions in .pdata", fnStarts.Count);

        // 1) function containing the xref
        ulong fStart, fEnd;
        if (!FnOf(targetVa, out fStart, out fEnd))
        { Console.WriteLine("xref not inside any function?!"); return 1; }
        Console.WriteLine("xref 0x{0:x} is inside fn [0x{1:x} .. 0x{2:x}] (+{3})", targetVa, fStart, fEnd, targetVa - fStart);

        // strings loaded via LEA inside this function (identify it)
        uint fsOff, feOff;
        if (VaToOff(fStart, out fsOff) && VaToOff(fEnd, out feOff))
        {
            Console.WriteLine("  LEA-loaded strings in this fn:");
            for (uint i = fsOff; i < feOff && i + 8 < data.Length; i++)
            {
                if ((data[i] != 0x48 && data[i] != 0x4C) || data[i + 1] != 0x8D) continue;
                if ((data[i + 2] & 0xC7) != 0x05) continue;
                ulong iv; OffToVa(i, out iv);
                int rel = BitConverter.ToInt32(data, (int)i + 3);
                string st = TryStr(iv + 7 + (ulong)rel);
                if (st != null) Console.WriteLine("    +0x{0:x}: \"{1}\"", iv - fStart, st);
            }
        }

        // 1b) who calls / references this function
        Console.WriteLine("\n== callers of 0x{0:x}:", fStart);
        foreach (var c in CallXrefs(fStart))
        {
            ulong cs, ce;
            string cw = FnOf(c, out cs, out ce) ? "fn 0x" + cs.ToString("x") + "+0x" + (c - cs).ToString("x") : "?";
            Console.WriteLine("    call at 0x{0:x} inside {1}", c, cw);
        }
        Console.WriteLine("== LEA refs to 0x{0:x}:", fStart);
        foreach (var x in LeaXrefs(fStart))
        {
            ulong cs, ce;
            string cw = FnOf(x, out cs, out ce) ? "fn 0x" + cs.ToString("x") + "+0x" + (x - cs).ToString("x") : "?";
            Console.WriteLine("    lea at 0x{0:x} inside {1}", x, cw);
        }
        // mov r64,imm64 (48 B8..BF) and E9 jumps to fStart
        Console.WriteLine("== imm64/jmp refs to 0x{0:x}:", fStart);
        foreach (var s in sections)
        {
            if (s.name != ".text") continue;
            uint end = s.rawOff + s.rawSize;
            for (uint i = s.rawOff; i + 10 < end; i++)
            {
                ulong iv; OffToVa(i, out iv);
                if (data[i] == 0x48 && data[i + 1] >= 0xB8 && data[i + 1] <= 0xBF)
                {
                    ulong imm = BitConverter.ToUInt64(data, (int)i + 2);
                    if (imm == fStart)
                    {
                        ulong cs, ce;
                        string cw = FnOf(iv, out cs, out ce) ? "fn 0x" + cs.ToString("x") : "?";
                        Console.WriteLine("    mov imm64 at 0x{0:x} inside {1}", iv, cw);
                    }
                }
                else if (data[i] == 0xE9)
                {
                    int rel = BitConverter.ToInt32(data, (int)i + 1);
                    if (iv + 5 + (ulong)rel == fStart)
                    {
                        ulong cs, ce;
                        string cw = FnOf(iv, out cs, out ce) ? "fn 0x" + cs.ToString("x") : "?";
                        Console.WriteLine("    jmp at 0x{0:x} inside {1}", iv, cw);
                    }
                }
            }
        }
        foreach (var c in CallXrefs(fStart))
        {
            ulong cs, ce;
            string cw = FnOf(c, out cs, out ce) ? "fn 0x" + cs.ToString("x") + "+0x" + (c - cs).ToString("x") : "?";
            Console.WriteLine("    call at 0x{0:x} inside {1}", c, cw);
        }

        // 2) vtables pointing to fn_start
        Console.WriteLine("\n== pointers to fn_start 0x{0:x} (vtable candidates)", fStart);
        var vtables = new List<ulong>();
        foreach (var p in PtrXrefs(fStart))
        {
            // walk back to vtable base: first .text slot after non-text qword
            ulong vbase = p;
            for (ulong v = p - 8; ; v -= 8)
            {
                uint off; if (!VaToOff(v, out off)) break;
                ulong q = BitConverter.ToUInt64(data, (int)off);
                if (!InText(q)) break;
                vbase = v;
            }
            if (!vtables.Contains(vbase)) vtables.Add(vbase);
            Console.WriteLine("  ptr at 0x{0:x} -> vtable base 0x{1:x}", p, vbase);
        }

        // 3) LEA xrefs to each vtable base -> constructors / init sites
        foreach (var vb in vtables)
        {
            Console.WriteLine("\n== vtable 0x{0:x} slots:", vb);
            for (ulong v = vb; ; v += 8)
            {
                uint off; if (!VaToOff(v, out off)) break;
                ulong q = BitConverter.ToUInt64(data, (int)off);
                if (!InText(q)) break;
                ulong cs, ce;
                string note = FnOf(q, out cs, out ce) ? (q == cs ? " (fn start)" : " (fn+0x" + (q - cs).ToString("x") + ")") : "";
                Console.WriteLine("    0x{0:x}: fn 0x{1:x}{2}", v, q, note);
            }
            Console.WriteLine("  == LEAs to vtable (construction sites):");
            foreach (var x in LeaXrefs(vb))
            {
                ulong cs, ce;
                string where = FnOf(x, out cs, out ce) ? "fn 0x" + cs.ToString("x") : "?";
                Console.WriteLine("    site 0x{0:x}  inside {1}", x, where);
                // calls into the containing function = who creates the object
                if (FnOf(x, out cs, out ce))
                    foreach (var c in CallXrefs(cs))
                    {
                        ulong os, oe;
                        string cw = FnOf(c, out os, out oe) ? "fn 0x" + os.ToString("x") : "?";
                        Console.WriteLine("      called from 0x{0:x} inside {1}", c, cw);
                    }
            }
        }
        return 0;
    }
}
