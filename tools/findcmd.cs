using System;
using System.IO;
using System.Collections.Generic;
using System.Text;

// findcmd.exe <exe> <needle-string>
// needle -> LEA xrefs -> function prologues -> pointer scan for table entry
// -> dump neighbour qwords resolved as strings (command name/desc).
class FindCmd
{
    class Section { public string name; public uint va, vsz, rawOff, rawSize; }

    static List<Section> sections = new List<Section>();
    static ulong imageBase;
    static byte[] data;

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

    static int Main(string[] args)
    {
        byte[] needle = Encoding.ASCII.GetBytes(args[1]);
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

        var strVas = new List<ulong>();
        for (uint i = 0; i + needle.Length < data.Length; i++)
        {
            if (data[i] != needle[0]) continue;
            bool ok = true;
            for (int j = 1; j < needle.Length; j++)
                if (data[i + j] != needle[j]) { ok = false; break; }
            if (ok && i > 0 && data[i - 1] >= 0x20 && data[i - 1] <= 0x7E) ok = false; // standalone strings only
            if (ok && args[1].IndexOfAny(new char[]{'%',' '}) < 0 && data[i + needle.Length] != 0) ok = false; // whole-word
            if (ok) { ulong va; if (OffToVa(i, out va)) strVas.Add(va); }
        }
        Console.WriteLine("needle '{0}' at {1} va(s)", args[1], strVas.Count);
        foreach (var v in strVas) Console.WriteLine("  str 0x{0:x}", v);
        string[] vaModes = { "dump", "bytes", "calls", "ptrto", "leas" };
        bool isVaMode = args.Length > 2 && Array.IndexOf(vaModes, args[2]) >= 0;
        if (strVas.Count == 0 && !isVaMode) return 1;

        var funcs = new List<ulong>();
        foreach (var s in sections)
        {
            if (s.name != ".text") continue;
            uint end = s.rawOff + s.rawSize;
            for (uint i = s.rawOff; i + 8 < end; i++)
            {
                if (data[i] != 0x48 || data[i + 1] != 0x8D) continue;
                byte modrm = data[i + 2];
                if ((modrm & 0xC7) != 0x05) continue;   // mod=00, rm=101 => [rip+disp32]
                ulong insnVa; OffToVa(i, out insnVa);
                int rel = BitConverter.ToInt32(data, (int)i + 3);
                ulong target = insnVa + 7 + (ulong)rel;
                if (!strVas.Contains(target)) continue;
                Console.WriteLine("xref LEA at 0x{0:x} -> str", insnVa);
                // handler must start before the xref; use a generous window
                if (!funcs.Contains(insnVa)) funcs.Add(insnVa);
            }
        }
        Console.WriteLine("{0} xref(s)", funcs.Count);

        // mode "bytes": hexdump VA..VA+len
        if (args.Length > 2 && args[2] == "bytes")
        {
            ulong bv = ulong.Parse(args[3].Replace("0x",""), System.Globalization.NumberStyles.HexNumber);
            uint len = args.Length > 4 ? uint.Parse(args[4].Replace("0x",""), System.Globalization.NumberStyles.HexNumber) : 0x80;
            uint boff; if (!VaToOff(bv, out boff)) { Console.WriteLine("va?"); return 1; }
            for (uint i = 0; i < len; i += 16)
            {
                var sb = new StringBuilder();
                sb.Append(string.Format("   0x{0:x}: ", bv + i));
                for (uint j = 0; j < 16 && i + j < len; j++)
                    sb.Append(string.Format("{0:x2} ", data[boff + i + j]));
                Console.WriteLine(sb.ToString());
            }
            return 0;
        }

        // mode "calls": list E8 call targets in [VA, VA+len)
        if (args.Length > 2 && args[2] == "calls")
        {
            ulong bv = ulong.Parse(args[3].Replace("0x",""), System.Globalization.NumberStyles.HexNumber);
            uint len = args.Length > 4 ? uint.Parse(args[4].Replace("0x",""), System.Globalization.NumberStyles.HexNumber) : 0x400;
            uint boff; if (!VaToOff(bv, out boff)) { Console.WriteLine("va?"); return 1; }
            for (uint i = boff; i < boff + len && i + 5 < data.Length; i++)
            {
                if (data[i] != 0xE8) continue;
                ulong iv; OffToVa(i, out iv);
                int rel = BitConverter.ToInt32(data, (int)i + 1);
                ulong t = iv + 5 + (ulong)rel;
                Console.WriteLine("   call at 0x{0:x} -> 0x{1:x}", iv, t);
            }
            return 0;
        }

        // mode "imm": find mov r64,imm64 (48 B8-BF) loading each needle str VA
        if (args.Length > 2 && args[2] == "imm")
        {
            foreach (var s in sections)
            {
                if (s.name != ".text") continue;
                uint end = s.rawOff + s.rawSize;
                for (uint i = s.rawOff; i + 10 < end; i++)
                {
                    if (data[i] != 0x48 && data[i] != 0x49) continue;
                    if (data[i + 1] < 0xB8 || data[i + 1] > 0xBF) continue;
                    ulong imm = BitConverter.ToUInt64(data, (int)i + 2);
                    if (!strVas.Contains(imm)) continue;
                    ulong iv; OffToVa(i, out iv);
                    Console.WriteLine("   mov imm64 at 0x{0:x} -> str 0x{1:x}", iv, imm);
                }
            }
            return 0;
        }

        // mode "ptrto": find qword pointers to [VA, VA+range) in data sections
        if (args.Length > 2 && args[2] == "ptrto")
        {
            ulong lo = ulong.Parse(args[3].Replace("0x",""), System.Globalization.NumberStyles.HexNumber);
            uint range = args.Length > 4 ? uint.Parse(args[4].Replace("0x",""), System.Globalization.NumberStyles.HexNumber) : 0x100;
            foreach (var s in sections)
            {
                if (s.name == ".text") continue;
                uint end = s.rawOff + s.rawSize;
                for (uint i = s.rawOff; i + 8 <= end; i += 4)
                {
                    ulong q = BitConverter.ToUInt64(data, (int)i);
                    if (q < lo || q >= lo + range) continue;
                    ulong va; if (!OffToVa(i, out va)) continue;
                    Console.WriteLine("   ptr at 0x{0:x} -> 0x{1:x} (tbl+0x{2:x})", va, q, q - lo);
                }
            }
            return 0;
        }

        // mode "leas": find rip-relative refs (mov/lea/etc) targeting [VA, VA+range)
        if (args.Length > 2 && args[2] == "leas")
        {
            ulong lo = ulong.Parse(args[3].Replace("0x",""), System.Globalization.NumberStyles.HexNumber);
            uint range = args.Length > 4 ? uint.Parse(args[4].Replace("0x",""), System.Globalization.NumberStyles.HexNumber) : 0x100;
            foreach (var s in sections)
            {
                if (s.name != ".text") continue;
                uint end = s.rawOff + s.rawSize;
                for (uint i = s.rawOff; i + 8 < end; i++)
                {
                    byte b0 = data[i], b1 = data[i + 1], m = data[i + 2];
                    // REX.W (48/4C/49/4D) + opcode 8B(mov r64,[rip]) 8D(lea) 89(mov [rip],r)
                    // FF (call/jmp [rip]) 03(add) 39(cmp) 8F... keep it simple:
                    if (b0 != 0x48 && b0 != 0x4C && b0 != 0x49 && b0 != 0x4D) continue;
                    if (b1 != 0x8B && b1 != 0x8D && b1 != 0x89 && b1 != 0xFF && b1 != 0x03 && b1 != 0x39) continue;
                    if ((m & 0xC7) != 0x05) continue;
                    ulong iv; OffToVa(i, out iv);
                    int rel = BitConverter.ToInt32(data, (int)i + 3);
                    ulong t = iv + 7 + (ulong)rel;
                    if (t >= lo && t < lo + range)
                        Console.WriteLine("   {0:x2} at 0x{1:x} -> 0x{2:x} (tbl+0x{3:x})", b1, iv, t, t - lo);
                }
            }
            return 0;
        }

        // mode "dump": dump qwords at VA..VA+0x100 resolved as fn/str
        if (args.Length > 2 && args[2] == "dump")
        {
            ulong dv = strVas.Count > 0 ? strVas[0] : 0;
            if (args.Length > 3)
            { string a3 = args[3].StartsWith("0x") ? args[3].Substring(2) : args[3]; dv = ulong.Parse(a3, System.Globalization.NumberStyles.HexNumber); }
            uint cnt = args.Length > 4 ? uint.Parse(args[4].Replace("0x",""), System.Globalization.NumberStyles.HexNumber) : 0x28;
            for (ulong v = dv; v < dv + cnt * 8; v += 8)
            {
                uint off; if (!VaToOff(v, out off)) break;
                ulong q = BitConverter.ToUInt64(data, (int)off);
                string s = TryStr(q);
                bool code = false;
                foreach (var s2 in sections) if (s2.name == ".text" && q >= imageBase + s2.va && q < imageBase + s2.va + s2.vsz) code = true;
                Console.WriteLine("   0x{0:x}: 0x{1:x16} {2}{3}", v, q, s ?? "", code ? " <CODE>" : "");
            }
            return 0;
        }

        // mode "ptr": scan data sections for pointers TO each needle string
        if (args.Length > 2 && args[2] == "ptr")
        {
            foreach (var sv in strVas)
            {
                for (uint i = 0; i + 8 <= data.Length; i += 8)
                {
                    if (BitConverter.ToUInt64(data, (int)i) != sv) continue;
                    ulong va; if (!OffToVa(i, out va)) continue;
                    Console.WriteLine("\n== ptr to str 0x{0:x} at va 0x{1:x}", sv, va);
                    for (int d = -0x30; d <= 0x38; d += 8)
                    {
                        ulong q = BitConverter.ToUInt64(data, (int)(i + d));
                        string s = TryStr(q);
                        Console.WriteLine("   {0,5}: 0x{1:x16} {2}", d, q, s ?? "");
                    }
                }
            }
            return 0;
        }

        // mode "ctx": for each xref to needle, dump nearby LEAs (->strings)
        if (args.Length > 2 && args[2] == "ctx")
        {
            foreach (var f in funcs)
            {
                uint fo; if (!VaToOff(f, out fo)) continue;
                Console.WriteLine("\n== ctx around 0x{0:x}", f);
                for (uint i = fo - 0x80; i < fo + 0x80 && i + 8 < data.Length; i++)
                {
                    if ((data[i] != 0x48 && data[i] != 0x4C) || data[i + 1] != 0x8D) continue;
                    if ((data[i + 2] & 0xC7) != 0x05) continue;
                    ulong iv; OffToVa(i, out iv);
                    int rel = BitConverter.ToInt32(data, (int)i + 3);
                    ulong t = iv + 7 + (ulong)rel;
                    string s = TryStr(t);
                    Console.WriteLine("   {0}: \"{1}\"", (long)iv - (long)f, s ?? "");
                }
            }
            return 0;
        }

        // extra: dump every string loaded via LEA in [site-0x500, site] for the
        // registration block we found (parent command name lives there)
        if (args.Length > 2)
        {
            string a2 = args[2].StartsWith("0x") ? args[2].Substring(2) : args[2];
            uint anchor; VaToOff(ulong.Parse(a2, System.Globalization.NumberStyles.HexNumber), out anchor);
            uint s0 = anchor - 0x500, send = anchor + 0x40;
            if (args.Length > 3) { string a3 = args[3].StartsWith("0x") ? args[3].Substring(2) : args[3]; uint e; VaToOff(ulong.Parse(a3, System.Globalization.NumberStyles.HexNumber), out e); s0 = anchor; send = e; }
            for (uint i = s0; i < send; i++)
            {
                if ((data[i] != 0x48 && data[i] != 0x4C) || data[i + 1] != 0x8D) continue;
                if ((data[i + 2] & 0xC7) != 0x05) continue;
                ulong iv; OffToVa(i, out iv);
                int rel = BitConverter.ToInt32(data, (int)i + 3);
                ulong t = iv + 7 + (ulong)rel;
                string s = TryStr(t);
                if (s != null) Console.WriteLine("   0x{0:x}: \"{1}\"", iv, s);
            }
            return 0;
        }

        // registration sites: LEA whose target lands inside the handler
        // (function start .. xref); near it another LEA loads the cmd name.
        foreach (var f in funcs)
        {
            ulong lo = f - 0x4000, hi = f + 0x200;
            Console.WriteLine("\n== LEAs targeting handler window [0x{0:x}, 0x{1:x}]", lo, hi);
            foreach (var s2 in sections)
            {
                if (s2.name != ".text") continue;
                uint end = s2.rawOff + s2.rawSize;
                for (uint i = s2.rawOff; i + 8 < end; i++)
                {
                    if ((data[i] != 0x48 && data[i] != 0x4C) || data[i + 1] != 0x8D) continue;
                    if ((data[i + 2] & 0xC7) != 0x05) continue;
                    ulong insnVa; OffToVa(i, out insnVa);
                    int rel = BitConverter.ToInt32(data, (int)i + 3);
                    ulong target = insnVa + 7 + (ulong)rel;
                    if (target < lo || target > hi || target == insnVa) continue;
                    if (target == f) continue;   // that's the xref itself? no—xref targets the string
                    Console.WriteLine("site 0x{0:x} -> fn+{1}", insnVa, (long)target - (long)lo);
                    // dump nearby LEAs: the command name should be among them
                    for (uint j = (i > 0x80 ? i - 0x80 : s2.rawOff); j < i + 0x80 && j + 8 < end; j++)
                    {
                        if ((data[j] != 0x48 && data[j] != 0x4C) || data[j + 1] != 0x8D) continue;
                        if ((data[j + 2] & 0xC7) != 0x05) continue;
                        ulong jVa; OffToVa(j, out jVa);
                        int jrel = BitConverter.ToInt32(data, (int)j + 3);
                        ulong jt = jVa + 7 + (ulong)jrel;
                        string s = TryStr(jt);
                        if (s != null) Console.WriteLine("    {0}: \"{1}\"", (long)jVa - (long)insnVa, s);
                    }
                }
            }
        }
        return 0;
    }
}
