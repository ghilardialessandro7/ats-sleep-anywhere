using System;
using System.IO;
using System.Collections.Generic;

// Verifies the SPF-Framework "GameConsole" technique against a specific
// amtrucks.exe binary: find string "[cmd] Unknown queue id: %u", locate the
// LEA RCX xref with the CALL/XOR-context, backtrack to the function prologue.
class Scan
{
    class Section { public string name; public uint va, vsz, rawOff, rawSize; }

    static List<Section> sections = new List<Section>();
    static ulong imageBase;
    static byte[] data;

    static bool FileOffToVa(uint off, out ulong va)
    {
        foreach (var s in sections)
            if (off >= s.rawOff && off < s.rawOff + s.rawSize)
            { va = imageBase + s.va + (off - s.rawOff); return true; }
        va = 0; return false;
    }

    static bool VaToFileOff(ulong va, out uint off)
    {
        foreach (var s in sections)
            if (va >= imageBase + s.va && va < imageBase + s.va + s.vsz)
            { off = s.rawOff + (uint)(va - imageBase - s.va); return true; }
        off = 0; return false;
    }

    static uint ReadU32(uint o) { return BitConverter.ToUInt32(data, (int)o); }

    static int Main()
    {
        string path = @"D:\SteamLibrary\steamapps\common\American Truck Simulator\bin\win_x64\amtrucks.exe";
        data = File.ReadAllBytes(path);
        Console.WriteLine("file size: {0} MB", data.Length / 1048576);

        // --- parse PE ---
        uint pe = ReadU32(0x3C);
        ushort numSec = BitConverter.ToUInt16(data, (int)(pe + 6));
        ushort optSize = BitConverter.ToUInt16(data, (int)(pe + 20));
        uint opt = pe + 24;
        imageBase = BitConverter.ToUInt64(data, (int)(opt + 24));
        uint secTable = opt + optSize;
        for (int i = 0; i < numSec; i++)
        {
            uint s = secTable + (uint)(40 * i);
            string name = System.Text.Encoding.ASCII.GetString(data, (int)s, 8).TrimEnd('\0');
            sections.Add(new Section {
                name = name,
                vsz = ReadU32(s + 8), va = ReadU32(s + 12),
                rawSize = ReadU32(s + 16), rawOff = ReadU32(s + 20)
            });
        }
        foreach (var s in sections)
            Console.WriteLine("  {0,-8} va=0x{1:x8} vsz=0x{2:x8} raw=0x{3:x8}", s.name, s.va, s.vsz, s.rawOff);

        // --- 1) find the string ---
        byte[] needle = System.Text.Encoding.ASCII.GetBytes("[cmd] Unknown queue id: %u");
        var strOffs = new List<uint>();
        for (uint i = 0; i + needle.Length < data.Length; i++)
        {
            if (data[i] != needle[0]) continue;
            bool ok = true;
            for (int j = 1; j < needle.Length; j++)
                if (data[i + j] != needle[j]) { ok = false; break; }
            if (ok) strOffs.Add(i);
        }
        Console.WriteLine("string found at {0} offset(s)", strOffs.Count);
        if (strOffs.Count == 0) { Console.WriteLine("FAIL: string missing"); return 1; }
        var strVas = new List<ulong>();
        foreach (var o in strOffs) { ulong va; if (FileOffToVa(o, out va)) { strVas.Add(va); Console.WriteLine("  str VA = 0x{0:x}", va); } }

        // --- 2) find LEA RCX xrefs with context ---
        int found = 0;
        foreach (var s in sections)
        {
            if (s.name != ".text") continue;
            uint end = s.rawOff + s.rawSize;
            for (uint i = s.rawOff; i + 32 < end; i++)
            {
                if (data[i] != 0x48 || data[i + 1] != 0x8D || data[i + 2] != 0x0D) continue;
                ulong insnVa; FileOffToVa(i, out insnVa);
                int rel = BitConverter.ToInt32(data, (int)i + 3);
                ulong target = insnVa + 7 + (ulong)rel;
                if (!strVas.Contains(target)) continue;

                Console.WriteLine("LEA->string at VA 0x{0:x} (off 0x{1:x})", insnVa, i);
                // context: E8 .. .. .. ..   32 C0   48 81 C4 .. .. .. ..   5B C3
                uint p = i + 7;
                if (data[p] == 0xE8 && data[p + 5] == 0x32 && data[p + 6] == 0xC0)
                    Console.WriteLine("  context CALL + XOR AL,AL : OK");
                else
                    Console.WriteLine("  context differs: {0:x2} {1:x2} {2:x2} {3:x2} {4:x2} {5:x2} {6:x2}", data[p], data[p+1], data[p+2], data[p+3], data[p+4], data[p+5], data[p+6]);

                // --- 3) backtrack to prologue 40 53 48 81 EC xx xx xx xx ---
                for (uint b = i; b > i - 0x200 && b > 4; b--)
                {
                    if (data[b] == 0x40 && data[b + 1] == 0x53 && data[b + 2] == 0x48 && data[b + 3] == 0x81 && data[b + 4] == 0xEC)
                    {
                        ulong fva; FileOffToVa(b, out fva);
                        uint frame = ReadU32(b + 5);
                        Console.WriteLine("  prologue at VA 0x{0:x}  (sub rsp, 0x{1:x})", fva, frame);
                        found++;
                        break;
                    }
                }
            }
        }
        Console.WriteLine(found > 0 ? "RESULT: OK - function found" : "RESULT: FAIL");
        return found > 0 ? 0 : 2;
    }
}
