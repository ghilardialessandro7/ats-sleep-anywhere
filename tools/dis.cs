using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using Iced.Intel;

class Dis
{
    static byte[] d;
    static uint pe, secT, imageBase;
    static int nsec;
    static List<Tuple<uint, uint, uint, uint>> secs = new List<Tuple<uint, uint, uint, uint>>();
    static List<Tuple<uint, uint>> funcs = new List<Tuple<uint, uint>>(); // pdata begin,end RVAs

    static void Main(string[] args)
    {
        d = File.ReadAllBytes(args[0]);
        pe = BitConverter.ToUInt32(d, 0x3C);
        nsec = BitConverter.ToUInt16(d, (int)(pe + 6));
        ushort opts = BitConverter.ToUInt16(d, (int)(pe + 20));
        imageBase = (uint)BitConverter.ToUInt64(d, (int)(pe + 0x30));
        secT = pe + 24 + opts;
        for (int i = 0; i < nsec; i++)
        {
            uint s = secT + (uint)(40 * i);
            secs.Add(Tuple.Create(
                BitConverter.ToUInt32(d, (int)(s + 8)),
                BitConverter.ToUInt32(d, (int)(s + 12)),
                BitConverter.ToUInt32(d, (int)(s + 16)),
                BitConverter.ToUInt32(d, (int)(s + 20))));
        }
        LoadPdata();

        if (args.Length > 1 && args[1] == "secs")
        {
            foreach (var s in secs)
                Console.WriteLine("sec va={0:x} vsz={1:x} rawsz={2:x} raw={3:x}", s.Item2, s.Item1, s.Item3, s.Item4);
            return;
        }

        ulong va = Convert.ToUInt64(args[1], 16);
        ulong endVa = 0;
        if (args.Length > 2)
        {
            if (args[2] == "fn")
            {
                uint rva = (uint)(va - imageBase);
                foreach (var f in funcs)
                    if (rva >= f.Item1 && rva < f.Item2)
                    { va = imageBase + f.Item1; endVa = imageBase + f.Item2; break; }
                if (endVa == 0) { Console.WriteLine("no pdata entry (funcs={0})", funcs.Count); return; }
                Console.WriteLine("; fn {0:x} .. {1:x}", va, endVa);
            }
            else endVa = Convert.ToUInt64(args[2], 16);
        }
        else endVa = va + 0x80;

        ulong pos = va;
        var sb = new StringBuilder();
        while (pos < endVa)
        {
            uint off = RvaToOff((uint)(pos - imageBase));
            if (off == 0) { Console.WriteLine("; unmapped rva {0:x}", pos - imageBase); break; }
            int len = (int)Math.Min(endVa - pos, 0x10000);
            var reader = new Iced.Intel.ByteArrayCodeReader(d, (int)off, len);
            var dec = Iced.Intel.Decoder.Create(64, reader, pos);
            for (int i = 0; i < 4096 && reader.CanReadByte; i++)
            {
                var ins = dec.Decode();
                if (ins.IsInvalid) { Console.WriteLine("{0:x}  <invalid>", ins.IP); break; }
                // annotate rip-relative target
                string ann = "";
                if (ins.IsIPRelativeMemoryOperand)
                {
                    ulong tgt = ins.IPRelativeMemoryAddress;
                    ann = "  ; -> " + tgt.ToString("x") + TryStr(tgt);
                }
                Console.WriteLine("{0:x}  {1}{2}", ins.IP, ins.ToString(), ann);
                if (ins.IP >= endVa) return;
            }
            pos += (ulong)len;
        }
    }

    static string TryStr(ulong va)
    {
        uint off = RvaToOff((uint)(va - imageBase));
        if (off == 0 || off + 8 > d.Length) return "";
        var sb = new StringBuilder();
        for (int i = 0; i < 40 && off + i < d.Length; i++)
        {
            byte c = d[off + i];
            if (c == 0) break;
            if (c < 0x20 || c > 0x7e) return "";
            sb.Append((char)c);
        }
        return sb.Length >= 4 ? " '" + sb + "'" : "";
    }

    static void LoadPdata()
    {
        uint pdRVA = BitConverter.ToUInt32(d, (int)(pe + 0x88 + 3 * 8));
        uint pdSz = BitConverter.ToUInt32(d, (int)(pe + 0x88 + 3 * 8 + 4));
        uint off = RvaToOff(pdRVA);
        for (uint i = 0; i < pdSz / 12; i++)
        {
            uint b = BitConverter.ToUInt32(d, (int)(off + i * 12));
            uint e = BitConverter.ToUInt32(d, (int)(off + i * 12 + 4));
            funcs.Add(Tuple.Create(b, e));
        }
    }

    static uint RvaToOff(uint rva)
    {
        foreach (var s in secs)
            if (rva >= s.Item2 && rva < s.Item2 + Math.Max(s.Item1, s.Item3))
                return s.Item4 + (rva - s.Item2);
        return 0;
    }
}
