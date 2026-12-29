using System;
using System.IO;
using System.Text;

class Exports
{
    static int Main(string[] args)
    {
        byte[] d = File.ReadAllBytes(args[0]);
        uint pe = BitConverter.ToUInt32(d, 0x3C);
        ushort nsec = BitConverter.ToUInt16(d, (int)(pe + 6));
        ushort opts = BitConverter.ToUInt16(d, (int)(pe + 20));
        uint secT = pe + 24 + opts;
        // export dir = data dir 0 at pe+0x78 (PE32+)
        uint edRVA = BitConverter.ToUInt32(d, (int)(pe + 0x88));
        if (edRVA == 0) { Console.WriteLine("no export dir"); return 1; }
        uint edOff = RvaToOff(d, secT, nsec, edRVA);
        uint numNames = BitConverter.ToUInt32(d, (int)(edOff + 24));
        uint namesRVA = BitConverter.ToUInt32(d, (int)(edOff + 32));
        uint namesOff = RvaToOff(d, secT, nsec, namesRVA);
        Console.WriteLine("{0} exported names:", numNames);
        for (uint i = 0; i < numNames; i++)
        {
            uint nRVA = BitConverter.ToUInt32(d, (int)(namesOff + 4 * i));
            uint nOff = RvaToOff(d, secT, nsec, nRVA);
            var sb = new StringBuilder();
            while (nOff < d.Length && d[nOff] != 0) sb.Append((char)d[nOff++]);
            Console.WriteLine("  " + sb);
        }
        return 0;
    }
    static uint RvaToOff(byte[] d, uint secT, int nsec, uint rva)
    {
        for (int i = 0; i < nsec; i++)
        {
            uint s = secT + (uint)(40 * i);
            uint vsz = BitConverter.ToUInt32(d, (int)(s + 8));
            uint va = BitConverter.ToUInt32(d, (int)(s + 12));
            uint raw = BitConverter.ToUInt32(d, (int)(s + 20));
            if (rva >= va && rva < va + vsz) return raw + (rva - va);
        }
        return 0;
    }
}
