using System;
using System.IO;
using System.Collections.Generic;
class CallScan {
    static int Main(string[] args) {
        // callscan.exe <exe> <target_va_hex>  -- scans .text for E8 rel32 call sites to target
        byte[] d = File.ReadAllBytes(args[0]);
        ulong tgt = Convert.ToUInt64(args[1], 16);
        uint pe = BitConverter.ToUInt32(d, 0x3C);
        ushort nsec = BitConverter.ToUInt16(d, (int)(pe + 6));
        ushort osz = BitConverter.ToUInt16(d, (int)(pe + 20));
        uint st = pe + 24 + osz;
        ulong ibase = BitConverter.ToUInt64(d, (int)(pe + 48));
        for (int i = 0; i < nsec; i++) {
            uint s = st + (uint)(40 * i);
            string nm = System.Text.Encoding.ASCII.GetString(d, (int)s, 8).TrimEnd('\0');
            if (!nm.StartsWith(".text")) continue;
            uint vsz = BitConverter.ToUInt32(d, (int)(s + 8));
            uint va = BitConverter.ToUInt32(d, (int)(s + 12));
            uint roff = BitConverter.ToUInt32(d, (int)(s + 20));
            uint rsz = BitConverter.ToUInt32(d, (int)(s + 16));
            uint end = Math.Min(roff + rsz, (uint)d.Length - 5);
            for (uint o = roff; o < end; o++) {
                if (d[o] != 0xE8) continue;
                int rel = BitConverter.ToInt32(d, (int)o + 1);
                ulong srcVa = ibase + va + (o - roff);
                ulong dst = srcVa + 5 + (ulong)(long)rel;
                if (dst == tgt)
                    Console.WriteLine("{0:x}", srcVa);
            }
        }
        return 0;
    }
}


