using System;
using System.IO;
using System.Collections.Generic;
using System.Text;

// List interesting command-like strings in .rdata (sleep/rest/fatigue/warp/set_time)
class Strings
{
    static int Main(string[] args)
    {
        string path = @"D:\SteamLibrary\steamapps\common\American Truck Simulator\bin\win_x64\amtrucks.exe";
        byte[] data = File.ReadAllBytes(path);
        uint pe = BitConverter.ToUInt32(data, 0x3C);
        ushort numSec = BitConverter.ToUInt16(data, (int)(pe + 6));
        ushort optSize = BitConverter.ToUInt16(data, (int)(pe + 20));
        uint secTable = pe + 24 + optSize;
        uint rOff = 0, rSize = 0;
        for (int i = 0; i < numSec; i++)
        {
            uint s = secTable + (uint)(40 * i);
            string name = Encoding.ASCII.GetString(data, (int)s, 8).TrimEnd('\0');
            if (name == ".rdata") { rOff = BitConverter.ToUInt32(data, (int)(s + 20)); rSize = BitConverter.ToUInt32(data, (int)(s + 16)); }
        }
        string[] pats = args.Length > 0 ? args : new string[] { "sleep", "rest", "fatigue", "set_time", "warp" };
        var hits = new HashSet<string>();
        for (uint i = rOff; i < rOff + rSize - 1; i++)
        {
            byte b = data[i];
            if (b < 0x20 || b > 0x7E) continue;
            uint j = i;
            var sb = new StringBuilder();
            while (j < data.Length && data[j] >= 0x20 && data[j] <= 0x7E && sb.Length < 80)
            { sb.Append((char)data[j]); j++; }
            string str = sb.ToString();
            if (str.Length < 4) { i = j; continue; }
            foreach (var p in pats)
                if (str.IndexOf(p, StringComparison.OrdinalIgnoreCase) >= 0) { hits.Add(str); break; }
            i = j;
        }
        var list = new List<string>(hits);
        list.Sort();
        foreach (var s in list) Console.WriteLine(s);
        Console.WriteLine("--- {0} strings", list.Count);
        return 0;
    }
}
