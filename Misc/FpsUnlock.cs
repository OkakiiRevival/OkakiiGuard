using System;
using System.Diagnostics;
using System.Threading;
using OkakiiGuard.Core;

namespace OkakiiGuard.Misc;

// Built-in FPS unlocker. Same approach as rbxfpsunlocker's 32-bit path (github.com/axstin/rbxfpsunlocker, MIT):
// find GetTaskScheduler via its caller's signature, read the TaskScheduler singleton, find the frame-delay
// double (1/60) inside it and overwrite it. Verified on the 2018 and 2021 clients; older builds just don't match.
internal static class FpsUnlock
{
    public const int TargetFps = 99999;

    // 55 8B EC 83 EC 10 56 E8 ?? ?? ?? ?? 8B F0 8D 45 F0  (caller of GetTaskScheduler, "non-ltcg" sig)
    private static readonly byte?[] CallerSig = { 0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x10, 0x56, 0xE8, null, null, null, null, 0x8B, 0xF0, 0x8D, 0x45, 0xF0 };
    // A1 ?? ?? ?? ?? 8B 4D F4  (mov eax, [TaskScheduler*]; mov ecx, [ebp-0Ch])
    private static readonly byte?[] MovSig = { 0xA1, null, null, null, null, 0x8B, 0x4D, 0xF4 };

    public static void Start(int gamePid, Action<string> log)
    {
        new Thread(() =>
        {
            try { Run(gamePid, log); }
            catch (Exception e) { log("fps: " + e.Message); }
        }) { IsBackground = true, Priority = ThreadPriority.BelowNormal }.Start();
    }

    private static void Run(int gamePid, Action<string> log)
    {
        var h = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_VM_READ | Native.PROCESS_VM_WRITE | Native.PROCESS_VM_OPERATION, false, gamePid);
        if (h == IntPtr.Zero) { log("fps: open failed"); return; }
        try
        {
            using var proc = Process.GetProcessById(gamePid);
            long tsPtr = 0, delayAddr = 0;
            var target = BitConverter.GetBytes(1.0 / TargetFps);
            for (int tick = 0; !proc.HasExited; tick++)
            {
                if (tsPtr == 0)
                {
                    if (tick > 60) { log("fps: signature not found, giving up"); return; } // not a supported build
                    tsPtr = FindSchedulerPointer(h, proc);
                }
                else if (delayAddr == 0)
                {
                    delayAddr = FindFrameDelay(h, ReadU32(h, tsPtr));
                    if (delayAddr != 0) log($"fps: frame delay at {delayAddr:X}");
                }
                else
                {
                    var cur = new byte[8];
                    if (!Native.ReadProcessMemory(h, (IntPtr)delayAddr, cur, (UIntPtr)8, out _)) { delayAddr = 0; continue; }
                    // Only overwrite our own target or the stock 1/60, never an unrelated value if the object moved.
                    var v = BitConverter.ToDouble(cur, 0);
                    if (v != 1.0 / TargetFps)
                    {
                        if (Math.Abs(v - 1.0 / 60) < 1e-12) Native.WriteProcessMemory(h, (IntPtr)delayAddr, target, (UIntPtr)8, out _);
                        else delayAddr = 0;
                    }
                }
                proc.WaitForExit(2000);
            }
        }
        finally { Native.CloseHandle(h); }
    }

    private static long FindSchedulerPointer(IntPtr h, Process proc)
    {
        proc.Refresh();
        var mod = proc.MainModule;
        if (mod == null) return 0;
        long b = (long)mod.BaseAddress;
        var image = new byte[mod.ModuleMemorySize];
        const int chunk = 0x10000;
        var buf = new byte[chunk];
        for (int off = 0; off < image.Length; off += chunk)
        {
            int n = Math.Min(chunk, image.Length - off);
            if (Native.ReadProcessMemory(h, (IntPtr)(b + off), buf, (UIntPtr)n, out _)) Buffer.BlockCopy(buf, 0, image, off, n);
        }
        int at = Find(image, CallerSig, 0, image.Length);
        if (at < 0) return 0;
        int gts = at + 12 + BitConverter.ToInt32(image, at + 8);
        if (gts < 0 || gts + 0x100 > image.Length) return 0;
        int mov = Find(image, MovSig, gts, gts + 0x100);
        return mov < 0 ? 0 : BitConverter.ToUInt32(image, mov + 1);
    }

    private static long FindFrameDelay(IntPtr h, long scheduler)
    {
        if (scheduler == 0) return 0;
        var buf = new byte[0x100];
        if (!Native.ReadProcessMemory(h, (IntPtr)(scheduler + 0x100), buf, (UIntPtr)buf.Length, out _)) return 0;
        for (int i = 0; i <= buf.Length - 8; i += 4)
            if (Math.Abs(BitConverter.ToDouble(buf, i) - 1.0 / 60) < 1e-12) return scheduler + 0x100 + i;
        return 0;
    }

    private static long ReadU32(IntPtr h, long addr)
    {
        var b = new byte[4];
        return Native.ReadProcessMemory(h, (IntPtr)addr, b, (UIntPtr)4, out _) ? BitConverter.ToUInt32(b, 0) : 0;
    }

    private static int Find(byte[] data, byte?[] sig, int from, int to)
    {
        for (int i = from; i <= to - sig.Length; i++)
        {
            int j = 0;
            while (j < sig.Length && (sig[j] == null || data[i + j] == sig[j])) j++;
            if (j == sig.Length) return i;
        }
        return -1;
    }
}
