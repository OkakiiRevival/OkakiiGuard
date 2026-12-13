using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using OkakiiGuard.Core;

namespace OkakiiGuard.Misc;

// Rebrands the game window: the 2018 client builds its "Roblox" title at runtime and the 2021
// client's strings are VMProtect-packed, so neither can be patched in the exe. Renames any of the
// game's top-level windows titled "Roblox..." and gives them the Okakii icon (taskbar + title bar).
internal static class WindowTitle
{
    private const string Title = "Okakii";
    private const uint WM_SETICON = 0x0080;

    public static void Start(int gamePid, Action<string> log)
    {
        new Thread(() =>
        {
            try { Run(gamePid, log); }
            catch (Exception e) { log("title: " + e.Message); }
        }) { IsBackground = true, Priority = ThreadPriority.BelowNormal }.Start();
    }

    private static void Run(int gamePid, Action<string> log)
    {
        IntPtr big = IntPtr.Zero, small = IntPtr.Zero;
        var self = Environment.ProcessPath;
        if (self != null) ExtractIconExW(self, 0, out big, out small, 1);

        using var proc = Process.GetProcessById(gamePid);
        var text = new StringBuilder(256);
        while (!proc.HasExited)
        {
            var w = IntPtr.Zero;
            while ((w = Native.FindWindowExW(IntPtr.Zero, w, null, null)) != IntPtr.Zero)
            {
                Native.GetWindowThreadProcessId(w, out uint pid);
                if (pid != gamePid) continue;
                text.Clear();
                Native.GetWindowTextW(w, text, text.Capacity);
                var t = text.ToString();
                if (!t.StartsWith("Roblox", StringComparison.OrdinalIgnoreCase)) continue;
                SetWindowTextW(w, Title + t.Substring(6));
                if (big != IntPtr.Zero) SendMessageW(w, WM_SETICON, (IntPtr)1, big);
                if (small != IntPtr.Zero) SendMessageW(w, WM_SETICON, (IntPtr)0, small);
                log("title: renamed window " + w);
            }
            proc.WaitForExit(1000);
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern bool SetWindowTextW(IntPtr hwnd, string text);
    [DllImport("user32.dll")] private static extern IntPtr SendMessageW(IntPtr hwnd, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] private static extern uint ExtractIconExW(string file, int index, out IntPtr large, out IntPtr small, uint count);
}
