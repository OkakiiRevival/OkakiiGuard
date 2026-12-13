using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using OkakiiGuard.AntiCheat;
using OkakiiGuard.Core;
using OkakiiGuard.Misc;
using OkakiiGuard.Server;

namespace OkakiiGuard;

internal static class Program
{
    public const string Version = "17";

    private static long scanCount;

    [STAThread]
    private static int Main(string[] args)
    {
        string? Arg(string name) { int i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
        if (!int.TryParse(Arg("--parent"), out int gamePid)) return 2;
        var ticket = Arg("--ticket") ?? "";
        long.TryParse(Arg("--place"), out long placeId);
        var clientDir = Arg("--clientdir") ?? "";
        var year = Arg("--year") ?? "";
        int.TryParse(Arg("--launcher"), out int launcherPid);

        using var _ = new Mutex(true, $"OkakiiGuard_{gamePid}", out bool firstForGame);
        if (!firstForGame) return 0;

        SelfDefense.Harden();

        GuardServer.Connect(ticket, placeId);

        Process gameProc;
        try { gameProc = Process.GetProcessById(gamePid); } catch { return 0; }
        var game = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_VM_READ, false, gamePid);
        if (game == IntPtr.Zero) return 3;

        var startupNotes = new List<Finding>();
        if (!ClientCheck.Verify(gamePid, year, startupNotes, out var manifest, out var exe)) return 4;
        GameJob.Tie(gamePid, exe, startupNotes);

        var blocklist = GuardServer.Blocklist();
        GuardLog.Write("startup ok, notes=" + startupNotes.Count);
        foreach (var n in startupNotes) GuardServer.Report(n);
        var tools = new Tools(blocklist, launcherPid > 0 ? new[] { launcherPid, gamePid } : new[] { gamePid });

        var scans = new Scans(gamePid, game, clientDir, manifest, launcherPid > 0 ? new[] { launcherPid } : Array.Empty<int>());

        GuardServer.StartHeartbeat(() => Interlocked.Read(ref scanCount));

        FpsUnlock.Start(gamePid, GuardLog.Write);
        WindowTitle.Start(gamePid, GuardLog.Write);
        DiscordRpc.Start(placeId, year, GuardServer.BaseUrl, GuardServer.Http, GuardLog.Write);

        var started = DateTime.UtcNow;
        bool first = true;
        while (!gameProc.HasExited)
        {
            var found = new List<Finding>();
            void Run(Func<IEnumerable<Finding>> scan) { try { found.AddRange(scan()); } catch (Exception e) { GuardLog.Write("scan error: " + e); } }
            if (SelfDefense.DebuggerPresent())
                found.Add(new Finding("guard-debugger", true, "A debugger is attached to the Okakii anti-cheat", new(), "guard-debugger"));
            if (first) Run(scans.ClientFiles);
            Run(scans.Modules);
            Run(scans.Drivers);
            Run(scans.Handles);
            Run(scans.Memory);
            Run(scans.Threads);
            Run(scans.Debugger);
            Run(tools.Scan);
            first = false;
            Interlocked.Increment(ref scanCount);
            GuardLog.Write($"pass {scanCount} found={found.Count} strong={found.Count(f => f.Strong)}");

            foreach (var f in found.Where(f => !f.Strong)) GuardServer.Report(f);
            var strong = found.FirstOrDefault(f => f.Strong);
            if (strong != null)
            {
                try { gameProc.Kill(); } catch { }
                GuardServer.Report(strong);
                foreach (var f in found.Where(f => f.Strong && f != strong)) GuardServer.Report(f);
                Native.MessageBoxW(IntPtr.Zero,
                    "Okakii closed the game because something was tampering with it:\n\n" + strong.Summary +
                    "\n\nIf you think this is a mistake, contact staff on the Okakii Discord.",
                    "Okakii Anti-Cheat", 0x30 | 0x10000);
                break;
            }

            // Scan fast while the game is loading (when injectors usually strike), then settle.
            gameProc.WaitForExit(DateTime.UtcNow - started < TimeSpan.FromMinutes(2) ? 1500 : 4000);
        }
        Native.CloseHandle(game);
        return 0;
    }
}
