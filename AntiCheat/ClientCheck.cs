using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using OkakiiGuard.Core;
using OkakiiGuard.Server;

namespace OkakiiGuard.AntiCheat;

/// <summary>Is the process we were pointed at really an Okakii game client?</summary>
internal static class ClientCheck
{
    /// <summary>
    /// Only vouch for a genuine Okakii client, or the guard could be aimed at any harmless
    /// process and heartbeat while the real game runs unscanned. No heartbeat = server kick.
    /// </summary>
    /// <returns>False when it isn't a game client at all: the guard must not vouch for it.</returns>
    public static bool Verify(int gamePid, string year, List<Finding> notes, out Dictionary<string, string>? manifest, out string? exe)
    {
        manifest = null;
        exe = null;
        var clientHashes = new HashSet<string> { "3261e175b6cdc5bf11a1635ea2ce76ee9a34ed70471cbaf13d818190d7690b42" }; // 2015 client, no manifest
        foreach (var y in new[] { year, "2018", "2021" }.Distinct())
        {
            Dictionary<string, string>? m = null;
            for (int i = 0; m == null && i < 3; i++)
            {
                if (i > 0) Thread.Sleep(2000);
                try { m = Scans.ParseManifest(GuardServer.Manifest(y)); } catch { }
            }
            if (y == year) manifest = m;
            if (m != null) clientHashes.UnionWith(m.Values);
        }
        string? exeHash = null;
        try { exe = Native.ProcessPath(gamePid); if (exe != null) exeHash = Trust.Sha256(exe); } catch { }
        var exeName = Path.GetFileName(exe ?? "").ToLowerInvariant();
        if (exeName != "okakiiplayerbeta.exe" && exeName != "robloxplayerbeta.exe") { GuardLog.Write("not a client: " + exe); return false; }
        if (exeHash == null || !clientHashes.Contains(exeHash))
            notes.Add(new Finding("unknown-client-build", false, "Game exe doesn't match any published Okakii client",
                new() { new(exe, exeHash, null, "year " + year) }, "client-exe"));
        return true;
    }
}
