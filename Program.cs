using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using Microsoft.Win32;

namespace OkakiiGuard;

internal static class Program
{
    public const string Version = "12";
    private static string BaseUrl => Obf.Base;

    private static HttpClient http = null!;
    private static string hwid = "";
    private static long placeId;
    private static long scanCount;

    [STAThread]
    private static int Main(string[] args)
    {
        string? Arg(string name) { int i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
        if (!int.TryParse(Arg("--parent"), out int gamePid)) return 2;
        var ticket = Arg("--ticket") ?? "";
        long.TryParse(Arg("--place"), out placeId);
        var clientDir = Arg("--clientdir") ?? "";
        var year = Arg("--year") ?? "";
        int.TryParse(Arg("--launcher"), out int launcherPid);

        using var _ = new Mutex(true, $"OkakiiGuard_{gamePid}", out bool firstForGame);
        if (!firstForGame) return 0;

        SelfDefense.Harden();

        var handler = new HttpClientHandler { UseCookies = false };
        http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.Add("Cookie", Obf.Cookie + ticket);
        http.DefaultRequestHeaders.UserAgent.ParseAdd(Obf.Ua + Version);
        hwid = MachineId();

        Process gameProc;
        try { gameProc = Process.GetProcessById(gamePid); } catch { return 0; }
        var game = Native.OpenProcess(Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_VM_READ, false, gamePid);
        if (game == IntPtr.Zero) return 3;

        Dictionary<string, string>? manifest = null;
        // Only vouch for a genuine Okakii client, or the guard could be aimed at any harmless
        // process and heartbeat while the real game runs unscanned. No heartbeat = server kick.
        var clientHashes = new HashSet<string> { "3261e175b6cdc5bf11a1635ea2ce76ee9a34ed70471cbaf13d818190d7690b42" }; // 2015 client, no manifest
        foreach (var y in new[] { year, "2018", "2021" }.Distinct())
        {
            Dictionary<string, string>? m = null;
            for (int i = 0; m == null && i < 3; i++)
            {
                if (i > 0) Thread.Sleep(2000);
                try { m = Scans.ParseManifest(http.GetStringAsync($"{BaseUrl}{Obf.ManPre}{y}{Obf.ManSuf}{DateTime.UtcNow.Ticks}").Result); } catch { }
            }
            if (y == year) manifest = m;
            if (m != null) clientHashes.UnionWith(m.Values);
        }
        string? exe = null, exeHash = null;
        try { exe = Native.ProcessPath(gamePid); if (exe != null) exeHash = Trust.Sha256(exe); } catch { }
        var exeName = Path.GetFileName(exe ?? "").ToLowerInvariant();
        if (exeName != "okakiiplayerbeta.exe" && exeName != "robloxplayerbeta.exe") { DebugLog("not a client: " + exe); return 4; }
        var startupNotes = new List<Finding>();
        if (exeHash == null || !clientHashes.Contains(exeHash))
            startupNotes.Add(new Finding("unknown-client-build", false, "Game exe doesn't match any published Okakii client",
                new() { new(exe, exeHash, null, "year " + year) }, "client-exe"));

        // The game lives in a kill-on-close job owned only by us: however the guard dies
        // (Task Manager, taskkill, crash), Windows closes the game with it.
        var job = Native.CreateJobObjectW(IntPtr.Zero, null);
        var limits = new Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        limits.BasicLimitInformation.LimitFlags = Native.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        var gameCtl = Native.OpenProcess(Native.PROCESS_SET_QUOTA | Native.PROCESS_TERMINATE, false, gamePid);
        if (job == IntPtr.Zero || gameCtl == IntPtr.Zero
            || !Native.SetInformationJobObject(job, 9, ref limits, (uint)System.Runtime.InteropServices.Marshal.SizeOf<Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            || !Native.AssignProcessToJobObject(job, gameCtl))
            startupNotes.Add(new Finding("job-failed", false, "Couldn't tie the game to the anti-cheat (it won't close if the guard is killed; the server kick still applies)",
                new() { new(exe, null, null, "win32 error " + System.Runtime.InteropServices.Marshal.GetLastWin32Error()) }, "job"));
        if (gameCtl != IntPtr.Zero) Native.CloseHandle(gameCtl);
        GC.KeepAlive(job);

        string? blocklist = null;
        try { blocklist = http.GetStringAsync($"{BaseUrl}{Obf.Block}{DateTime.UtcNow.Ticks}").Result; } catch { }
        DebugLog("startup ok, notes=" + startupNotes.Count);
        foreach (var n in startupNotes) Report(n);
        var tools = new Tools(blocklist, launcherPid > 0 ? new[] { launcherPid, gamePid } : new[] { gamePid });

        var scans = new Scans(gamePid, game, clientDir, manifest, launcherPid > 0 ? new[] { launcherPid } : Array.Empty<int>());

        // Each beat answers the server's one-time nonce with an HMAC over it and the scan count,
        // so a beat can't be replayed or sent without this binary, and a frozen scan loop goes stale.
        var heartbeat = new Thread(() =>
        {
            var nonce = "";
            while (true)
            {
                var n = Interlocked.Read(ref scanCount);
                var sig = nonce.Length == 0 ? "" :
                    Convert.ToHexString(HMACSHA256.HashData(Obf.Key, Encoding.UTF8.GetBytes(nonce + "|" + n))).ToLowerInvariant();
                bool ok = false;
                try
                {
                    using var doc = JsonDocument.Parse(PostRead(Obf.Hb, "{\"n\":\"" + nonce + "\",\"s\":" + n + ",\"sig\":\"" + sig + "\"}"));
                    ok = doc.RootElement.TryGetProperty("ok", out var o) && o.ValueKind == JsonValueKind.True;
                    nonce = doc.RootElement.TryGetProperty("n", out var nn) ? nn.GetString() ?? "" : "";
                }
                catch { nonce = ""; }
                Thread.Sleep(ok ? 15_000 : 2_000);
            }
        }) { IsBackground = true };
        heartbeat.Start();
        FpsUnlock.Start(gamePid, DebugLog);
        WindowTitle.Start(gamePid, DebugLog);
        DiscordRpc.Start(placeId, year, BaseUrl, http, DebugLog);

        var started = DateTime.UtcNow;
        bool first = true;
        while (!gameProc.HasExited)
        {
            var found = new List<Finding>();
            void Run(Func<IEnumerable<Finding>> scan) { try { found.AddRange(scan()); } catch (Exception e) { DebugLog("scan error: " + e); } }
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
            DebugLog($"pass {scanCount} found={found.Count} strong={found.Count(f => f.Strong)}");

            foreach (var f in found.Where(f => !f.Strong)) Report(f);
            var strong = found.FirstOrDefault(f => f.Strong);
            if (strong != null)
            {
                try { gameProc.Kill(); } catch { }
                Report(strong);
                foreach (var f in found.Where(f => f.Strong && f != strong)) Report(f);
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

    private static void Report(Finding f)
    {
        var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("kind", f.Kind);
            w.WriteString("severity", f.Strong ? "strong" : "weak");
            w.WriteString("summary", f.Summary);
            w.WriteNumber("placeId", placeId);
            w.WriteString("guardVersion", Version);
            w.WriteString("hwid", hwid);
            w.WriteStartArray("evidence");
            foreach (var e in f.Evidence)
            {
                w.WriteStartObject();
                w.WriteString("path", e.path);
                w.WriteString("sha256", e.sha256);
                w.WriteString("signer", e.signer);
                w.WriteString("detail", e.detail);
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }
        var body = Encoding.UTF8.GetString(ms.ToArray());
        if (Environment.GetEnvironmentVariable("OKAKII_GUARD_DEBUG") == "1")
            try { File.AppendAllText(Path.Combine(Path.GetTempPath(), "OkakiiGuard.log"), $"{DateTime.Now:O} {body}" + Environment.NewLine); } catch { }
        Post(Obf.Rep, body);
    }

    private static void DebugLog(string line)
    {
        if (Environment.GetEnvironmentVariable("OKAKII_GUARD_DEBUG") == "1")
            try { File.AppendAllText(Path.Combine(Path.GetTempPath(), "OkakiiGuard.log"), $"{DateTime.Now:O} {line}" + Environment.NewLine); } catch { }
    }

    private static string PostRead(string path, string json)
    {
        using var content = new StringContent(json, Encoding.UTF8, "application/json");
        using var resp = http.PostAsync($"{BaseUrl}/{path}", content).Result;
        return resp.Content.ReadAsStringAsync().Result;
    }

    private static void Post(string path, string json)
    {
        try
        {
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            http.PostAsync($"{BaseUrl}/{path}", content).Wait();
        }
        catch { }
    }

    private static string MachineId()
    {
        try
        {
            using var key = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(Obf.RegPath);
            var guid = key?.GetValue(Obf.RegVal) as string ?? "";
            return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Obf.Salt + guid))).ToLowerInvariant();
        }
        catch { return ""; }
    }
}
