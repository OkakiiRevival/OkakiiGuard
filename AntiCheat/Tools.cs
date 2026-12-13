using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using OkakiiGuard.Core;

namespace OkakiiGuard.AntiCheat;

/// <summary>
/// Cheat tools running anywhere on the PC while the game is open, not only ones already touching it.
/// Names are matched against the exe name and its version resource (survives renaming the file);
/// window titles only for unsigned programs, so a browser tab about a cheat doesn't count.
/// </summary>
internal sealed class Tools
{
    private readonly string[] terms;
    private readonly string[] generic = Obf.Generic.Split('|');
    private readonly HashSet<string> blockedHashes;
    private readonly HashSet<int> ignoredPids;
    private readonly Dictionary<string, string?> hits = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, FileTrust> trusts = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> reported = new();
    private readonly HashSet<string> pending = new();

    public Tools(string? blocklistJson, IEnumerable<int> ignoredPids)
    {
        var t = Obf.Tools.Split('|').ToList();
        blockedHashes = new(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (!string.IsNullOrEmpty(blocklistJson))
            {
                using var doc = JsonDocument.Parse(blocklistJson);
                if (doc.RootElement.TryGetProperty("terms", out var tt))
                    t.AddRange(tt.EnumerateArray().Select(x => x.GetString()?.ToLowerInvariant()).Where(x => !string.IsNullOrWhiteSpace(x))!);
                if (doc.RootElement.TryGetProperty("sha256", out var hh))
                    foreach (var h in hh.EnumerateArray()) if (h.GetString() is { Length: 64 } s) blockedHashes.Add(s);
            }
        }
        catch { }
        terms = t.Distinct().ToArray();
        this.ignoredPids = new(ignoredPids) { Environment.ProcessId };
    }

    public static string? Match(string text, IEnumerable<string> words)
    {
        var lower = text.ToLowerInvariant();
        return words.FirstOrDefault(w => w.Length > 0 && lower.Contains(w));
    }

    // Signature checks are slow (hundreds of processes), so only run them on a name match.
    private FileTrust TrustOf(string path)
    {
        if (trusts.TryGetValue(path, out var t)) return t;
        return trusts[path] = File.Exists(path) ? Trust.Evaluate(path) : new FileTrust(TrustLevel.Unsigned, null, "", true);
    }

    private string? Inspect(string path)
    {
        if (hits.TryGetValue(path, out var cached)) return cached;
        var names = new List<string> { Path.GetFileName(path) };
        try
        {
            var vi = FileVersionInfo.GetVersionInfo(path);
            names.AddRange(new[] { vi.ProductName, vi.FileDescription, vi.OriginalFilename, vi.InternalName, vi.CompanyName }.Where(n => !string.IsNullOrEmpty(n))!);
        }
        catch { }
        var all = string.Join(" | ", names);
        string? hit = Match(all, terms);
        if (hit != null && TrustOf(path).Level == TrustLevel.Trusted) hit = null;
        if (hit == null && Match(all, generic) is { } g)
        {
            var t = TrustOf(path);
            if (t.Level == TrustLevel.Unsigned && t.UserWritableLocation) hit = g;
        }
        if (hit == null && blockedHashes.Count > 0 && Trust.IsUserWritable(path) && blockedHashes.Contains(TrustOf(path).Sha256)) hit = "blocked file";
        return hits[path] = hit;
    }

    public IEnumerable<Finding> Scan()
    {
        var results = new List<Finding>();
        var paths = new Dictionary<int, string>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (p.Id <= 4 || ignoredPids.Contains(p.Id)) continue;
                var path = Native.ProcessPath(p.Id);
                if (path == null) continue;
                paths[p.Id] = path;
                if (Inspect(path) is { } hit) Add(results, path, TrustOf(path), $"matched \"{hit}\"");
            }
        }

        // Window titles of unsigned programs (executors often ship as a renamed, unsigned exe).
        var sb = new StringBuilder(256);
        var hwnd = IntPtr.Zero;
        for (int guard = 0; guard < 20000; guard++)
        {
            hwnd = Native.FindWindowExW(IntPtr.Zero, hwnd, null, null);
            if (hwnd == IntPtr.Zero) break;
            sb.Clear();
            if (Native.GetWindowTextW(hwnd, sb, sb.Capacity) <= 0) continue;
            Native.GetWindowThreadProcessId(hwnd, out var pid);
            if (!paths.TryGetValue((int)pid, out var path)) continue;
            var hit = Match(sb.ToString(), terms);
            if (hit == null || TrustOf(path).Level != TrustLevel.Unsigned) continue;
            Add(results, path, TrustOf(path), $"window \"{sb}\" matched \"{hit}\"");
        }

        // A hit must still be there on the next pass before it closes the game.
        var now = new HashSet<string>(results.Select(r => r.DedupeKey));
        var confirmed = results.Where(r => pending.Contains(r.DedupeKey) && reported.Add(r.DedupeKey)).ToList();
        pending.Clear();
        pending.UnionWith(now);
        return confirmed;
    }

    private static void Add(List<Finding> results, string path, FileTrust trust, string detail)
    {
        var key = "tool|" + path;
        if (results.Any(r => r.DedupeKey == key)) return;
        results.Add(new Finding("cheat-tool", true, $"{Path.GetFileName(path)} is a cheat/injection tool. Close it before playing.",
            new() { new(path, trust.Sha256, trust.Signer, detail) }, key));
    }
}
