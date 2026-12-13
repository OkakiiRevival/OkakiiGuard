using System;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using Microsoft.Win32;
using OkakiiGuard.AntiCheat;
using OkakiiGuard.Core;

namespace OkakiiGuard.Server;

/// <summary>Everything the guard says to the Okakii server: signing in, manifests, heartbeats and reports.</summary>
internal static class GuardServer
{
    public static string BaseUrl => Obf.Base;
    public static HttpClient Http { get; private set; } = null!;

    private static string hwid = "";
    private static long placeId;

    /// <summary>Signs in with the player's own launch ticket.</summary>
    public static void Connect(string ticket, long place)
    {
        placeId = place;
        var handler = new HttpClientHandler { UseCookies = false };
        Http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        Http.DefaultRequestHeaders.Add("Cookie", Obf.Cookie + ticket);
        Http.DefaultRequestHeaders.UserAgent.ParseAdd(Obf.Ua + Program.Version);
        hwid = MachineId();
    }

    public static string Manifest(string year) =>
        Http.GetStringAsync($"{BaseUrl}{Obf.ManPre}{year}{Obf.ManSuf}{DateTime.UtcNow.Ticks}").Result;

    public static string? Blocklist()
    {
        try { return Http.GetStringAsync($"{BaseUrl}{Obf.Block}{DateTime.UtcNow.Ticks}").Result; } catch { return null; }
    }

    // Each beat answers the server's one-time nonce with an HMAC over it and the scan count,
    // so a beat can't be replayed or sent without this binary, and a frozen scan loop goes stale.
    public static void StartHeartbeat(Func<long> scanCount)
    {
        var heartbeat = new Thread(() =>
        {
            var nonce = "";
            while (true)
            {
                var n = scanCount();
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
    }

    public static void Report(Finding f)
    {
        var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("kind", f.Kind);
            w.WriteString("severity", f.Strong ? "strong" : "weak");
            w.WriteString("summary", f.Summary);
            w.WriteNumber("placeId", placeId);
            w.WriteString("guardVersion", Program.Version);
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
        GuardLog.Write(body);
        Post(Obf.Rep, body);
    }

    private static string PostRead(string path, string json)
    {
        using var content = new StringContent(json, Encoding.UTF8, "application/json");
        using var resp = Http.PostAsync($"{BaseUrl}/{path}", content).Result;
        return resp.Content.ReadAsStringAsync().Result;
    }

    private static void Post(string path, string json)
    {
        try
        {
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            Http.PostAsync($"{BaseUrl}/{path}", content).Wait();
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
