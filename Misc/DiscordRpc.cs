using System;
using System.IO;
using System.IO.Pipes;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;

namespace OkakiiGuard.Misc;

internal static class DiscordRpc
{
    private const string ClientId = "1553533614824624190";

    public static void Start(long placeId, string year, string baseUrl, HttpClient http, Action<string> log)
    {
        new Thread(() =>
        {
            var name = "";
            try
            {
                using var doc = JsonDocument.Parse(http.GetStringAsync($"{baseUrl}/marketplace/productinfo?assetId={placeId}").Result);
                name = doc.RootElement.GetProperty("Name").GetString() ?? "";
            }
            catch { }
            string user = "", headshot = "";
            try
            {
                using var me = JsonDocument.Parse(http.GetStringAsync($"{baseUrl}/apisite/users/v1/users/authenticated").Result);
                user = me.RootElement.GetProperty("name").GetString() ?? "";
                var id = me.RootElement.GetProperty("id").GetInt64();
                using var th = JsonDocument.Parse(http.GetStringAsync($"{baseUrl}/apisite/thumbnails/v1/users/avatar-headshot?userIds={id}&size=150x150&format=png&isCircular=false").Result);
                var url = th.RootElement.GetProperty("data")[0].GetProperty("imageUrl").GetString() ?? "";
                headshot = url.StartsWith("/") ? "https://okakii.lol" + url : url;
            }
            catch { }
            var started = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            // Discord may start after the game, or restart mid-session, so keep reconnecting.
            while (true)
            {
                try { Run(placeId, year, name, user, headshot, started, log); } catch (Exception e) { log("rpc: " + e.Message); }
                Thread.Sleep(15_000);
            }
        }) { IsBackground = true }.Start();
    }

    private static void Run(long placeId, string year, string name, string user, string headshot, long started, Action<string> log)
    {
        NamedPipeClientStream? pipe = null;
        for (int i = 0; i < 10 && pipe == null; i++)
        {
            var p = new NamedPipeClientStream(".", "discord-ipc-" + i, PipeDirection.InOut);
            try { p.Connect(200); pipe = p; } catch { p.Dispose(); }
        }
        if (pipe == null) return;
        using var _ = pipe;

        Send(pipe, 0, w => { w.WriteNumber("v", 1); w.WriteString("client_id", ClientId); });
        Read(pipe);
        Send(pipe, 1, w =>
        {
            w.WriteString("cmd", "SET_ACTIVITY");
            w.WriteString("nonce", Guid.NewGuid().ToString());
            w.WriteStartObject("args");
            w.WriteNumber("pid", Environment.ProcessId);
            w.WriteStartObject("activity");
            w.WriteString("details", name.Length > 0 ? name : "In a game");
            w.WriteString("state", year.Length > 0 ? $"Playing on the {year} client" : "Playing");
            w.WriteStartObject("timestamps"); w.WriteNumber("start", started); w.WriteEndObject();
            w.WriteStartObject("assets");
            w.WriteString("large_image", "https://okakii.lol/img/okakii-logo-v2.png");
            w.WriteString("large_text", "Okakii");
            if (headshot.Length > 0) { w.WriteString("small_image", headshot); w.WriteString("small_text", "Playing as @" + user); }
            w.WriteEndObject();
            w.WriteStartArray("buttons");
            w.WriteStartObject(); w.WriteString("label", "Website"); w.WriteString("url", "https://okakii.lol"); w.WriteEndObject();
            w.WriteStartObject(); w.WriteString("label", "Discord"); w.WriteString("url", "https://discord.gg/mGSq6Qx8gU"); w.WriteEndObject();
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteEndObject();
        });
        log("rpc: " + Read(pipe));
        // Holding the pipe keeps the status up; Discord clears it when we disconnect or exit.
        while (pipe.IsConnected) Read(pipe);
    }

    private static void Send(Stream s, int op, Action<Utf8JsonWriter> body)
    {
        var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms)) { w.WriteStartObject(); body(w); w.WriteEndObject(); }
        var json = ms.ToArray();
        var frame = new byte[8 + json.Length];
        BitConverter.GetBytes(op).CopyTo(frame, 0);
        BitConverter.GetBytes(json.Length).CopyTo(frame, 4);
        json.CopyTo(frame, 8);
        s.Write(frame);
        s.Flush();
    }

    private static string Read(Stream s)
    {
        var head = new byte[8];
        s.ReadExactly(head);
        var body = new byte[BitConverter.ToInt32(head, 4)];
        s.ReadExactly(body);
        return Encoding.UTF8.GetString(body);
    }
}
