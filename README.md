# OkakiiGuard

Windows anti-cheat for [Okakii](https://okakii.lol) game clients. A small, single-file
NativeAOT executable the launcher starts alongside each game. It verifies the client is a
genuine, unmodified Okakii build and watches the running game for tampering, reporting to the
server over signed heartbeats and closing the game on a confirmed strong detection.

> **Private.** This repo is intentionally private — publishing detection logic would just hand
> it to the people it's meant to stop. The real backstop is server-side: the guard's signed
> heartbeat lets the server kick a client whose guard goes silent, so bypassing the guard
> locally still loses the session.

## How it runs

The launcher spawns it per game:

```
OkakiiGuard.exe --parent <gamePid> --ticket <session> --place <id> --year <2018|2021|...> --clientdir <path> [--launcher <pid>]
```

- Authenticates to the server with the player's own launch ticket (no secrets baked in).
- Fetches the per-year client manifest and confirms the game exe (and its shipped DLLs) match.
- Ties the game into a kill-on-close job object, so killing the guard closes the game.
- Signs each heartbeat with an HMAC over the server's nonce + scan count — a frozen or spoofed
  guard goes stale and the server kicks it.
- Runs the scan loop until the game exits; a **strong** finding closes the game and reports it,
  **weak** findings are reported for staff review only.

## Source layout

One project and one exe (the launcher downloads only `OkakiiGuard.exe`), split into modules. Each folder is
a namespace of the same name, e.g. `Misc/` is `OkakiiGuard.Misc`.

| Module | File | Responsibility |
|--------|------|----------------|
| `OkakiiGuard` | `Program.cs` | Entry point: arguments, start-up order, scan loop, closing the game. |
| `OkakiiGuard.AntiCheat` | `Scans.cs` | Detections: loaded modules, **kernel drivers**, handles, memory, threads, debugger. |
| | `Tools.cs` | Known-tool / blocklist process checks. |
| | `Trust.cs` | Signature/trust evaluation (WinVerifyTrust + publisher allowlist, location rules). |
| | `ClientCheck.cs` | Confirms the process is a published Okakii client. |
| | `GameJob.cs` | Kill-on-close job: if the guard dies, the game closes. |
| | `SelfDefense.cs` | Anti-debug / self-protection for the guard itself. |
| | `Finding.cs` | What a detection reports (strong or weak, with evidence). |
| `OkakiiGuard.Misc` | `DiscordRpc.cs` | Discord Rich Presence (game name, year, headshot, Website/Discord buttons). |
| | `FpsUnlock.cs` | Built-in FPS unlocker (writes the scheduler frame target in the game process). |
| | `WindowTitle.cs` | Renames the game window to Okakii and gives it the icon. |
| `OkakiiGuard.Server` | `GuardServer.cs` | Sign-in, manifests, blocklist, signed heartbeats, reports. |
| `OkakiiGuard.Core` | `Native.cs` | P/Invoke declarations and native structs. |
| | `Obf.cs` | Lightly obfuscated endpoint/key constants. |
| | `GuardLog.cs` | Debug log, only with `OKAKII_GUARD_DEBUG=1`. |

Features that aren't about cheating go in `Misc`. `AntiCheat` and `Misc` don't use each other.

## Detections

- **Client integrity** — game exe and shipped DLLs must match the year's manifest; a foreign or
  modified file in the client folder is strong.
- **Modules** — a DLL loaded into the game that is unsigned and from a user-writable folder is
  strong; unknown-publisher modules are reported.
- **Kernel drivers** — an unsigned driver from a user-writable folder (the classic cheat IOCTL
  driver) is strong, as is a driver whose file was deleted after loading (load-and-unlink).
  Legit OS/vendor drivers live under `\Windows` and are trusted by location.
- **Handles / memory / threads / debugger** — cross-process handles to the game, suspicious
  memory regions, injected threads, and attached debuggers.

## Build

NativeAOT, Windows x64. Needs the .NET SDK and the VS C++ build tools (for the native linker).

```
dotnet publish -c Release -r win-x64 -o dist
```

Output: `dist/OkakiiGuard.exe`.

## Deploy

The launcher auto-updates it: bump the served `OkakiiClient` download's `OkakiiGuard.version`
and replace `OkakiiGuard.exe` in the download directory. The `Version` constant in `Program.cs`
is the internal build number included in reports (independent of the served version file).
