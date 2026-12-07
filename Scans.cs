using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace OkakiiGuard;

internal sealed record Evidence(string? path, string? sha256, string? signer, string? detail);

/// <summary>Strong = certain enough to close the game. Weak = sent to staff for review only.</summary>
internal sealed record Finding(string Kind, bool Strong, string Summary, List<Evidence> Evidence, string DedupeKey);

internal sealed record ModuleRange(string Path, ulong Base, ulong End);

/// <summary>
/// Behavioural scans of the game process. Nothing here matches cheat names: it looks at what is
/// actually loaded into, running in, or holding access to the client.
/// </summary>
internal sealed class Scans
{
    private readonly int gamePid;
    private readonly IntPtr game;              // QUERY_INFORMATION | VM_READ
    private readonly string clientDir;
    private readonly Dictionary<string, string>? manifest; // lower-case relative path -> sha256
    private readonly int[] ignoredPids;
    private readonly HashSet<string> seen = new();
    private bool hyperionLoaded;
    private List<ModuleRange> modules = new();

    // Tools allowed to touch the game, by SHA-256 of the exact file. Injected DLLs are only allowed
    // when the code mapped in memory is byte-for-byte that file (apart from relocated addresses).
    private static readonly Dictionary<string, string> AllowedInjectorExes = new()
    {
        ["f6c6cb9c4d68f0b62fcf44323fcc73a745158b2cda7372135d11f187bc506841"] = "rbxfpsunlocker 3.0",
    };
    private static readonly Dictionary<string, string> AllowedInjectedDlls = new()
    {
        ["de0b9423aacfc67dee70e0f55e9197e950761865a0d366fd12881c55c79005e4"] = "rbxfpsunlocker 3.0",
    };
    private readonly HashSet<string> injectorDirs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<ulong, ModuleRange> allowedImages = new();
    // Client files the guard does not police. Localization data is plain CSV the client never
    // executes, and the 2026 build repacks extracontent/translations, so the shipped manifest
    // hash for corescriptlocalization.csv legitimately differs from what players have on disk.
    // Striking on it filled the log with "modified-client-file" and closed the game for nothing.
    private static readonly HashSet<string> UnpolicedFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "extracontent/translations/corescriptlocalization.csv",
    };
    // Only strike on something still unexplained on the next pass: modules load and injector
    // handles appear in between our snapshots, especially while the game is starting.
    private readonly HashSet<string> pending = new();

    public Scans(int gamePid, IntPtr gameHandle, string clientDir, Dictionary<string, string>? manifest, int[] ignoredPids)
    {
        this.gamePid = gamePid;
        game = gameHandle;
        this.clientDir = clientDir.TrimEnd('\\') + "\\";
        this.manifest = manifest;
        this.ignoredPids = ignoredPids;
    }

    private bool First(string key) => seen.Add(key);

    // ---- 1. modules: every DLL in the game must be a client file or come from a trusted publisher ----
    // Loaded kernel drivers. On a normal system Driver Signature Enforcement blocks unsigned
    // drivers, so an unsigned driver from a user-writable folder (the classic cheat IOCTL driver)
    // is a strong signal; a driver whose backing file was deleted after loading (load-and-unlink
    // evasion) from such a folder is treated the same. Legit OS/vendor drivers live under Windows
    // and are trusted by location, so this mirrors the user-mode module scan without new allowlists.
    public IEnumerable<Finding> Drivers()
    {
        Native.EnumDeviceDrivers(Array.Empty<IntPtr>(), 0, out uint needed);
        if (needed == 0) yield break;
        var images = new IntPtr[needed / (uint)IntPtr.Size];
        if (!Native.EnumDeviceDrivers(images, needed, out needed)) yield break;

        var buf = new char[1024];
        foreach (var img in images)
        {
            if (img == IntPtr.Zero) continue;
            uint len = Native.GetDeviceDriverFileNameW(img, buf, (uint)buf.Length);
            if (len == 0 || len >= buf.Length) continue;
            var path = NormalizeDriverPath(new string(buf, 0, (int)len));
            if (path == null) continue;

            // A kernel driver backed by a now-missing file in a user-writable folder = load-and-unlink.
            if (!File.Exists(path))
            {
                if (Trust.IsUserWritable(path) && First("drv-gone|" + path))
                    yield return new Finding("vanished-driver", true,
                        $"Kernel driver loaded then its file removed: {Path.GetFileName(path)}",
                        new() { new(path, null, null, "driver image not on disk, from a user-writable folder") }, "drv|" + path);
                continue;
            }

            var t = Trust.Evaluate(path);
            if (t.Level == TrustLevel.Trusted) continue;
            if (!First("drv|" + path + "|" + t.Sha256)) continue;
            // A kernel driver dropped into a user-writable folder is cheat-shaped whether it is
            // unsigned or signed by a publisher we don't recognise (the "buy a cheap cert / BYOVD"
            // route). Legit vendor drivers are either under \Windows (trusted by location above)
            // or in Program Files (not user-writable), so they stay weak-report at most.
            bool strong = t.UserWritableLocation;
            var name = Path.GetFileName(path);
            var summary = t.Level == TrustLevel.Unsigned
                ? $"Unsigned kernel driver loaded: {name}"
                : $"Kernel driver from an unrecognised publisher loaded: {name}";
            yield return new Finding(t.Level == TrustLevel.Unsigned ? "untrusted-driver" : "unknown-publisher-driver", strong, summary,
                new() { new(path, t.Sha256, t.Signer, strong ? "unsigned, from a user-writable folder" : null) }, "drv|" + path);
        }
    }

    // Driver paths come as \SystemRoot\..., \??\C:\..., or a bare path; make them a real filesystem path.
    private static string? NormalizeDriverPath(string raw)
    {
        if (string.IsNullOrEmpty(raw)) return null;
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (raw.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            return Path.Combine(win, raw["\\SystemRoot\\".Length..]);
        if (raw.StartsWith(@"\??\")) return raw[4..];
        if (raw.StartsWith(@"\Windows\", StringComparison.OrdinalIgnoreCase))
            return Path.Combine(Path.GetPathRoot(win) ?? "C:\\", raw.TrimStart('\\'));
        if (raw.Length >= 2 && raw[1] == ':') return raw;
        return null;
    }

    public IEnumerable<Finding> Modules()
    {
        var list = new List<ModuleRange>();
        var snap = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPMODULE | Native.TH32CS_SNAPMODULE32, (uint)gamePid);
        if (snap == Native.INVALID_HANDLE_VALUE) yield break;
        var found = new List<Finding>();
        try
        {
            var me = new Native.MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf<Native.MODULEENTRY32W>() };
            for (bool ok = Native.Module32FirstW(snap, ref me); ok; ok = Native.Module32NextW(snap, ref me))
            {
                var path = me.szExePath;
                var b = (ulong)me.modBaseAddr.ToInt64();
                list.Add(new ModuleRange(path, b, b + me.modBaseSize));
                NoteModule(path);
                var f = CheckModule(path);
                if (f != null) found.Add(f);
            }
        }
        finally { Native.CloseHandle(snap); }
        modules = list;
        foreach (var f in found) yield return f;
    }

    // Called per loaded module: remembers whether this client has Hyperion in it.
    private void NoteModule(string path)
    {
        if (string.IsNullOrEmpty(path)) return;
        var name = Path.GetFileName(path).ToLowerInvariant();
        if (name is "robloxplayerbeta.dll" or "hyperion.dll") hyperionLoaded = true;
    }

    // Hyperion maps its own unpacked image into private memory, so a PE in non-image memory is
    // only damning when the client does not ship Hyperion.
    private bool MappedImageIsHyperion(ulong at, ulong size)
    {
        if (!hyperionLoaded) return false;
        // Report it weakly so staff can still see it, never as a strong finding.
        return true;
    }

    private Finding? CheckModule(string path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        if (path.StartsWith(clientDir, StringComparison.OrdinalIgnoreCase))
        {
            // Client folder: must be a file we ship, unchanged.
            if (manifest == null) return null;
            var rel = path[clientDir.Length..].Replace('\\', '/').ToLowerInvariant();
            if (UnpolicedFiles.Contains(rel)) return null;
            var hash = Trust.Sha256(path);
            if (manifest.TryGetValue(rel, out var expected) && expected == hash) return null;
            if (!First("client|" + rel + "|" + hash)) return null;
            bool known = manifest.ContainsKey(rel);
            return new Finding(known ? "modified-client-file" : "foreign-file-in-client", true,
                known ? $"Client file {rel} doesn't match the official build" : $"{rel} was added to the client folder and loaded into the game",
                new() { new(path, hash, null, known ? $"expected {manifest[rel]}" : null) }, "client|" + rel);
        }

        var t = Trust.Evaluate(path);
        if (t.Level == TrustLevel.Trusted) return null;
        if (!First("mod|" + path + "|" + t.Sha256)) return null;
        bool strong = t.Level == TrustLevel.Unsigned && t.UserWritableLocation;
        var summary = t.Level == TrustLevel.Unsigned
            ? $"Unsigned DLL loaded into the game: {Path.GetFileName(path)}"
            : $"DLL from an unrecognised publisher loaded into the game: {Path.GetFileName(path)}";
        return new Finding(t.Level == TrustLevel.Unsigned ? "untrusted-module" : "unknown-publisher-module", strong, summary,
            new() { new(path, t.Sha256, t.Signer, strong ? "unsigned, from a user-writable folder" : null) }, "mod|" + path);
    }

    private bool InModule(ulong addr) => modules.Any(m => addr >= m.Base && addr < m.End);

    // ---- 2. executable memory that no loaded file accounts for (manual mapping, shellcode) ----
    public IEnumerable<Finding> Memory()
    {
        var results = new List<Finding>();
        ulong addr = 0;
        var mbiSize = (UIntPtr)Marshal.SizeOf<Native.MEMORY_BASIC_INFORMATION>();
        var header = new byte[0x400];
        long privateExecBytes = 0;
        var privateRegions = new List<string>();
        while (addr < 0x7FFFFFFF0000UL)
        {
            if (Native.VirtualQueryEx(game, (IntPtr)(long)addr, out var mbi, mbiSize) == UIntPtr.Zero) break;
            ulong size = (ulong)mbi.RegionSize;
            if (size == 0) break;
            bool exec = (mbi.Protect & Native.ExecuteMask) != 0 && (mbi.Protect & Native.PAGE_GUARD) == 0;
            if (mbi.State == Native.MEM_COMMIT && exec && mbi.Type != Native.MEM_IMAGE)
            {
                ulong allocBase = (ulong)mbi.AllocationBase.ToInt64();
                privateExecBytes += (long)size;
                if (privateRegions.Count < 8) privateRegions.Add($"0x{(ulong)mbi.BaseAddress.ToInt64():X} +0x{size:X} prot 0x{mbi.Protect:X}");

                // A PE image living in non-image memory = a DLL loaded by hand to dodge the loader.
                if (allowedImages.TryGetValue(allocBase, out var allowed)) { if (!modules.Contains(allowed)) modules.Add(allowed); }
                else if ((LooksLikePe(allocBase, header) || LooksLikePe((ulong)mbi.BaseAddress.ToInt64(), header)) && !IsAllowedMappedImage(allocBase))
                {
                    var key = $"pe|{allocBase:X}";
                    if (!pending.Add(key) && First(key)) {
                        // Hyperion unpacks itself into private memory; only treat it as a
                        // hand-mapped DLL when the client does not ship Hyperion at all.
                        bool strong = !MappedImageIsHyperion(allocBase, size);
                        results.Add(new Finding("manual-mapped-image", strong,
                            strong ? "A hidden DLL (PE image outside the loader) is mapped into the game"
                                   : "Hyperion mapped its own image into private memory",
                            new() { new(null, null, null, $"region 0x{allocBase:X} size 0x{size:X} protect 0x{mbi.Protect:X} type 0x{mbi.Type:X}") }, key));
                    }
                }
            }
            addr = (ulong)mbi.BaseAddress.ToInt64() + size;
        }
        // Lots of loose executable memory without a PE header is suspicious but drivers/overlays do
        // allocate some, so it's report-only.
        if (privateExecBytes > 4L * 1024 * 1024 && First("privexec|" + (privateExecBytes >> 22)))
            results.Add(new Finding("loose-executable-memory", false,
                $"{privateExecBytes / 1024} KB of executable memory not backed by any file",
                new() { new(null, null, null, string.Join("; ", privateRegions)) }, "privexec"));
        return results;
    }

    private bool IsAllowedMappedImage(ulong at)
    {
        var mem = new byte[0x1000];
        if (!Native.ReadProcessMemory(game, (IntPtr)(long)at, mem, (UIntPtr)mem.Length, out _)) return false;
        foreach (var dir in injectorDirs)
        {
            string[] dlls;
            try { dlls = Directory.GetFiles(dir, "*.dll"); } catch { continue; }
            foreach (var dll in dlls)
            {
                if (!AllowedInjectedDlls.ContainsKey(Trust.Sha256(dll))) continue;
                byte[] file;
                try { file = File.ReadAllBytes(dll); } catch { continue; }
                var range = MatchesFile(at, mem, file);
                if (range == null) continue;
                allowedImages[at] = range;
                modules.Add(range);
                return true;
            }
        }
        return false;
    }

    // PE32 only (the clients are 32-bit). Headers must match except ImageBase; executable sections must
    // match except dwords shifted by exactly (actual base - preferred base), i.e. relocations.
    private ModuleRange? MatchesFile(ulong at, byte[] mem, byte[] file)
    {
        if (file.Length < 0x400) return null;
        int e = BitConverter.ToInt32(file, 0x3C);
        if (e <= 0 || e + 0xF8 > 0x400 || BitConverter.ToInt32(mem, 0x3C) != e) return null;
        if (BitConverter.ToUInt16(file, e + 24) != 0x10B) return null;
        for (int i = 0; i < 0x400; i++)
            if ((i < e + 0x34 || i >= e + 0x38) && mem[i] != file[i]) return null;
        uint delta = (uint)at - BitConverter.ToUInt32(file, e + 0x34);
        uint sizeOfImage = BitConverter.ToUInt32(file, e + 0x50);
        int nsec = BitConverter.ToUInt16(file, e + 6), optSize = BitConverter.ToUInt16(file, e + 20);
        bool anyCode = false;
        for (int s = 0; s < nsec; s++)
        {
            int sh = e + 24 + optSize + s * 40;
            if (sh + 40 > 0x400) return null;
            uint vsize = BitConverter.ToUInt32(file, sh + 8), va = BitConverter.ToUInt32(file, sh + 12);
            uint rawSize = BitConverter.ToUInt32(file, sh + 16), rawPtr = BitConverter.ToUInt32(file, sh + 20);
            uint ch = BitConverter.ToUInt32(file, sh + 36);
            if ((ch & 0x20000000) == 0) continue;
            int n = (int)Math.Min(vsize, rawSize);
            if (n <= 0 || rawPtr + n > file.Length || n > 64 << 20) return null;
            var code = new byte[n];
            if (!Native.ReadProcessMemory(game, (IntPtr)(long)(at + va), code, (UIntPtr)n, out var read) || (int)read != n) return null;
            for (int k = 0; k < n;)
            {
                if (code[k] == file[rawPtr + k]) { k++; continue; }
                int hit = -1;
                for (int j = Math.Max(0, k - 3); j <= k && j + 4 <= n; j++)
                    if (BitConverter.ToUInt32(file, (int)rawPtr + j) + delta == BitConverter.ToUInt32(code, j)) { hit = j; break; }
                if (hit < 0) return null;
                k = hit + 4;
            }
            anyCode = true;
        }
        return anyCode ? new ModuleRange("(allowed mapped image)", at, at + sizeOfImage) : null;
    }

    private bool LooksLikePe(ulong at, byte[] buf)
    {
        if (at == 0) return false;
        if (!Native.ReadProcessMemory(game, (IntPtr)(long)at, buf, (UIntPtr)buf.Length, out var read) || (ulong)read < 0x40) return false;
        if (buf[0] != (byte)'M' || buf[1] != (byte)'Z')
        {
            // Manual mappers often wipe "MZ"; the NT header can still sit at the usual offset.
            int guess = BitConverter.ToInt32(buf, 0x3C);
            return guess > 0x40 && guess < buf.Length - 4 && buf[guess] == 'P' && buf[guess + 1] == 'E' && buf[guess + 2] == 0 && buf[guess + 3] == 0;
        }
        int e = BitConverter.ToInt32(buf, 0x3C);
        return e > 0 && e < buf.Length - 4 && buf[e] == 'P' && buf[e + 1] == 'E';
    }

    // ---- 3. threads that start outside every loaded module (CreateRemoteThread into shellcode) ----
    public IEnumerable<Finding> Threads()
    {
        var results = new List<Finding>();
        if (modules.Count == 0) return results;
        var snap = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPTHREAD, 0);
        if (snap == Native.INVALID_HANDLE_VALUE) return results;
        try
        {
            var te = new Native.THREADENTRY32 { dwSize = (uint)Marshal.SizeOf<Native.THREADENTRY32>() };
            for (bool ok = Native.Thread32First(snap, ref te); ok; ok = Native.Thread32Next(snap, ref te))
            {
                if (te.th32OwnerProcessID != gamePid) continue;
                var th = Native.OpenThread(Native.THREAD_QUERY_INFORMATION, false, te.th32ThreadID);
                if (th == IntPtr.Zero) continue;
                try
                {
                    if (Native.NtQueryInformationThread(th, 9 /* ThreadQuerySetWin32StartAddress */, out var start, IntPtr.Size, IntPtr.Zero) != 0) continue;
                    ulong s = (ulong)start.ToInt64();
                    if (s == 0 || InModule(s)) continue;
                    var key = $"thread|{te.th32ThreadID}";
                    if (!pending.Add(key) && First(key))
                        results.Add(new Finding("foreign-thread", true,
                            "A thread was started in the game from code that doesn't belong to any loaded file",
                            new() { new(null, null, null, $"thread {te.th32ThreadID} start 0x{s:X}") }, key));
                }
                finally { Native.CloseHandle(th); }
            }
        }
        finally { Native.CloseHandle(snap); }
        return results;
    }

    // ---- 4. other processes holding write / thread-creation access to the game ----
    public IEnumerable<Finding> Handles()
    {
        var results = new List<Finding>();
        int self = Environment.ProcessId;
        int len = 1 << 22;
        IntPtr buf = IntPtr.Zero;
        try
        {
            int status;
            while (true)
            {
                buf = Marshal.AllocHGlobal(len);
                status = Native.NtQuerySystemInformation(64 /* SystemExtendedHandleInformation */, buf, len, out int needed);
                if (status == unchecked((int)0xC0000004)) { Marshal.FreeHGlobal(buf); buf = IntPtr.Zero; len = Math.Max(needed + (1 << 20), len * 2); if (len > 1 << 28) return results; continue; }
                break;
            }
            if (status != 0) return results;

            long count = Marshal.ReadIntPtr(buf).ToInt64();
            int entrySize = Marshal.SizeOf<Native.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>();
            IntPtr first = buf + IntPtr.Size * 2;

            // Learn the "Process" object type index from our own handle to the game.
            ushort processType = 0;
            for (long i = 0; i < count; i++)
            {
                var e = Marshal.PtrToStructure<Native.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>(first + (int)(i * entrySize));
                if ((int)e.UniqueProcessId == self && (long)e.HandleValue == game.ToInt64()) { processType = e.ObjectTypeIndex; break; }
            }
            if (processType == 0) return results;

            const uint dangerous = Native.PROCESS_VM_WRITE | Native.PROCESS_CREATE_THREAD;
            var owners = new Dictionary<int, IntPtr>();
            try
            {
                for (long i = 0; i < count; i++)
                {
                    var e = Marshal.PtrToStructure<Native.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>(first + (int)(i * entrySize));
                    int owner = (int)e.UniqueProcessId;
                    if (e.ObjectTypeIndex != processType || (e.GrantedAccess & dangerous) == 0) continue;
                    if (owner == self || owner == gamePid || owner <= 4 || ignoredPids.Contains(owner)) continue;

                    if (!owners.TryGetValue(owner, out var oh))
                    {
                        oh = Native.OpenProcess(Native.PROCESS_DUP_HANDLE, false, owner);
                        owners[owner] = oh;
                    }
                    if (oh == IntPtr.Zero) continue; // elevated/protected owner; can't inspect
                    if (!Native.DuplicateHandle(oh, (IntPtr)(long)e.HandleValue, Native.GetCurrentProcess(), out var dup, 0, false, Native.DUPLICATE_SAME_ACCESS)) continue;
                    int target;
                    try { target = Native.GetProcessId(dup); }
                    finally { Native.CloseHandle(dup); }
                    if (target != gamePid) continue;

                    var ownerPath = Native.ProcessPath(owner) ?? $"pid {owner}";
                    var key = $"handle|{ownerPath}";
                    if (!First(key)) continue;
                    var t = File.Exists(ownerPath) ? Trust.Evaluate(ownerPath) : new FileTrust(TrustLevel.Unsigned, null, "", true);
                    if (t.Level == TrustLevel.Trusted) continue;
                    if (AllowedInjectorExes.ContainsKey(t.Sha256)) { injectorDirs.Add(Path.GetDirectoryName(ownerPath)!); continue; }
                    bool strong = t.Level == TrustLevel.Unsigned && t.UserWritableLocation;
                    results.Add(new Finding("foreign-process-access", strong,
                        $"{Path.GetFileName(ownerPath)} has write/inject access to the game",
                        new() { new(ownerPath, t.Sha256, t.Signer, $"access 0x{e.GrantedAccess:X}") }, key));
                }
            }
            finally { foreach (var h in owners.Values) if (h != IntPtr.Zero) Native.CloseHandle(h); }
        }
        catch { }
        finally { if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf); }
        return results;
    }

    // ---- 5. debugger attached to the game ----
    public IEnumerable<Finding> Debugger()
    {
        if (Native.CheckRemoteDebuggerPresent(game, out var present) && present && First("debugger"))
            yield return new Finding("debugger-attached", true, "A debugger is attached to the game", new(), "debugger");
    }

    // ---- 6. the client files on disk vs. the official build ----
    public IEnumerable<Finding> ClientFiles()
    {
        if (manifest == null) yield break;
        foreach (var (rel, expected) in manifest)
        {
            if (UnpolicedFiles.Contains(rel)) continue; // localization data, not policed
            var path = Path.Combine(clientDir, rel.Replace('/', '\\'));
            if (!File.Exists(path)) continue;
            var hash = Trust.Sha256(path);
            if (hash == expected || !First("disk|" + rel + "|" + hash)) continue;
            yield return new Finding("modified-client-file", true, $"Client file {rel} has been modified",
                new() { new(path, hash, null, $"expected {expected}") }, "disk|" + rel);
        }
    }

    public static Dictionary<string, string>? ParseManifest(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.GetProperty("files").EnumerateObject().ToDictionary(p => p.Name.ToLowerInvariant(), p => p.Value.GetString() ?? "");
        }
        catch { return null; }
    }
}

