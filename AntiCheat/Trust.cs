using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace OkakiiGuard.AntiCheat;

internal enum TrustLevel
{
    Trusted,        // Windows, client file matching the manifest, or valid signature from a known vendor
    UnknownSigner,  // valid signature, publisher we don't recognise -> report only
    Unsigned,       // no valid signature
}

internal sealed record FileTrust(TrustLevel Level, string? Signer, string Sha256, bool UserWritableLocation);

/// <summary>Decides whether a file loaded into (or touching) the game is legitimate. No cheat-name lists.</summary>
internal static class Trust
{
    // Publishers whose signed code routinely ends up inside games: OS, GPU drivers, overlays,
    // peripherals, capture tools. Anything else that's signed is reported, never punished.
    private static readonly string[] TrustedPublishers =
    {
        "Microsoft", "NVIDIA", "Advanced Micro Devices", "Intel Corporation", "Qualcomm",
        "Discord Inc", "Valve", "OBS Project", "Overwolf", "Medal", "Logitech", "Razer", "Corsair",
        "SteelSeries", "Realtek", "Nahimic", "A-Volute", "Google", "Mozilla", "Epic Games", "Electronic Arts",
        "Ubisoft", "Bandicam", "Mirillis", "Elgato", "Streamlabs", "Spotify", "Zoom Video", "Microsoft Windows",
    };

    private static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
    private static readonly string[] UserWritableRoots = new[]
    {
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        Path.GetTempPath(),
        Path.Combine(Environment.GetEnvironmentVariable("PUBLIC") ?? @"C:\Users\Public"),
    }.Where(p => !string.IsNullOrEmpty(p)).Select(p => p.TrimEnd('\\') + "\\").ToArray();

    private static readonly ConcurrentDictionary<string, FileTrust> cache = new(StringComparer.OrdinalIgnoreCase);

    public static bool IsUserWritable(string path) =>
        UserWritableRoots.Any(r => path.StartsWith(r, StringComparison.OrdinalIgnoreCase));

    public static string Sha256(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        }
        catch { return ""; }
    }

    public static FileTrust Evaluate(string path)
    {
        string key;
        try
        {
            var fi = new FileInfo(path);
            key = $"{path}|{fi.Length}|{fi.LastWriteTimeUtc.Ticks}";
        }
        catch { key = path; }
        return cache.GetOrAdd(key, _ => Compute(path));
    }

    private static FileTrust Compute(string path)
    {
        var hash = Sha256(path);
        bool userWritable = IsUserWritable(path);

        // Windows components are catalog-signed (no embedded signature); trust them by location,
        // except temp folders under Windows that any program can write to.
        if (path.StartsWith(WinDir, StringComparison.OrdinalIgnoreCase)
            && path.IndexOf(@"\Temp\", StringComparison.OrdinalIgnoreCase) < 0)
            return new FileTrust(TrustLevel.Trusted, "Windows", hash, false);

        if (!VerifyEmbeddedSignature(path))
            return new FileTrust(TrustLevel.Unsigned, null, hash, userWritable);

        string? signer = null;
        try
        {
#pragma warning disable SYSLIB0057
            var cert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            signer = new X509Certificate2(cert).GetNameInfo(X509NameType.SimpleName, false);
            var org = Field(cert.Subject, "O");
            if (!string.IsNullOrEmpty(org) && org != signer) signer = $"{signer} ({org})";
        }
        catch { }

        bool known = signer != null && TrustedPublishers.Any(p => signer.Contains(p, StringComparison.OrdinalIgnoreCase));
        return new FileTrust(known ? TrustLevel.Trusted : TrustLevel.UnknownSigner, signer, hash, userWritable);
    }

    private static string? Field(string subject, string name)
    {
        foreach (var part in subject.Split(','))
        {
            var kv = part.Trim().Split('=', 2);
            if (kv.Length == 2 && kv[0].Equals(name, StringComparison.OrdinalIgnoreCase)) return kv[1].Trim('"');
        }
        return null;
    }

    // ---- WinVerifyTrust: is the embedded Authenticode signature present and valid? ----

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, ref WINTRUST_DATA data);

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private static bool VerifyEmbeddedSignature(string path)
    {
        var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = 2,              // WTD_UI_NONE
                fdwRevocationChecks = 0,     // WTD_REVOKE_NONE
                dwUnionChoice = 1,           // WTD_CHOICE_FILE
                pFile = pFile,
                dwStateAction = 1,           // WTD_STATEACTION_VERIFY
                dwProvFlags = 0x10 | 0x1000, // REVOCATION_CHECK_NONE | CACHE_ONLY_URL_RETRIEVAL (no network)
            };
            int result = WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, ref data);
            data.dwStateAction = 2;          // WTD_STATEACTION_CLOSE
            WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, ref data);
            return result == 0;
        }
        catch { return false; }
        finally
        {
            Marshal.DestroyStructure<WINTRUST_FILE_INFO>(pFile);
            Marshal.FreeHGlobal(pFile);
        }
    }
}
