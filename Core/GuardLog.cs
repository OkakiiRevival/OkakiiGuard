using System;
using System.IO;

namespace OkakiiGuard.Core;

/// <summary>%TEMP%\OkakiiGuard.log, written only when OKAKII_GUARD_DEBUG=1.</summary>
internal static class GuardLog
{
    public static void Write(string line)
    {
        if (Environment.GetEnvironmentVariable("OKAKII_GUARD_DEBUG") == "1")
            try { File.AppendAllText(Path.Combine(Path.GetTempPath(), "OkakiiGuard.log"), $"{DateTime.Now:O} {line}" + Environment.NewLine); } catch { }
    }
}
