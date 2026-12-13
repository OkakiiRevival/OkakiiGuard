using System;
using OkakiiGuard.Core;

namespace OkakiiGuard.AntiCheat;

// Resists tampering with the guard process itself. A debugger attached to the guard is how a cheater
// would trace, patch, or neuter it, so finding one is itself strong evidence - it's reported before
// the guard bails out.
internal static class SelfDefense
{
    private const int ThreadHideFromDebugger = 0x11;
    private const int ProcessDebugPort = 7;
    private const int ProcessDebugObjectHandle = 0x1e;
    private const int ProcessDebugFlags = 0x1f;

    // Detach our own threads from debugger events. On a debugged process this also raises an exception
    // the debugger swallows, so it doubles as a tripwire; harmless when no debugger is present.
    public static void Harden()
    {
        try { Native.NtSetInformationThread(Native.GetCurrentThread(), ThreadHideFromDebugger, IntPtr.Zero, 0); } catch { }
    }

    public static bool DebuggerPresent()
    {
        try
        {
            if (Native.IsDebuggerPresent()) return true;
            if (Native.CheckRemoteDebuggerPresent(Native.GetCurrentProcess(), out bool remote) && remote) return true;

            var self = Native.GetCurrentProcess();
            if (Native.NtQueryInformationProcess(self, ProcessDebugPort, out var port, IntPtr.Size, IntPtr.Zero) == 0 && port != IntPtr.Zero) return true;
            if (Native.NtQueryInformationProcess(self, ProcessDebugObjectHandle, out var obj, IntPtr.Size, IntPtr.Zero) == 0 && obj != IntPtr.Zero) return true;
            // ProcessDebugFlags returns 0 when a debugger cleared the NoDebugInherit flag.
            if (Native.NtQueryInformationProcess(self, ProcessDebugFlags, out var flags, IntPtr.Size, IntPtr.Zero) == 0 && flags == IntPtr.Zero) return true;
        }
        catch { }
        return false;
    }
}
