using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using OkakiiGuard.Core;

namespace OkakiiGuard.AntiCheat;

/// <summary>Ties the game's life to the guard's.</summary>
internal static class GameJob
{
    private static IntPtr job; // never closed: closing it closes the game

    // The game lives in a kill-on-close job owned only by us: however the guard dies
    // (Task Manager, taskkill, crash), Windows closes the game with it.
    public static void Tie(int gamePid, string? exe, List<Finding> notes)
    {
        job = Native.CreateJobObjectW(IntPtr.Zero, null);
        var limits = new Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        limits.BasicLimitInformation.LimitFlags = Native.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        var gameCtl = Native.OpenProcess(Native.PROCESS_SET_QUOTA | Native.PROCESS_TERMINATE, false, gamePid);
        if (job == IntPtr.Zero || gameCtl == IntPtr.Zero
            || !Native.SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf<Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            || !Native.AssignProcessToJobObject(job, gameCtl))
            notes.Add(new Finding("job-failed", false, "Couldn't tie the game to the anti-cheat (it won't close if the guard is killed; the server kick still applies)",
                new() { new(exe, null, null, "win32 error " + Marshal.GetLastWin32Error()) }, "job"));
        if (gameCtl != IntPtr.Zero) Native.CloseHandle(gameCtl);
    }
}
