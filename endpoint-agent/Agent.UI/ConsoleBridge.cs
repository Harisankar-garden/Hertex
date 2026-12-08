using System.Runtime.InteropServices;

namespace EndpointAgent.UI;

/// <summary>
/// Gives a windowed (GUI subsystem) executable a console when it is started
/// from one.
///
/// The tray host must not flash a console window when a user starts it from
/// the Start menu, so the executable is a WinExe. Operators and the install
/// scripts still want <c>Agent.UI.exe --describe</c> to print its wiring, so
/// the process falls back to the launching console when it was started without
/// usable standard handles.
/// </summary>
internal static class ConsoleBridge
{
    private const uint AttachParentProcess = 0xFFFFFFFF;
    private const int StdOutputHandle = -11;

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AttachConsole(uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetStdHandle(int nStdHandle);

    /// <summary>
    /// Makes sure standard output has somewhere to go. Does nothing when the
    /// process already inherited a usable handle (the normal case when it is
    /// started from a console, including with output redirected to a file).
    /// </summary>
    public static void AttachToParent()
    {
        if (IsUsable(GetStdHandle(StdOutputHandle))) return;
        if (!AttachConsole(AttachParentProcess)) return;

        try
        {
            // The standard handles are not updated by AttachConsole, so the
            // console's output device is opened explicitly.
            var stdout = new StreamWriter(
                new FileStream("CONOUT$", FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
            {
                AutoFlush = true,
            };

            Console.SetOut(stdout);
            Console.SetError(stdout);
        }
        catch (IOException)
        {
            // No console output device: the caller simply sees nothing.
        }
        catch (UnauthorizedAccessException)
        {
            // Same.
        }
    }

    private static bool IsUsable(IntPtr handle) => handle != IntPtr.Zero && handle != new IntPtr(-1);
}
