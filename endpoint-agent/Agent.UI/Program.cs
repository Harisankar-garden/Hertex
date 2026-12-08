using EndpointAgent.Core.Ipc;

namespace EndpointAgent.UI;

/// <summary>
/// Entry point of the user-session status UI.
///
/// The process runs with zero privileges in the signed-in user's session. It
/// never changes the endpoint's security state: it asks the agent service
/// (SYSTEM, session 0) over a local named pipe and renders the answer.
/// </summary>
internal static class Program
{
    private const string SingleInstanceMutexName = @"Local\EndpointSecurityAgentUi";

    [STAThread]
    private static int Main(string[] args)
    {
        // A GUI-subsystem process has no console of its own; attach to the
        // launching shell so --describe and the error paths stay visible.
        ConsoleBridge.AttachToParent();

        var pipeId = IpcPipeNames.ResolvePipeId();

        if (args.Contains("--describe", StringComparer.Ordinal))
        {
            Console.WriteLine("EndpointAgent.UI: .NET 8 medium-integrity tray host");
            Console.WriteLine($"  User pipe:   {IpcPipeNames.UserPipeName(pipeId)}");
            Console.WriteLine($"  Admin pipe:  {IpcPipeNames.AdminPipeName(pipeId)}");
            Console.WriteLine($"  Base dir:    {AppContext.BaseDirectory}");
            Console.WriteLine($"  Assembly:    {typeof(Program).Assembly.GetName().Version}");
            return 0;
        }

        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("The Endpoint Security Agent tray host requires Windows.");
            return 1;
        }

        // Only one tray icon per session: a second copy would fight the first
        // one over the notification area.
        using var singleInstance = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out var isFirst);
        if (!isFirst)
        {
            Console.Error.WriteLine("The Endpoint Security Agent tray icon is already running.");
            return 0;
        }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);

        using var tray = new TrayHost(pipeId);
        Application.Run(tray);
        return 0;
    }
}
