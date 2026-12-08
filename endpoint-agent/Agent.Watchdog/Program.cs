using EndpointAgent.Watchdog;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

// The watchdog is a separate SCM service so it can survive a crash of the main
// agent service and ask SCM to restart it. It runs as a console process during
// development (`dotnet run --project Agent.Watchdog`) and idles on non-Windows.
// Use `--describe` to inspect the wired components without configuring.

if (args.Contains("--describe", StringComparer.Ordinal))
{
    Console.WriteLine("EndpointAgent.Watchdog: .NET 8 supervision service");
    Console.WriteLine($"  Service name: {WatchdogIdentity.Name}");
    Console.WriteLine($"  Supervises:   {WatchdogIdentity.SupervisedService}");
    return;
}

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});

builder.Services.AddWindowsService(options => options.ServiceName = WatchdogIdentity.Name);
builder.Services.AddHostedService<WatchdogWorker>();

await builder.Build().RunAsync();

internal static class WatchdogIdentity
{
    /// <summary>SCM service name; keep in sync with the installer scripts.</summary>
    public const string Name = "EndpointSecurityAgentWatchdog";

    /// <summary>The service whose health this watchdog supervises.</summary>
    public const string SupervisedService = "EndpointSecurityAgent";
}
