using EndpointAgent.Core.Enforcement;
using EndpointAgent.Service;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

// CHUNK-2.2: mTLS gRPC client, enrollment bootstrap, jittered reconnect,
// and 70%-lifetime certificate auto-renewal.
//
// Runs as a Windows Session 0 service under SCM when installed, and as a
// console process during development (`dotnet run --project Agent.Service`).
// Use `--describe` to inspect the wired components without configuring.

if (args.Contains("--describe", StringComparer.Ordinal))
{
    Console.WriteLine("EndpointAgent.Service: .NET 8 Session 0 service (CHUNK-2.2)");
    Console.WriteLine($"  Service name:      {ServiceIdentity.Name}");
    Console.WriteLine($"  Content root:      {AppContext.BaseDirectory}");
    Console.WriteLine($"  TPM wrapper:       {typeof(EndpointAgent.Core.Tpm.ITpmProvider).FullName}");
    Console.WriteLine($"  Enrollment client: {typeof(EndpointAgent.Core.Enrollment.EnrollmentClient).FullName}");
    Console.WriteLine($"  Policy stream:     {typeof(EndpointAgent.Core.Connection.PolicyStreamClient).FullName}");
    Console.WriteLine($"  Cert renewal:      {typeof(EndpointAgent.Core.Certificates.CertificateRenewalMonitor).FullName}");
    Console.WriteLine($"  mTLS transport:    {typeof(EndpointAgent.Core.Transport.MtlsChannelFactory).FullName}");
    Console.WriteLine($"  User IPC pipe:     {EndpointAgent.Core.Ipc.IpcPipeNames.UserPipeName(EndpointAgent.Core.Ipc.IpcPipeNames.ResolvePipeId())}");
    Console.WriteLine($"  Admin IPC pipe:    {EndpointAgent.Core.Ipc.IpcPipeNames.AdminPipeName(EndpointAgent.Core.Ipc.IpcPipeNames.ResolvePipeId())}");
    Console.WriteLine($"  Heartbeat file:    {Path.Combine(AppContext.BaseDirectory, EndpointAgent.Core.Watchdog.AgentHeartbeat.FileName)}");
    return;
}

// The uninstaller runs this before the service registration is deleted. It
// reverses every enforcement control the agent may have installed (the WFP
// sub-layer, the agent's WDAC policy, blocked/read-only removable devices) so
// uninstalling the product does not leave the machine with a dangling network
// deny or blocked ports. The teardown is best-effort per adapter: one failure
// is reported but does not stop the others, and the process exits non-zero only
// so the uninstaller can surface the message.
if (args.Contains("--cleanup", StringComparer.Ordinal))
{
    Console.WriteLine("Hertex Agent: running enforcement teardown...");
    try
    {
        using var session = EnforcementAdapterFactory.CreateCleanupSession();
        var failures = session.RollbackAll();
        foreach (var failure in failures)
        {
            Console.Error.WriteLine($"  {failure}");
        }

        if (failures.Count == 0)
        {
            Console.WriteLine("Hertex Agent: teardown complete.");
        }
        else
        {
            Console.Error.WriteLine($"Hertex Agent: teardown finished with {failures.Count} warning(s).");
            Environment.ExitCode = 1;
        }
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Hertex Agent: teardown failed: {ex.Message}");
        Environment.ExitCode = 1;
    }

    return;
}

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    // SCM launches services from C:\Windows\System32, so pin the content root
    // to the executable directory to keep appsettings.json discoverable.
    ContentRootPath = AppContext.BaseDirectory,
});

builder.Services.AddWindowsService(options => options.ServiceName = ServiceIdentity.Name);

// Host.CreateApplicationBuilder already loads appsettings.json from the
// content root; AgentOptions.ApplyEnvironment applies the HERTEX_* (and legacy
// ENDPOINT_*) overrides.
builder.Services
    .AddOptions<AgentOptions>()
    .Bind(builder.Configuration.GetSection("Agent"))
    .PostConfigure(options => options.ApplyEnvironment());

builder.Services.AddHostedService<AgentWorker>();

// The user-session UI talks to the service over a local named pipe. The
// runtime state is shared between the worker (which writes it) and the IPC
// host (which reads it).
builder.Services.AddSingleton<AgentRuntimeState>();
builder.Services.AddHostedService<IpcHostService>();

// The heartbeat tells the independent watchdog that this service is alive and
// working. It is a hosted service of its own so it starts with the host,
// before enrollment.
builder.Services.AddHostedService<AgentHeartbeatService>();

await builder.Build().RunAsync();

internal static class ServiceIdentity
{
    /// <summary>SCM service name; keep in sync with the installer scripts.</summary>
    public const string Name = "HertexAgent";
}
