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
