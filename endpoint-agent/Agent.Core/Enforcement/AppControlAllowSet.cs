namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// The rules every enforced application-control policy must contain.
///
/// Application control is an allow-list: only the applications the policy
/// allows may run. A policy that forgot the operating system, the agent or its
/// runtime would therefore lock the machine up — and the agent is the very
/// process that installs the policy, so a lockout is not recoverable from
/// inside the endpoint.
///
/// ADR-002 requires three things in every enforced policy:
/// <list type="bullet">
///   <item><description>
///     The Microsoft signers, so Windows itself keeps running.
///   </description></item>
///   <item><description>
///     The agent's install path, so the agent keeps running. The agent is
///     signed with the organisation's own certificate (Phase 7.4), not with a
///     Microsoft one, so no publisher rule can stand in for the path rule.
///   </description></item>
///   <item><description>
///     The agent's runtime, so the agent can start at all. A self-contained
///     single-file publish extracts the native runtime into the temporary
///     directory and executes it from there; a framework-dependent deployment
///     needs the shared runtime instead.
///   </description></item>
/// </list>
///
/// The planner injects this set into every policy it builds, so a generated
/// policy cannot lack it, and it refuses any policy whose deny rules would
/// override it.
/// </summary>
/// <param name="PublisherRules">The publisher allow rules of the set.</param>
/// <param name="AllowedPaths">The path allow rules of the set.</param>
/// <param name="ProtectedFileNames">
/// The agent's own executables. A deny rule naming one of them is refused even
/// when it does not spell out a path, because the agent would stop running.
/// </param>
public sealed record AppControlAllowSet(
    IReadOnlyList<AppControlPublisherRule> PublisherRules,
    IReadOnlyList<string> AllowedPaths,
    IReadOnlyList<string> ProtectedFileNames)
{
    /// <summary>
    /// The Microsoft signers that every enforced policy must allow.
    /// </summary>
    /// <remarks>
    /// The list is deliberately a closed set of real Microsoft publisher names
    /// rather than a wildcard: an allow-list that accepted any Microsoft-signed
    /// binary would also accept the Microsoft-signed installers that are a
    /// common way to sidestep an application allow-list.
    /// </remarks>
    public static readonly IReadOnlyList<string> MicrosoftPublishers =
    [
        "publisher=Microsoft Windows",
        "publisher=Microsoft Corporation",
        "publisher=Microsoft .NET",
    ];

    /// <summary>The agent's own executables, which must never be denied.</summary>
    public static readonly IReadOnlyList<string> AgentFileNames =
    [
        "Agent.Service.exe",
        "Agent.Watchdog.exe",
        "Agent.UI.exe",
    ];

    /// <summary>The directory the installer puts the agent into.</summary>
    public const string DefaultAgentDirectory = @"C:\Program Files\Endpoint Security Agent";

    /// <summary>The directory a framework-dependent deployment loads its runtime from.</summary>
    public const string DefaultRuntimeDirectory = @"C:\Program Files\dotnet";

    /// <summary>
    /// The allow set used when the caller does not supply one. It matches the
    /// layout the installer creates.
    /// </summary>
    public static AppControlAllowSet Default { get; } = Create(
        DefaultAgentDirectory,
        [DefaultRuntimeDirectory]);

    /// <summary>
    /// Builds an allow set for a given agent directory and set of runtime
    /// directories.
    /// </summary>
    /// <param name="agentDirectory">The directory the agent is installed in.</param>
    /// <param name="runtimeDirectories">
    /// The directories the agent's runtime may be loaded from.
    /// </param>
    /// <returns>The allow set.</returns>
    /// <exception cref="ArgumentNullException">An argument is null.</exception>
    public static AppControlAllowSet Create(
        string agentDirectory,
        IEnumerable<string> runtimeDirectories)
    {
        ArgumentNullException.ThrowIfNull(agentDirectory);
        ArgumentNullException.ThrowIfNull(runtimeDirectories);

        var paths = new List<string>();
        AddDirectory(paths, agentDirectory);
        foreach (var directory in runtimeDirectories)
        {
            AddDirectory(paths, directory);
        }

        var publishers = MicrosoftPublishers
            .Select(AppControlPublisherRule.Parse)
            .ToList();

        return new AppControlAllowSet(publishers, paths, AgentFileNames);
    }

    /// <summary>
    /// Builds the allow set for the machine the agent runs on.
    /// </summary>
    /// <remarks>
    /// The paths are resolved at run time rather than hard-coded, because the
    /// program-files directory and the temporary directory differ between
    /// machines and between editions.
    /// </remarks>
    public static AppControlAllowSet ForCurrentMachine()
    {
        var runtimes = new List<string>();

        // A self-contained single-file publish extracts the native runtime into
        // the temporary directory and executes it from there, so the policy has
        // to allow that directory.
        runtimes.Add(Path.Combine(Path.GetTempPath(), ".net"));

        // A framework-dependent deployment loads the shared runtime instead.
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            runtimes.Add(Path.Combine(programFiles, "dotnet"));
        }

        return Create(AppContext.BaseDirectory, runtimes);
    }

    /// <summary>
    /// Appends a directory as a path allow rule. The rule covers everything
    /// below the directory, which is what a WDAC <c>FilePath</c> rule with a
    /// trailing wildcard means.
    /// </summary>
    private static void AddDirectory(List<string> paths, string directory)
    {
        var value = directory.Trim().TrimEnd('\\', '/');
        if (value.Length == 0)
        {
            return;
        }

        paths.Add(value + "\\*");
    }
}
