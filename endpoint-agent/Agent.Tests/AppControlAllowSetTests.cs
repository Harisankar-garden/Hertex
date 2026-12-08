using System.Xml.Linq;
using EndpointAgent.Core.Enforcement;

namespace Agent.Tests;

/// <summary>
/// Covers the mandatory allow set every enforced application-control policy
/// must contain.
///
/// Application control is an allow-list, so a policy that lacks the operating
/// system, the agent or its runtime locks the machine up — and the agent is
/// the process that installs the policy, so a lockout is not recoverable from
/// inside the endpoint. ADR-002 makes the allow set mandatory.
///
/// The tests here are the proof that a generated policy can never lack it, and
/// that a policy which would block the agent is refused rather than applied.
/// </summary>
public sealed class AppControlAllowSetTests
{
    private const string HashA =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private static AppControlPolicy EnabledPolicy(
        IEnumerable<string>? publishers = null,
        IEnumerable<string>? hashes = null,
        IEnumerable<string>? allowedProcesses = null,
        IEnumerable<string>? blockedProcesses = null) => new()
        {
            Enabled = true,
            AllowedPublishers = publishers is null ? ["publisher=Contoso Ltd"] : [.. publishers],
            AllowedHashes = hashes is null ? [] : [.. hashes],
            AllowedProcesses = allowedProcesses is null ? [] : [.. allowedProcesses],
            BlockedProcesses = blockedProcesses is null ? [] : [.. blockedProcesses],
        };

    private static IReadOnlyList<XElement> Elements(XContainer container, string localName) =>
        container.Descendants()
            .Where(element => element.Name.LocalName == localName)
            .ToList();

    // ---- the allow set itself ------------------------------------------------

    [Fact]
    public void Default_AllowsTheMicrosoftSigners()
    {
        var names = AppControlAllowSet.Default.PublisherRules
            .Select(rule => rule.Publisher)
            .ToList();

        Assert.Contains("Microsoft Windows", names);
        Assert.Contains("Microsoft Corporation", names);
        Assert.Contains("Microsoft .NET", names);
    }

    [Fact]
    public void Default_AllowsTheAgentInstallPathAndItsRuntime()
    {
        var paths = AppControlAllowSet.Default.AllowedPaths;

        Assert.Contains(@"C:\Program Files\Endpoint Security Agent\*", paths);
        Assert.Contains(@"C:\Program Files\dotnet\*", paths);
    }

    [Fact]
    public void Create_CoversEverythingBelowTheDirectory()
    {
        var set = AppControlAllowSet.Create(
            @"C:\Program Files\Endpoint Security Agent",
            [@"C:\Windows\System32"]);

        Assert.Contains(@"C:\Program Files\Endpoint Security Agent\*", set.AllowedPaths);
        Assert.Contains(@"C:\Windows\System32\*", set.AllowedPaths);
    }

    [Fact]
    public void Create_TrimsATrailingSeparator()
    {
        var set = AppControlAllowSet.Create(@"C:\Agent\", []);

        Assert.Contains(@"C:\Agent\*", set.AllowedPaths);
    }

    [Fact]
    public void ForCurrentMachine_CoversTheAgentDirectoryAndTheRuntime()
    {
        var set = AppControlAllowSet.ForCurrentMachine();

        Assert.NotEmpty(set.PublisherRules);
        Assert.NotEmpty(set.AllowedPaths);
        Assert.Contains(set.AllowedPaths, path => path.EndsWith("\\*", StringComparison.Ordinal));
    }

    // ---- the planner injects it ----------------------------------------------

    [Fact]
    public void Planner_AlwaysInjectsTheMandatoryAllowSet()
    {
        var plan = AppControlPolicyPlanner.Build(EnabledPolicy());
        var document = XDocument.Parse(plan.Xml);

        var publishers = Elements(document, "FilePublisher")
            .Select(element => element.Attribute("Name")?.Value)
            .ToList();
        Assert.Contains("Microsoft Windows", publishers);
        Assert.Contains("Microsoft Corporation", publishers);
        Assert.Contains("Microsoft .NET", publishers);
        Assert.Contains("Contoso Ltd", publishers);

        var paths = Elements(document, "FilePath")
            .Select(element => element.Attribute("Path")?.Value)
            .ToList();
        Assert.Contains(@"C:\Program Files\Endpoint Security Agent\*", paths);
        Assert.Contains(@"C:\Program Files\dotnet\*", paths);
    }

    [Fact]
    public void Planner_ReportsWhatItInjected()
    {
        var plan = AppControlPolicyPlanner.Build(EnabledPolicy());

        Assert.Equal(3, plan.RequiredPublisherRules.Count);
        Assert.Contains(plan.RequiredAllowedPaths, path => path.Contains("Endpoint Security Agent"));
        Assert.Contains(plan.AllowedPaths, path => path.Contains("Endpoint Security Agent"));
    }

    [Fact]
    public void Planner_KeepsThePolicyOwnRules()
    {
        var plan = AppControlPolicyPlanner.Build(EnabledPolicy(
            allowedProcesses: [@"C:\Apps\allowed.exe"],
            hashes: [HashA]));

        Assert.Contains(@"C:\Apps\allowed.exe", plan.AllowedPaths);
        Assert.Contains(HashA, plan.AllowedHashes);
    }

    [Fact]
    public void Planner_DoesNotDuplicateARuleThePolicyAlreadyHas()
    {
        var plan = AppControlPolicyPlanner.Build(EnabledPolicy(
            publishers: ["publisher=Microsoft Windows"],
            allowedProcesses: [@"C:\Program Files\Endpoint Security Agent\Agent.Service.exe"]));

        Assert.Equal(
            plan.PublisherRules.Count,
            plan.PublisherRules.Distinct().Count());
        Assert.Equal(
            plan.AllowedPaths.Count,
            plan.AllowedPaths.Distinct().Count());
    }

    [Fact]
    public void Planner_UsesTheSuppliedAllowSet()
    {
        var set = AppControlAllowSet.Create(@"D:\Agent", [@"D:\Runtime"]);

        var plan = AppControlPolicyPlanner.Build(EnabledPolicy(), set);
        var paths = plan.AllowedPaths;

        Assert.Contains(@"D:\Agent\*", paths);
        Assert.Contains(@"D:\Runtime\*", paths);
        Assert.DoesNotContain(@"C:\Program Files\Endpoint Security Agent\*", paths);
    }

    [Fact]
    public void Planner_StaysDeterministicWithTheAllowSetInjected()
    {
        var first = AppControlPolicyPlanner.Build(EnabledPolicy(
            publishers: ["publisher=Contoso Ltd", "publisher=Acme Ltd"],
            allowedProcesses: [@"C:\Apps\b.exe", @"C:\Apps\a.exe"]));
        var second = AppControlPolicyPlanner.Build(EnabledPolicy(
            publishers: ["publisher=Acme Ltd", "publisher=Contoso Ltd"],
            allowedProcesses: [@"C:\Apps\a.exe", @"C:\Apps\b.exe"]));

        Assert.Equal(first.Xml, second.Xml);
        Assert.Equal(first.Utf8Bytes, second.Utf8Bytes);
    }

    // ---- the planner refuses unsafe policies ---------------------------------

    [Fact]
    public void Planner_RejectsADenyRuleOnTheAgentInstallDirectory()
    {
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(EnabledPolicy(
                blockedProcesses: [@"C:\Program Files\Endpoint Security Agent\*"])));

        Assert.Contains("lock the endpoint up", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_RejectsADenyRuleOnTheAgentExecutable()
    {
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(EnabledPolicy(
                blockedProcesses: [@"C:\Program Files\Endpoint Security Agent\Agent.Service.exe"])));

        Assert.Contains("lock the endpoint up", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_RejectsADenyRuleOnTheAgentExecutableByName()
    {
        // A deny rule that names the file without a path would still stop the
        // agent from running.
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(EnabledPolicy(
                blockedProcesses: ["Agent.Service.exe"])));

        Assert.Contains("Agent.Service.exe", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_RejectsADenyRuleOnTheRuntimeDirectory()
    {
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(EnabledPolicy(
                blockedProcesses: [@"C:\Program Files\dotnet\*"])));

        Assert.Contains("lock the endpoint up", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_RejectsADenyRuleThatCoversTheAgentDirectory()
    {
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(EnabledPolicy(
                blockedProcesses: [@"C:\Program Files\*"])));

        Assert.Contains("lock the endpoint up", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_AllowsADenyRuleThatDoesNotTouchTheAgent()
    {
        var plan = AppControlPolicyPlanner.Build(EnabledPolicy(
            blockedProcesses: [@"C:\Temp\bad.exe"]));

        Assert.Contains(@"C:\Temp\bad.exe", plan.BlockedPaths);
    }

    [Fact]
    public void Planner_RejectsAnAllowSetWithoutAPublisherRule()
    {
        var set = AppControlAllowSet.Default with { PublisherRules = [] };

        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(EnabledPolicy(), set));

        Assert.Contains("Microsoft signers", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_RejectsAnAllowSetWithoutAPathRule()
    {
        var set = AppControlAllowSet.Default with { AllowedPaths = [] };

        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(EnabledPolicy(), set));

        Assert.Contains("install path", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_StillRejectsAnAllowListWithoutASingleAllowRule()
    {
        // The mandatory set must not paper over a policy that allows nothing:
        // that is a misconfiguration the operator needs to hear about.
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(new AppControlPolicy
            {
                Enabled = true,
                BlockedProcesses = [@"C:\Temp\bad.exe"],
            }));

        Assert.Contains("allow-list", error.Message, StringComparison.Ordinal);
    }
}
