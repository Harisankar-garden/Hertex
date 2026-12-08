using System.Xml.Linq;
using EndpointAgent.Core.Audit;
using EndpointAgent.Core.Enforcement;

namespace Agent.Tests;

/// <summary>
/// Tests for the Windows Defender Application Control adapter.
///
/// The adapter is split into a pure planner and an engine interface, so the
/// security-relevant behaviour (the allow-list rules, the audit mode, the
/// transactional install, the rollback) can be verified on any operating
/// system. The native layer is pinned separately by
/// <see cref="AppControlNativeTests"/>.
/// </summary>
public sealed class WindowsAppControlAdapterTests
{
    private const string HashA =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private const string HashB =
        "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";

    private sealed class FakeEngine : IAppControlEngine
    {
        public bool IsAvailable { get; set; } = true;
        public string? UnavailableReason { get; set; }
        public AppControlPolicySnapshot? CurrentPolicy { get; private set; }
        public List<string> ValidatedPolicies { get; } = [];
        public List<string> AppliedPolicies { get; } = [];
        public List<Guid> RemovedPolicies { get; } = [];
        public List<AppControlPolicySnapshot> RestoredPolicies { get; } = [];

        public bool FailOnValidate { get; set; }
        public bool FailOnApply { get; set; }

        public void ValidatePolicy(string policyXml)
        {
            if (FailOnValidate)
            {
                throw new InvalidOperationException("policy rejected");
            }

            ValidatedPolicies.Add(policyXml);
        }

        public AppControlPolicySnapshot ApplyPolicy(string policyXml, string policyName)
        {
            if (FailOnApply)
            {
                throw new InvalidOperationException("install failed");
            }

            AppliedPolicies.Add(policyXml);

            CurrentPolicy = new AppControlPolicySnapshot(
                AppControlNative.ProductPolicyId,
                policyName,
                policyXml);

            return CurrentPolicy;
        }

        public AppControlPolicySnapshot? QueryCurrentPolicy() => CurrentPolicy;

        public void RemovePolicy(Guid policyId)
        {
            RemovedPolicies.Add(policyId);

            if (CurrentPolicy is not null && CurrentPolicy.PolicyId == policyId)
            {
                CurrentPolicy = null;
            }
        }

        public void RestorePolicy(AppControlPolicySnapshot snapshot)
        {
            RestoredPolicies.Add(snapshot);
            CurrentPolicy = snapshot;
        }

        public void Dispose()
        {
        }
    }

    private sealed class CollectingSink : IEnforcementEventSink
    {
        public List<AuditEvent> Events { get; } = [];

        public void Emit(AuditEvent auditEvent) => Events.Add(auditEvent);
    }

    private sealed class ThrowingSink : IEnforcementEventSink
    {
        public void Emit(AuditEvent auditEvent) => throw new InvalidOperationException("sink is down");
    }

    private static PolicyDocument MakePolicy(AppControlPolicy? appControl = null, bool exempt = false) => new()
    {
        Exempt = exempt,
        AppControl = appControl ?? new AppControlPolicy
        {
            Enabled = true,
            AllowedPublishers = ["publisher=Contoso Ltd"],
        },
    };

    private static AppControlPolicy EnabledPolicy(
        bool auditOnly = false,
        IEnumerable<string>? publishers = null,
        IEnumerable<string>? hashes = null,
        IEnumerable<string>? allowedProcesses = null,
        IEnumerable<string>? blockedProcesses = null) => new()
    {
        Enabled = true,
        AuditOnly = auditOnly,
        AllowedPublishers = publishers is null ? ["publisher=Contoso Ltd"] : [.. publishers],
        AllowedHashes = hashes is null ? [] : [.. hashes],
        AllowedProcesses = allowedProcesses is null ? [] : [.. allowedProcesses],
        BlockedProcesses = blockedProcesses is null ? [] : [.. blockedProcesses],
    };

    private static IReadOnlyList<XElement> Elements(XContainer container, string localName) =>
        container.Descendants()
            .Where(element => element.Name.LocalName == localName)
            .ToList();

    [Fact]
    public void PublisherRule_ParsesAPublisherOnlyRule()
    {
        var rule = AppControlPublisherRule.Parse("publisher=Contoso Ltd");

        Assert.Equal("Contoso Ltd", rule.Publisher);
        Assert.Null(rule.Product);
        Assert.Null(rule.File);
    }

    [Fact]
    public void PublisherRule_ParsesAPublisherAndProductRule()
    {
        var rule = AppControlPublisherRule.Parse("publisher=Contoso Ltd;product=Office");

        Assert.Equal("Contoso Ltd", rule.Publisher);
        Assert.Equal("Office", rule.Product);
        Assert.Null(rule.File);
    }

    [Fact]
    public void PublisherRule_ParsesAPublisherProductAndFileRule()
    {
        var rule = AppControlPublisherRule.Parse("publisher=Contoso Ltd;product=Office;file=word.exe");

        Assert.Equal("Contoso Ltd", rule.Publisher);
        Assert.Equal("Office", rule.Product);
        Assert.Equal("word.exe", rule.File);
    }

    [Fact]
    public void PublisherRule_RejectsAMissingPublisher()
    {
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPublisherRule.Parse("product=Office"));

        Assert.Contains("publisher", error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PublisherRule_RejectsAnUnknownKey()
    {
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPublisherRule.Parse("publisher=Contoso Ltd;vendor=Contoso"));

        Assert.Contains("vendor", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void PublisherRule_RejectsAnEmptyValue()
    {
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPublisherRule.Parse("publisher="));

        Assert.Contains("publisher=", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void PublisherRule_RejectsADuplicatedKey()
    {
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPublisherRule.Parse("publisher=Contoso Ltd;publisher=Other Ltd"));

        Assert.Contains("more than once", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void PublisherRule_RejectsAKeyThatComesTooEarly()
    {
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPublisherRule.Parse("product=Office;publisher=Contoso Ltd"));

        Assert.Contains("follow the publisher name", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void PublisherRule_RejectsAnEmptyRule()
    {
        Assert.Throws<AppControlPlanningException>(() => AppControlPublisherRule.Parse("   "));
    }

    [Fact]
    public void PublisherRule_RejectsASegmentWithoutAValue()
    {
        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPublisherRule.Parse("publisher=Contoso Ltd;product"));

        Assert.Contains("key=value", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void HashValidation_AcceptsALowerCaseDigest()
    {
        Assert.True(AppControlPolicyPlanner.IsValidSha256(HashA));
    }

    [Fact]
    public void HashValidation_RejectsAnUpperCaseDigest()
    {
        Assert.False(AppControlPolicyPlanner.IsValidSha256(HashA.ToUpperInvariant()));
    }

    [Fact]
    public void HashValidation_RejectsAWrongLength()
    {
        Assert.False(AppControlPolicyPlanner.IsValidSha256(HashA[..63]));
    }

    [Fact]
    public void HashValidation_RejectsANonHexadecimalValue()
    {
        Assert.False(AppControlPolicyPlanner.IsValidSha256("z" + HashA[1..]));
    }

    [Fact]
    public void HashValidation_RejectsAPrefixedDigest()
    {
        Assert.False(AppControlPolicyPlanner.IsValidSha256("0x" + HashA));
    }

    [Fact]
    public void Planner_RejectsAnUpperCaseHash()
    {
        var policy = EnabledPolicy(hashes: [HashA.ToUpperInvariant()]);

        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(policy));

        Assert.Contains("lower-case", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_WritesPublisherProductFileAndHashRules()
    {
        var policy = EnabledPolicy(
            publishers: ["publisher=Contoso Ltd;product=Office;file=word.exe"],
            hashes: [HashA]);

        var plan = AppControlPolicyPlanner.Build(policy);
        var document = XDocument.Parse(plan.Xml);

        Assert.Equal("CIPolicy", document.Root!.Name.LocalName);
        Assert.Equal(AppControlPolicyPlanner.PolicyNamespace, document.Root.Name.NamespaceName);

        // The policy's own rule is written next to the mandatory allow set.
        var publisher = Elements(document, "FilePublisher")
            .Single(element => element.Attribute("Name")?.Value == "Contoso Ltd");
        Assert.Equal("Office", publisher.Attribute("Product")?.Value);
        Assert.Equal("word.exe", publisher.Attribute("FileName")?.Value);

        var hash = Assert.Single(Elements(document, "FileHash"));
        Assert.Equal(HashA, hash.Attribute("Value")?.Value);
        Assert.Equal("SHA256", hash.Attribute("HashAlgorithm")?.Value);
    }

    [Fact]
    public void Planner_IsDeterministicRegardlessOfTheInputOrder()
    {
        var first = EnabledPolicy(
            publishers: ["publisher=Contoso Ltd;product=Office", "publisher=Acme Ltd"],
            hashes: [HashA, HashB],
            allowedProcesses: ["C:\\Windows\\System32\\notepad.exe", "C:\\Windows\\System32\\cmd.exe"],
            blockedProcesses: ["C:\\Temp\\bad.exe"]);

        var second = EnabledPolicy(
            publishers: ["publisher=Acme Ltd", "publisher=Contoso Ltd;product=Office"],
            hashes: [HashB, HashA],
            allowedProcesses: ["C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\notepad.exe"],
            blockedProcesses: ["C:\\Temp\\bad.exe"]);

        var firstPlan = AppControlPolicyPlanner.Build(first);
        var secondPlan = AppControlPolicyPlanner.Build(second);

        Assert.Equal(firstPlan.Xml, secondPlan.Xml);
        Assert.Equal(firstPlan.Utf8Bytes, secondPlan.Utf8Bytes);
    }

    [Fact]
    public void Planner_AuditOnlyWritesTheAuditModeOption()
    {
        var plan = AppControlPolicyPlanner.Build(EnabledPolicy(auditOnly: true));

        var document = XDocument.Parse(plan.Xml);
        var option = Assert.Single(Elements(document, "OptionName"));

        Assert.Equal(AppControlPolicyPlanner.AuditModeOption, option.Value);
        Assert.True(plan.AuditOnly);
    }

    [Fact]
    public void Planner_EnforcingWritesNoAuditModeOption()
    {
        var plan = AppControlPolicyPlanner.Build(EnabledPolicy());

        var document = XDocument.Parse(plan.Xml);
        var option = Assert.Single(Elements(document, "OptionName"));

        Assert.NotEqual(AppControlPolicyPlanner.AuditModeOption, option.Value);
        Assert.Equal(AppControlPolicyPlanner.UserModeCodeIntegrityOption, option.Value);
        Assert.False(plan.AuditOnly);
    }

    [Fact]
    public void Planner_IncludesABlockedProcessAsAnExplicitDenyRule()
    {
        var policy = EnabledPolicy(blockedProcesses: ["C:\\Temp\\bad.exe"]);

        var plan = AppControlPolicyPlanner.Build(policy);
        var document = XDocument.Parse(plan.Xml);

        var deny = document.Descendants()
            .Where(element =>
                element.Name.LocalName == "RuleCollection"
                && element.Attribute("Type")?.Value == "Deny")
            .ToList();

        var denyRule = Assert.Single(deny);
        var path = Assert.Single(Elements(denyRule, "FilePath"));
        Assert.Equal("C:\\Temp\\bad.exe", path.Attribute("Path")?.Value);
        Assert.Contains("bad.exe", plan.Xml, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_RejectsAnAllowListWithoutASingleAllowRule()
    {
        var policy = new AppControlPolicy
        {
            Enabled = true,
            BlockedProcesses = ["C:\\Temp\\bad.exe"],
        };

        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(policy));

        Assert.Contains("allow-list", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_RejectsAPublisherRuleOnABlockedApplication()
    {
        var policy = EnabledPolicy(blockedProcesses: ["publisher=Contoso Ltd"]);

        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(policy));

        Assert.Contains("only valid on allowed applications", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_RejectsAHashRuleOnABlockedApplication()
    {
        var policy = EnabledPolicy(blockedProcesses: [HashA]);

        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(policy));

        Assert.Contains("only valid on allowed applications", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Planner_RejectsAProcessThatIsAllowedAndBlocked()
    {
        var policy = EnabledPolicy(
            allowedProcesses: ["C:\\Temp\\bad.exe"],
            blockedProcesses: ["C:\\Temp\\bad.exe"]);

        var error = Assert.Throws<AppControlPlanningException>(
            () => AppControlPolicyPlanner.Build(policy));

        Assert.Contains("both allowed and blocked", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void DryRun_AcceptsAValidPolicy()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsAppControlAdapter(engine);

        Assert.Null(adapter.DryRun(MakePolicy()));
    }

    [Fact]
    public void DryRun_ReportsAnUnavailableEngine()
    {
        var engine = new FakeEngine
        {
            IsAvailable = false,
            UnavailableReason = "Windows Defender Application Control is only available on Windows",
        };

        var adapter = new WindowsAppControlAdapter(engine);

        var error = adapter.DryRun(MakePolicy());

        Assert.NotNull(error);
        Assert.Contains("only available on Windows", error, StringComparison.Ordinal);
    }

    [Fact]
    public void DryRun_ReportsAMalformedPublisherRule()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsAppControlAdapter(engine);

        var error = adapter.DryRun(MakePolicy(EnabledPolicy(publishers: ["publisher="])));

        Assert.NotNull(error);
        Assert.Contains("publisher=", error, StringComparison.Ordinal);
    }

    [Fact]
    public void DryRun_ReportsAPolicyTheOperatingSystemRejects()
    {
        var engine = new FakeEngine { FailOnValidate = true };
        var adapter = new WindowsAppControlAdapter(engine);

        var error = adapter.DryRun(MakePolicy());

        Assert.NotNull(error);
        Assert.Contains("rejected", error, StringComparison.Ordinal);
    }

    [Fact]
    public void DryRun_ChangesNothing()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsAppControlAdapter(engine);

        adapter.DryRun(MakePolicy());

        Assert.Empty(engine.AppliedPolicies);
        Assert.Empty(engine.RemovedPolicies);
        Assert.Empty(engine.RestoredPolicies);
        Assert.Null(engine.CurrentPolicy);
    }

    [Fact]
    public void Apply_InstallsThePolicy()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsAppControlAdapter(engine);

        adapter.Apply(MakePolicy());

        var installed = Assert.Single(engine.AppliedPolicies);
        Assert.Contains("Name=\"Contoso Ltd\"", installed, StringComparison.Ordinal);
        Assert.NotNull(engine.CurrentPolicy);
    }

    [Fact]
    public void Apply_InstallsTheMandatoryAllowSet()
    {
        // The installed policy must carry the rules that keep the endpoint
        // running, otherwise it would block the agent that installed it.
        var engine = new FakeEngine();
        var allowSet = AppControlAllowSet.Create(@"D:\Agent", [@"D:\Runtime"]);
        var adapter = new WindowsAppControlAdapter(engine, allowSet: allowSet);

        adapter.Apply(MakePolicy());

        var installed = Assert.Single(engine.AppliedPolicies);
        Assert.Contains("Name=\"Microsoft Windows\"", installed, StringComparison.Ordinal);
        Assert.Contains(@"Path=""D:\Agent\*""", installed, StringComparison.Ordinal);
        Assert.Contains(@"Path=""D:\Runtime\*""", installed, StringComparison.Ordinal);
    }

    [Fact]
    public void Apply_RefusesAPolicyThatWouldBlockTheAgent()
    {
        var engine = new FakeEngine();
        var allowSet = AppControlAllowSet.Create(@"D:\Agent", [@"D:\Runtime"]);
        var adapter = new WindowsAppControlAdapter(engine, allowSet: allowSet);

        Assert.Throws<AppControlPlanningException>(
            () => adapter.Apply(MakePolicy(EnabledPolicy(blockedProcesses: [@"D:\Agent\*"]))));

        Assert.Empty(engine.AppliedPolicies);
    }

    [Fact]
    public void DryRun_ReportsAPolicyThatWouldBlockTheAgent()
    {
        var engine = new FakeEngine();
        var allowSet = AppControlAllowSet.Create(@"D:\Agent", [@"D:\Runtime"]);
        var adapter = new WindowsAppControlAdapter(engine, allowSet: allowSet);

        var error = adapter.DryRun(MakePolicy(EnabledPolicy(blockedProcesses: ["Agent.Service.exe"])));

        Assert.NotNull(error);
        Assert.Contains("lock the endpoint up", error!, StringComparison.Ordinal);
        Assert.Empty(engine.ValidatedPolicies);
    }

    [Fact]
    public void Apply_ThrowsWhenTheEngineIsUnavailable()
    {
        var engine = new FakeEngine { IsAvailable = false, UnavailableReason = "not Windows" };
        var adapter = new WindowsAppControlAdapter(engine);

        Assert.Throws<InvalidOperationException>(() => adapter.Apply(MakePolicy()));
    }

    [Fact]
    public void Apply_RefusesAPolicyItCannotPlan()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsAppControlAdapter(engine);

        Assert.Throws<AppControlPlanningException>(
            () => adapter.Apply(MakePolicy(EnabledPolicy(publishers: ["nonsense"]))));

        Assert.Empty(engine.AppliedPolicies);
    }

    [Fact]
    public void Apply_DisabledPolicyRemovesTheInstalledPolicy()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsAppControlAdapter(engine);

        adapter.Apply(MakePolicy());
        adapter.Apply(MakePolicy(new AppControlPolicy { Enabled = false }));

        Assert.Null(engine.CurrentPolicy);
        Assert.Single(engine.RemovedPolicies);
    }

    [Fact]
    public void Apply_DisabledPolicySucceedsEvenWhenTheEngineIsUnavailable()
    {
        // Nothing is enforced when application control is switched off, so
        // there is nothing to fail open about. The machine may not even have
        // the Windows Defender tooling installed.
        var engine = new FakeEngine { IsAvailable = false, UnavailableReason = "not Windows" };
        var adapter = new WindowsAppControlAdapter(engine);

        adapter.Apply(MakePolicy(new AppControlPolicy { Enabled = false }));

        Assert.Empty(engine.AppliedPolicies);
    }

    [Fact]
    public void Apply_ExemptPolicySucceedsEvenWhenTheEngineIsUnavailable()
    {
        var engine = new FakeEngine { IsAvailable = false, UnavailableReason = "not Windows" };
        var adapter = new WindowsAppControlAdapter(engine);

        adapter.Apply(MakePolicy(exempt: true));

        Assert.Empty(engine.AppliedPolicies);
    }

    [Fact]
    public void Apply_ExemptPolicySkipsEnforcement()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsAppControlAdapter(engine);

        adapter.Apply(MakePolicy());
        adapter.Apply(MakePolicy(exempt: true));

        Assert.Null(engine.CurrentPolicy);
        Assert.Single(engine.AppliedPolicies);
    }

    [Fact]
    public void Apply_RestoresThePreviousPolicyWhenTheInstallFails()
    {
        var engine = new FakeEngine();
        var previous = new AppControlPolicySnapshot(
            AppControlNative.ProductPolicyId,
            "previous",
            "<CIPolicy />");

        engine.RestorePolicy(previous);
        engine.FailOnApply = true;

        var adapter = new WindowsAppControlAdapter(engine);

        Assert.Throws<InvalidOperationException>(() => adapter.Apply(MakePolicy()));

        // The endpoint is not left with a half-installed policy: the policy
        // that was in force before the attempt is still in force.
        Assert.Equal(previous, engine.CurrentPolicy);
        Assert.Empty(engine.AppliedPolicies);
    }

    [Fact]
    public void Apply_EmitsBlockedApplicationEvents()
    {
        var engine = new FakeEngine();
        var sink = new CollectingSink();
        var adapter = new WindowsAppControlAdapter(engine, sink);

        var policy = EnabledPolicy(blockedProcesses: ["C:\\Temp\\bad.exe"]);
        adapter.Apply(MakePolicy(policy));

        var emitted = Assert.Single(sink.Events);
        Assert.Equal(AuditEvents.ApplicationBlocked, emitted.EventType);
        Assert.Equal("C:\\Temp\\bad.exe", emitted.Target);
    }

    [Fact]
    public void Apply_AuditOnlyDoesNotEmitBlockedApplicationEvents()
    {
        var engine = new FakeEngine();
        var sink = new CollectingSink();
        var adapter = new WindowsAppControlAdapter(engine, sink);

        var policy = EnabledPolicy(auditOnly: true, blockedProcesses: ["C:\\Temp\\bad.exe"]);
        adapter.Apply(MakePolicy(policy));

        // In audit mode nothing is blocked, so nothing may be reported as
        // blocked.
        Assert.Empty(sink.Events);
    }

    [Fact]
    public void Apply_AFailingAuditSinkDoesNotBreakTheApply()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsAppControlAdapter(engine, new ThrowingSink());

        var policy = EnabledPolicy(blockedProcesses: ["C:\\Temp\\bad.exe"]);

        adapter.Apply(MakePolicy(policy));

        Assert.Single(engine.AppliedPolicies);
    }

    [Fact]
    public void Rollback_RestoresThePreviousPolicy()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsAppControlAdapter(engine);

        adapter.Apply(MakePolicy(EnabledPolicy(publishers: ["publisher=First Ltd"])));
        var first = engine.CurrentPolicy;

        adapter.Apply(MakePolicy(EnabledPolicy(publishers: ["publisher=Second Ltd"])));
        Assert.NotEqual(first, engine.CurrentPolicy);

        adapter.Rollback(MakePolicy());

        Assert.Equal(first, engine.CurrentPolicy);
        Assert.Single(engine.RestoredPolicies);
    }

    [Fact]
    public void Rollback_IsIdempotent()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsAppControlAdapter(engine);

        adapter.Apply(MakePolicy());
        var first = engine.CurrentPolicy;

        adapter.Apply(MakePolicy());

        adapter.Rollback(MakePolicy());
        adapter.Rollback(MakePolicy());

        // The second rollback does not remove the policy that was restored.
        Assert.Equal(first, engine.CurrentPolicy);
        Assert.Single(engine.RemovedPolicies);
    }

    [Fact]
    public void Rollback_IsSafeWhenApplyNeverRan()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsAppControlAdapter(engine);

        adapter.Rollback(MakePolicy());

        Assert.Empty(engine.RemovedPolicies);
        Assert.Null(engine.CurrentPolicy);
    }

    [Fact]
    public void Name_IsStable()
    {
        var adapter = new WindowsAppControlAdapter(new FakeEngine());

        Assert.Equal("WDAC Application Control", adapter.Name);
    }
}

/// <summary>
/// Pins the native application-control layer.
///
/// The Windows tooling is not available on a development machine, so the
/// constants that identify the agent's policy and the tools it drives are
/// pinned here instead. A mistake in them would only show up on an endpoint,
/// which is exactly where it must not.
/// </summary>
public sealed class AppControlNativeTests
{
    [Fact]
    public void Constants_AreStable()
    {
        Assert.Equal("CiTool.exe", AppControlNative.CiToolFileName);
        Assert.Equal("ConvertFrom-CIPolicy", AppControlNative.CompileCommandlet);
        Assert.Equal("EndpointSecurityAgent\\wdac", AppControlNative.PolicyDirectoryName);
        Assert.Equal(3, AppControlNative.RetainedPolicyFiles);
    }

    [Fact]
    public void ProductPolicyId_IsStableAcrossRuns()
    {
        // The identifier tells the operating system which policy belongs to
        // the agent, so it must never change between releases.
        Assert.Equal(
            new Guid("8f4b6a21-7c3d-4e59-9a02-5d6e7f801234"),
            AppControlNative.ProductPolicyId);
    }

    [Fact]
    public void NativeEngine_ReportsWhetherItCanProvideApplicationControl()
    {
        var engine = new NativeAppControlEngine();

        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(engine.IsAvailable, engine.UnavailableReason is null);
        }
        else
        {
            Assert.False(engine.IsAvailable);
            Assert.NotNull(engine.UnavailableReason);
        }
    }

    [Fact]
    public void NativeEngine_RefusesToInstallOffWindows()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var engine = new NativeAppControlEngine();

        Assert.Throws<InvalidOperationException>(
            () => engine.ApplyPolicy("<CIPolicy />", "test"));
    }
}
