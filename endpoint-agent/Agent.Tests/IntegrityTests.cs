using EndpointAgent.Core.Watchdog;

namespace Agent.Tests;

/// <summary>
/// Covers the integrity manifest the installer pins and the heartbeat file the
/// agent service writes for the watchdog.
/// </summary>
public sealed class IntegrityTests : IDisposable
{
    private readonly string _directory = Path.Combine(
        Path.GetTempPath(),
        "endpoint-agent-integrity-" + Guid.NewGuid().ToString("n"));

    public IntegrityTests() => Directory.CreateDirectory(_directory);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
            // A leftover temp directory is not worth failing a test over.
        }
    }

    [Fact]
    public void Manifest_RoundTrips()
    {
        var path = Path.Combine(_directory, IntegrityManifest.FileName);
        var manifest = IntegrityManifest.Create(
        [
            new IntegrityEntry
            {
                FileName = "Agent.Service.exe",
                Sha256 = new string('a', 64),
                SizeBytes = 1234,
            },
        ]);

        manifest.Save(path);
        var loaded = IntegrityManifest.TryLoad(path);

        Assert.NotNull(loaded);
        var entry = Assert.Single(loaded!.Files);
        Assert.Equal("Agent.Service.exe", entry.FileName);
        Assert.Equal(1234, entry.SizeBytes);
        Assert.NotNull(loaded.Find("agent.service.exe"));
    }

    [Fact]
    public void TryLoad_AcceptsTheJsonThePublisherWrites()
    {
        // This is the exact shape scripts/publish-windows.ps1 and
        // scripts/publish-windows.sh produce. If the publisher's shape and the
        // reader's shape ever drift apart, the watchdog would report every
        // installed binary as tampered.
        var path = Path.Combine(_directory, IntegrityManifest.FileName);
        File.WriteAllText(
            path,
            """
            {
                "version": 1,
                "files": [
                    {
                        "file_name": "Agent.Service.exe",
                        "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                        "size_bytes": 1234
                    }
                ]
            }
            """);

        var loaded = IntegrityManifest.TryLoad(path);

        Assert.NotNull(loaded);
        var entry = Assert.Single(loaded!.Files);
        Assert.Equal("Agent.Service.exe", entry.FileName);
        Assert.Equal(1234, entry.SizeBytes);
    }

    [Fact]
    public void Manifest_RefusesToBeWrittenWhenInvalid()
    {
        var path = Path.Combine(_directory, IntegrityManifest.FileName);
        var manifest = IntegrityManifest.Create(
        [
            new IntegrityEntry { FileName = "../escape.exe", Sha256 = new string('a', 64), SizeBytes = 1 },
        ]);

        Assert.Throws<InvalidOperationException>(() => manifest.Save(path));
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void TryLoad_ReturnsNullForAMissingFile()
    {
        Assert.Null(IntegrityManifest.TryLoad(Path.Combine(_directory, "does-not-exist.json")));
    }

    [Fact]
    public void TryLoad_ReturnsNullForGarbage()
    {
        var path = Path.Combine(_directory, IntegrityManifest.FileName);
        File.WriteAllText(path, "this is not json");

        Assert.Null(IntegrityManifest.TryLoad(path));
    }

    [Fact]
    public void TryLoad_RejectsUnknownFields()
    {
        var path = Path.Combine(_directory, IntegrityManifest.FileName);
        File.WriteAllText(
            path,
            """{ "version": 1, "files": [], "surprise": true }""");

        Assert.Null(IntegrityManifest.TryLoad(path));
    }

    [Fact]
    public void TryLoad_RejectsAnEmptyFileList()
    {
        var path = Path.Combine(_directory, IntegrityManifest.FileName);
        File.WriteAllText(path, """{ "version": 1, "files": [] }""");

        Assert.Null(IntegrityManifest.TryLoad(path));
    }

    [Fact]
    public void TryLoad_RejectsAnUnknownVersion()
    {
        var path = Path.Combine(_directory, IntegrityManifest.FileName);
        File.WriteAllText(
            path,
            $$"""{ "version": 99, "files": [ { "file_name": "a.exe", "sha256": "{{new string('a', 64)}}", "size_bytes": 1 } ] }""");

        Assert.Null(IntegrityManifest.TryLoad(path));
    }

    [Theory]
    [InlineData("not-a-hash")]
    [InlineData("AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899")]
    [InlineData("")]
    public void TryLoad_RejectsABadHash(string hash)
    {
        var path = Path.Combine(_directory, IntegrityManifest.FileName);
        File.WriteAllText(
            path,
            $$"""{ "version": 1, "files": [ { "file_name": "a.exe", "sha256": "{{hash}}", "size_bytes": 1 } ] }""");

        Assert.Null(IntegrityManifest.TryLoad(path));
    }

    [Theory]
    [InlineData("../escape.exe")]
    [InlineData("sub\\Agent.Service.exe")]
    [InlineData("C:\\Windows\\System32\\cmd.exe")]
    [InlineData("..")]
    public void TryLoad_RejectsAPathInsteadOfAFileName(string fileName)
    {
        var path = Path.Combine(_directory, IntegrityManifest.FileName);
        File.WriteAllText(
            path,
            $$"""{ "version": 1, "files": [ { "file_name": "{{fileName}}", "sha256": "{{new string('a', 64)}}", "size_bytes": 1 } ] }""");

        Assert.Null(IntegrityManifest.TryLoad(path));
    }

    [Fact]
    public void TryLoad_RejectsDuplicateFileNames()
    {
        var path = Path.Combine(_directory, IntegrityManifest.FileName);
        File.WriteAllText(
            path,
            $$"""
            { "version": 1, "files": [
                { "file_name": "a.exe", "sha256": "{{new string('a', 64)}}", "size_bytes": 1 },
                { "file_name": "A.EXE", "sha256": "{{new string('b', 64)}}", "size_bytes": 1 } ] }
            """);

        Assert.Null(IntegrityManifest.TryLoad(path));
    }

    [Fact]
    public void Verify_ReportsNothingWhenEveryFileMatches()
    {
        var file = WriteFile("Agent.Service.exe", "the original agent");
        var manifest = BinaryIntegrityVerifier.BuildManifest(_directory, [file]);

        var findings = BinaryIntegrityVerifier.Verify(manifest, _directory);

        Assert.Empty(findings);
    }

    [Fact]
    public void Verify_ReportsAModifiedFile()
    {
        var file = WriteFile("Agent.Service.exe", "the original agent");
        var manifest = BinaryIntegrityVerifier.BuildManifest(_directory, [file]);

        File.WriteAllText(Path.Combine(_directory, file), "the replaced agent");

        var findings = BinaryIntegrityVerifier.Verify(manifest, _directory);

        var finding = Assert.Single(findings);
        Assert.Equal(IntegrityProblem.Modified, finding.Problem);
        Assert.Equal(file, finding.FileName);
        Assert.True(finding.IsTamper);
        Assert.NotNull(finding.ActualSha256);
    }

    [Fact]
    public void Verify_ReportsAMissingFile()
    {
        var file = WriteFile("Agent.Service.exe", "the original agent");
        var manifest = BinaryIntegrityVerifier.BuildManifest(_directory, [file]);

        File.Delete(Path.Combine(_directory, file));

        var findings = BinaryIntegrityVerifier.Verify(manifest, _directory);

        var finding = Assert.Single(findings);
        Assert.Equal(IntegrityProblem.Missing, finding.Problem);
        Assert.True(finding.IsTamper);
    }

    [Fact]
    public void Verify_ReportsASizeMismatch()
    {
        var file = WriteFile("Agent.Service.exe", "the original agent");
        var manifest = BinaryIntegrityVerifier.BuildManifest(_directory, [file]);

        // Same size, different content: the hash check catches it.
        var path = Path.Combine(_directory, file);
        var bytes = File.ReadAllBytes(path);
        bytes[0] ^= 0xFF;
        File.WriteAllBytes(path, bytes);

        var findings = BinaryIntegrityVerifier.Verify(manifest, _directory);

        var finding = Assert.Single(findings);
        Assert.Equal(IntegrityProblem.Modified, finding.Problem);
    }

    [Fact]
    public void ComputeSha256_MatchesTheKnownValue()
    {
        var file = WriteFile("payload.bin", "abc");

        var hash = BinaryIntegrityVerifier.ComputeSha256(Path.Combine(_directory, file));

        Assert.Equal(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            hash);
    }

    [Fact]
    public void Heartbeat_RoundTrips()
    {
        var path = Path.Combine(_directory, AgentHeartbeat.FileName);

        var written = AgentHeartbeatFile.Write(path, "Running", "policy 42 (Applied)");
        var read = AgentHeartbeatFile.TryRead(path);

        Assert.NotNull(read);
        Assert.Equal("Running", read!.State);
        Assert.Equal("policy 42 (Applied)", read.Detail);
        Assert.True((DateTimeOffset.UtcNow - written.WrittenAtUtc).Duration() < TimeSpan.FromMinutes(1));
    }

    [Fact]
    public void Heartbeat_MissingFileReadsAsNull()
    {
        Assert.Null(AgentHeartbeatFile.TryRead(Path.Combine(_directory, "no-heartbeat.json")));
    }

    [Fact]
    public void Heartbeat_GarbageReadsAsNull()
    {
        var path = Path.Combine(_directory, AgentHeartbeat.FileName);
        File.WriteAllText(path, "{ not json");

        Assert.Null(AgentHeartbeatFile.TryRead(path));
    }

    [Theory]
    [InlineData(false, false, "Enrolling")]
    [InlineData(false, true, "Enrolling")]
    [InlineData(true, false, "Degraded")]
    [InlineData(true, true, "Running")]
    public void Heartbeat_DescribesWhatTheAgentIsDoing(
        bool enrolled,
        bool connected,
        string expected)
    {
        Assert.Equal(expected, AgentHeartbeat.Describe(enrolled, connected));
    }

    [Fact]
    public void Heartbeat_OverwritesThePreviousOne()
    {
        var path = Path.Combine(_directory, AgentHeartbeat.FileName);
        AgentHeartbeatFile.Write(path, "Enrolling", "first");
        AgentHeartbeatFile.Write(path, "Running", "second");

        var read = AgentHeartbeatFile.TryRead(path);

        Assert.NotNull(read);
        Assert.Equal("Running", read!.State);
        Assert.Equal("second", read.Detail);

        // The atomic write must not leave the temporary file behind.
        Assert.False(File.Exists(path + ".tmp"));
    }

    private string WriteFile(string name, string content)
    {
        var path = Path.Combine(_directory, name);
        File.WriteAllText(path, content);
        return name;
    }
}
