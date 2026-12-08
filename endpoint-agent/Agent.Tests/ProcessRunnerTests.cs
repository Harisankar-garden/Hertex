using System.Diagnostics;
using EndpointAgent.Core.Enforcement;

namespace EndpointAgent.Tests;

/// <summary>
/// The launcher used for CiTool and PowerShell must never deadlock on a full
/// pipe and must never wait forever for a wedged helper.
/// </summary>
public sealed class ProcessRunnerTests
{
    [Fact]
    public void Run_DrainsBothStreamsWithoutDeadlock()
    {
        // Both pipes are filled well past the operating-system buffer. Reading
        // one stream to the end before touching the other would block here.
        var (fileName, arguments) = LargeOutputStreams();

        var (exitCode, standardOutput, standardError) = ProcessRunner.Run(
            fileName,
            arguments,
            TimeSpan.FromSeconds(30));

        Assert.Equal(0, exitCode);
        Assert.Equal(256 * 1024, standardOutput.Length);
        Assert.Equal(256 * 1024, standardError.Length);
        Assert.All(standardOutput, c => Assert.Equal('x', c));
        Assert.All(standardError, c => Assert.Equal('y', c));
    }

    [Fact]
    public void Run_ThrowsAndKillsWhenTheDeadlineExpires()
    {
        var (fileName, arguments) = SleepThirtySeconds();
        var stopwatch = Stopwatch.StartNew();

        var error = Assert.Throws<TimeoutException>(
            () => ProcessRunner.Run(fileName, arguments, TimeSpan.FromMilliseconds(300)));

        stopwatch.Stop();
        Assert.Contains("did not finish", error.Message, StringComparison.Ordinal);

        // The kill must not make the caller wait for the full sleep.
        Assert.True(
            stopwatch.Elapsed < TimeSpan.FromSeconds(20),
            $"The timeout took {stopwatch.Elapsed}, which is too close to the child's runtime.");
    }

    [Fact]
    public void Run_PassesArgumentsWithoutShellInterpretation()
    {
        if (OperatingSystem.IsWindows())
        {
            // The Unix assertion below relies on /bin/echo; Windows quoting is
            // exercised by the CiTool call sites instead.
            return;
        }

        var (exitCode, standardOutput, _) = ProcessRunner.Run(
            "/bin/echo",
            ["a b", "c;d", "\"quoted\""],
            TimeSpan.FromSeconds(10));

        Assert.Equal(0, exitCode);
        Assert.Equal("a b c;d \"quoted\"\n", standardOutput);
    }

    [Fact]
    public void Run_PassesEnvironmentValuesAsData()
    {
        // The value contains shell metacharacters; it must come back verbatim.
        const string value = "a; rm -rf / && $(whoami) `n";
        IReadOnlyDictionary<string, string> environment =
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["HERTEX_TEST_VALUE"] = value,
            };

        var (fileName, arguments) = ReadEnvironment("HERTEX_TEST_VALUE");
        var (exitCode, standardOutput, _) = ProcessRunner.Run(
            fileName,
            arguments,
            TimeSpan.FromSeconds(10),
            environment);

        Assert.Equal(0, exitCode);
        Assert.Equal(value, standardOutput);
    }

    [Fact]
    public void Run_RejectsANonPositiveTimeout()
    {
        var (fileName, arguments) = SleepThirtySeconds();

        Assert.Throws<ArgumentOutOfRangeException>(
            () => ProcessRunner.Run(fileName, arguments, TimeSpan.Zero));
    }

    private static (string FileName, IReadOnlyList<string> Arguments) LargeOutputStreams()
    {
        if (OperatingSystem.IsWindows())
        {
            return ("powershell.exe", new[]
            {
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::Out.Write(('x' * 262144)); [Console]::Error.Write(('y' * 262144))",
            });
        }

        return ("/bin/sh", new[]
        {
            "-c",
            "head -c 262144 /dev/zero | tr '\\0' x; head -c 262144 /dev/zero | tr '\\0' y 1>&2",
        });
    }

    private static (string FileName, IReadOnlyList<string> Arguments) ReadEnvironment(string name)
    {
        if (OperatingSystem.IsWindows())
        {
            return ("powershell.exe", new[]
            {
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                $"[Console]::Out.Write($env:{name})",
            });
        }

        return ("/bin/sh", new[] { "-c", $"printf '%s' \"${name}\"" });
    }

    private static (string FileName, IReadOnlyList<string> Arguments) SleepThirtySeconds()
    {
        if (OperatingSystem.IsWindows())
        {
            return ("powershell.exe", new[]
            {
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 30",
            });
        }

        return ("/bin/sh", new[] { "-c", "sleep 30" });
    }
}
