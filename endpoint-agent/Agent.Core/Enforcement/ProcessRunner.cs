using System.Diagnostics;

namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// Runs a helper process with both output streams drained concurrently and a
/// hard deadline.
///
/// A common way to deadlock an agent is to read one redirected stream to the
/// end and only then wait for the process: if the child fills the other pipe,
/// it blocks forever writing and the parent blocks forever reading. Both
/// streams are therefore read asynchronously from the moment the process
/// starts, and the wait has a deadline after which the process tree is killed.
/// </summary>
internal static class ProcessRunner
{
    /// <summary>
    /// How long a helper process may run before it is killed. Code Integrity
    /// compilation and signing are slow on a busy endpoint, but not unbounded.
    /// </summary>
    internal static readonly TimeSpan DefaultTimeout = TimeSpan.FromMinutes(2);

    /// <summary>How long to wait for the streams after the process is killed.</summary>
    private static readonly TimeSpan KillGrace = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Runs <paramref name="fileName"/> with <paramref name="arguments"/>.
    /// </summary>
    /// <param name="fileName">The program to run.</param>
    /// <param name="arguments">
    /// The arguments. Each is passed as a single argument, so values with
    /// spaces or quotes never pass through a shell.
    /// </param>
    /// <param name="timeout">The deadline; <see cref="DefaultTimeout"/> when null.</param>
    /// <param name="environment">
    /// Environment variables to set for the child process. Values are passed
    /// as data, never concatenated into a command line, so they cannot be
    /// interpreted as script.
    /// </param>
    /// <returns>The exit code and the captured output.</returns>
    /// <exception cref="TimeoutException">
    /// The process did not finish within the deadline.
    /// </exception>
    internal static (int ExitCode, string StandardOutput, string StandardError) Run(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan? timeout = null,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        ArgumentNullException.ThrowIfNull(arguments);

        var effectiveTimeout = timeout ?? DefaultTimeout;
        if (effectiveTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(timeout),
                "The timeout must be positive.");
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };

        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        if (environment is not null)
        {
            foreach (var pair in environment)
            {
                startInfo.Environment[pair.Key] = pair.Value;
            }
        }

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"'{fileName}' could not be started.");

        // Start draining immediately. Doing this before waiting is what makes
        // a child that fills either pipe unable to deadlock the agent.
        var standardOutput = process.StandardOutput.ReadToEndAsync();
        var standardError = process.StandardError.ReadToEndAsync();
        var exit = process.WaitForExitAsync();
        var pending = new Task[] { exit, standardOutput, standardError };

        if (!Task.WaitAll(pending, effectiveTimeout))
        {
            TryKill(process);

            // The output tasks complete when the streams close after the kill.
            // Give them a bounded grace period and then report the timeout.
            Task.WaitAll(pending, KillGrace);

            throw new TimeoutException(
                $"'{fileName}' did not finish within {effectiveTimeout.TotalSeconds:0.#} seconds.");
        }

        return (process.ExitCode, standardOutput.Result, standardError.Result);
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
            // The process exited between the check and the kill.
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // The process could not be killed; the caller still reports the
            // timeout and never waits forever.
        }
    }
}
