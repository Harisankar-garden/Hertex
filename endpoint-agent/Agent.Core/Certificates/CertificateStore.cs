using System.Text;

namespace EndpointAgent.Core.Certificates;

/// <summary>
/// Persists the device mTLS certificate between service restarts so a consumed
/// enrollment token is not needed again. Only the public certificate is stored:
/// the private key remains in the TPM.
/// </summary>
public sealed class CertificateStore
{
    private readonly string _path;

    public CertificateStore(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _path = path;
    }

    /// <summary>Absolute path of the certificate file.</summary>
    public string Path => _path;

    /// <summary>
    /// Loads the stored certificate PEM, or <see langword="null"/> when the file
    /// does not exist or cannot be read.
    /// </summary>
    public string? TryLoadPem()
    {
        try
        {
            return File.Exists(_path) ? File.ReadAllText(_path, Encoding.UTF8) : null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Removes the stored certificate, if present.</summary>
    public void Delete()
    {
        try
        {
            if (File.Exists(_path))
            {
                File.Delete(_path);
            }
        }
        catch (IOException)
        {
            // Best effort: a failed delete only means the next start retries.
        }
        catch (UnauthorizedAccessException)
        {
            // Same as above.
        }
    }

    /// <summary>
    /// Writes the certificate atomically (temp file + rename) and restricts the
    /// file to the service account on Unix hosts.
    /// </summary>
    public void SavePem(string certificatePem)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(certificatePem);

        var directory = System.IO.Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var temporaryPath = $"{_path}.tmp-{Guid.NewGuid():N}";
        try
        {
            File.WriteAllText(temporaryPath, certificatePem, new UTF8Encoding(false));
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    temporaryPath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            File.Move(temporaryPath, _path, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(temporaryPath))
                {
                    File.Delete(temporaryPath);
                }
            }
            catch (IOException)
            {
                // Leaving a stale temp file is harmless; the next save replaces it.
            }
        }
    }
}
