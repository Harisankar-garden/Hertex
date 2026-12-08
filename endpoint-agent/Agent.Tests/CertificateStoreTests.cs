using EndpointAgent.Core.Certificates;

namespace Agent.Tests;

public sealed class CertificateStoreTests
{
    private const string Pem = "-----BEGIN CERTIFICATE-----\nstored\n-----END CERTIFICATE-----\n";

    [Fact]
    public void SavePem_ThenTryLoadPem_RoundTrips()
    {
        var directory = CreateTempDirectory();
        try
        {
            var path = System.IO.Path.Combine(directory, "device-cert.pem");
            var store = new CertificateStore(path);

            store.SavePem(Pem);

            Assert.Equal(Pem, store.TryLoadPem());
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void TryLoadPem_MissingFile_ReturnsNull()
    {
        var directory = CreateTempDirectory();
        try
        {
            var store = new CertificateStore(System.IO.Path.Combine(directory, "absent.pem"));
            Assert.Null(store.TryLoadPem());
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void SavePem_OverwritesPreviousCertificateAtomically()
    {
        var directory = CreateTempDirectory();
        try
        {
            var path = System.IO.Path.Combine(directory, "device-cert.pem");
            var store = new CertificateStore(path);

            store.SavePem(Pem);
            store.SavePem("renewed");

            Assert.Equal("renewed", store.TryLoadPem());
            // The temporary file used for the atomic rename must be gone.
            Assert.Empty(Directory.GetFiles(directory, "*.tmp-*"));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void SavePem_CreatesMissingParentDirectory()
    {
        var directory = CreateTempDirectory();
        try
        {
            var path = System.IO.Path.Combine(directory, "nested", "dir", "device-cert.pem");
            var store = new CertificateStore(path);

            store.SavePem(Pem);

            Assert.True(File.Exists(path));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void SavePem_RestrictsPermissionsOnUnix()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var directory = CreateTempDirectory();
        try
        {
            var path = System.IO.Path.Combine(directory, "device-cert.pem");
            new CertificateStore(path).SavePem(Pem);

            var mode = File.GetUnixFileMode(path);
            Assert.Equal(
                UnixFileMode.UserRead | UnixFileMode.UserWrite,
                mode & (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                    | UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                    | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static string CreateTempDirectory()
    {
        var path = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "esp-cert-tests",
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }
}
