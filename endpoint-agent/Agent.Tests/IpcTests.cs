using EndpointAgent.Core.Ipc;

namespace Agent.Tests;

public sealed class IpcTests
{
    private static SplitPipeIpcServer CreateServer() =>
        new("test-org", (msg, priv) => new IpcResponse
        {
            Success = true,
            Data = $"handled:{msg.Command}",
            RequestId = msg.RequestId,
        });

    [Fact]
    public void UserPipe_GetStatus_Allowed()
    {
        using var server = CreateServer();
        var resp = server.HandleUserRequest(new IpcMessage { Command = IpcCommand.GetStatus });
        Assert.True(resp.Success);
    }

    [Fact]
    public void UserPipe_TriggerSync_Denied()
    {
        using var server = CreateServer();
        var resp = server.HandleUserRequest(new IpcMessage { Command = IpcCommand.TriggerSync });
        Assert.False(resp.Success);
        Assert.Contains("administrator", resp.Error!);
    }

    [Fact]
    public void UserPipe_RunDiagnostics_Denied()
    {
        using var server = CreateServer();
        var resp = server.HandleUserRequest(new IpcMessage { Command = IpcCommand.RunDiagnostics });
        Assert.False(resp.Success);
    }

    [Fact]
    public void AdminPipe_TriggerSync_AllowedForAdmin()
    {
        using var server = CreateServer();
        var resp = server.HandleAdminRequest(
            new IpcMessage { Command = IpcCommand.TriggerSync },
            CallerPrivilege.Administrator);
        Assert.True(resp.Success);
    }

    [Fact]
    public void AdminPipe_TriggerSync_AllowedForSystem()
    {
        using var server = CreateServer();
        var resp = server.HandleAdminRequest(
            new IpcMessage { Command = IpcCommand.TriggerSync },
            CallerPrivilege.System);
        Assert.True(resp.Success);
    }

    [Fact]
    public void AdminPipe_StandardUser_Denied()
    {
        using var server = CreateServer();
        var resp = server.HandleAdminRequest(
            new IpcMessage { Command = IpcCommand.TriggerSync },
            CallerPrivilege.StandardUser);
        Assert.False(resp.Success);
        Assert.Contains("SYSTEM or Administrators", resp.Error!);
    }

    [Fact]
    public void UserPipe_OversizedPayload_Rejected()
    {
        using var server = CreateServer();
        var resp = server.HandleUserRequest(new IpcMessage
        {
            Command = IpcCommand.SubmitApprovalRequest,
            Payload = new string('x', 5000), // > 4 KB
        });
        Assert.False(resp.Success);
        Assert.Contains("4096", resp.Error!);
    }

    [Fact]
    public void UserPipe_RateLimit_Enforced()
    {
        using var server = new SplitPipeIpcServer("test", (m, p) =>
            new IpcResponse { Success = true }, userRequestsPerSecond: 3);

        // First 3 should succeed.
        for (int i = 0; i < 3; i++)
        {
            var r = server.HandleUserRequest(new IpcMessage { Command = IpcCommand.GetStatus });
            Assert.True(r.Success);
        }

        // 4th should be rate-limited.
        var denied = server.HandleUserRequest(new IpcMessage { Command = IpcCommand.GetStatus });
        Assert.False(denied.Success);
        Assert.Contains("Rate limit", denied.Error!);
    }

    [Fact]
    public void PipeNames_AreCorrect()
    {
        using var server = CreateServer();
        Assert.Equal("endpoint_user_test-org", server.UserPipeName);
        Assert.Equal("endpoint_admin_test-org", server.AdminPipeName);
    }

    [Fact]
    public void AccessControl_StandardUser_CannotTriggerSync()
    {
        var error = IpcAccessControl.CheckAccess(IpcCommand.TriggerSync, CallerPrivilege.StandardUser);
        Assert.NotNull(error);
    }

    [Fact]
    public void AccessControl_Admin_CanTriggerSync()
    {
        var error = IpcAccessControl.CheckAccess(IpcCommand.TriggerSync, CallerPrivilege.Administrator);
        Assert.Null(error);
    }
}
