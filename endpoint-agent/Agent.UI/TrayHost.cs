using EndpointAgent.Core.Ipc;

namespace EndpointAgent.UI;

/// <summary>
/// The notification-area host.
///
/// The UI runs with zero privileges in the signed-in user's session and never
/// touches the endpoint's security state itself: everything it shows comes
/// from the agent service over the local named pipe, and every action it
/// offers is a request the service decides on.
/// </summary>
internal sealed class TrayHost : ApplicationContext
{
    private readonly NotifyIcon _notifyIcon;
    private readonly ContextMenuStrip _menu;
    private readonly ToolStripMenuItem _statusItem;
    private readonly ToolStripMenuItem _syncItem;
    private readonly System.Windows.Forms.Timer _timer;
    private readonly NamedPipeIpcClient _userClient;
    private readonly NamedPipeIpcClient _adminClient;
    private readonly CancellationTokenSource _cts = new();
    private StatusForm? _statusForm;
    private bool _busy;

    /// <summary>Creates the tray host for the given pipe id.</summary>
    public TrayHost(string pipeId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeId);

        _userClient = new NamedPipeIpcClient(
            IpcPipeNames.UserPipeName(pipeId),
            TimeSpan.FromSeconds(3));
        _adminClient = new NamedPipeIpcClient(
            IpcPipeNames.AdminPipeName(pipeId),
            TimeSpan.FromSeconds(3));

        _statusItem = new ToolStripMenuItem("Status: starting…") { Enabled = false };
        var detailsItem = new ToolStripMenuItem("Show details…", null, (_, _) => ShowDetails());
        _syncItem = new ToolStripMenuItem("Sync policy now", null, async (_, _) => await SyncAsync());
        var eventLogItem = new ToolStripMenuItem("Open event log", null, (_, _) => OpenEventLog());
        var aboutItem = new ToolStripMenuItem("About", null, (_, _) => ShowAbout());
        var exitItem = new ToolStripMenuItem("Exit", null, (_, _) => ExitThread());

        _menu = new ContextMenuStrip();
        _menu.Items.AddRange(new ToolStripItem[]
        {
            _statusItem,
            new ToolStripSeparator(),
            detailsItem,
            _syncItem,
            eventLogItem,
            new ToolStripSeparator(),
            aboutItem,
            exitItem,
        });

        _notifyIcon = new NotifyIcon
        {
            Icon = SystemIcons.Shield,
            Text = Truncate("Endpoint Security Agent — starting…"),
            Visible = true,
            ContextMenuStrip = _menu,
        };
        _notifyIcon.DoubleClick += (_, _) => ShowDetails();

        _timer = new System.Windows.Forms.Timer { Interval = 15_000 };
        _timer.Tick += OnTick;
        _timer.Start();

        // Ask for the first status straight away. The reply is delivered
        // through the message loop, which starts as soon as the host is run.
        OnTick(this, EventArgs.Empty);
    }

    /// <inheritdoc />
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _timer.Stop();
            _timer.Dispose();

            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
            _menu.Dispose();

            _statusForm?.Dispose();
            _statusForm = null;

            _userClient.Dispose();
            _adminClient.Dispose();

            _cts.Cancel();
            _cts.Dispose();
        }

        base.Dispose(disposing);
    }

    private async void OnTick(object? sender, EventArgs e)
    {
        try
        {
            var status = await _userClient.GetStatusAsync(_cts.Token).ConfigureAwait(true);
            Apply(AgentStatusSummary.Describe(status, DateTimeOffset.UtcNow));
        }
        catch (OperationCanceledException)
        {
            // The host is shutting down.
        }
        catch (Exception ex)
        {
            Apply(AgentStatusSummary.Unreachable(ex.Message));
        }
    }

    private void Apply(AgentStatusSummary summary)
    {
        _statusItem.Text = $"Status: {summary.Headline}";
        _notifyIcon.Text = Truncate(summary.Tooltip);
        _notifyIcon.Icon = summary.Level switch
        {
            AgentStatusLevel.Healthy => SystemIcons.Shield,
            AgentStatusLevel.Attention => SystemIcons.Warning,
            AgentStatusLevel.Error => SystemIcons.Error,
            _ => SystemIcons.Information,
        };

        _statusForm?.Apply(summary);
    }

    private void ShowDetails()
    {
        if (_statusForm is null)
        {
            _statusForm = new StatusForm(AgentStatusSummary.Unreachable("no status received yet"));
            _statusForm.FormClosed += (_, _) => _statusForm = null;
        }

        if (!_statusForm.Visible) _statusForm.Show();
        _statusForm.BringToFront();
    }

    private async Task SyncAsync()
    {
        if (_busy) return;
        _busy = true;
        _syncItem.Enabled = false;

        try
        {
            await _adminClient.TriggerSyncAsync(_cts.Token).ConfigureAwait(true);
            Notify(
                "Endpoint Security Agent",
                "The agent was asked to fetch the newest policy.",
                ToolTipIcon.Info);
        }
        catch (IpcCommandFailedException ex)
        {
            Notify("Endpoint Security Agent", ex.Message, ToolTipIcon.Warning);
        }
        catch (IpcPipeUnavailableException ex)
        {
            Notify(
                "Endpoint Security Agent",
                $"{ex.Message} Starting the UI as an administrator would allow it.",
                ToolTipIcon.Warning);
        }
        catch (Exception ex)
        {
            Notify(
                "Endpoint Security Agent",
                $"The sync request failed: {ex.Message}",
                ToolTipIcon.Warning);
        }
        finally
        {
            _busy = false;
            _syncItem.Enabled = true;
        }
    }

    private void OpenEventLog()
    {
        try
        {
            using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = "eventvwr.msc",
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            Notify("Endpoint Security Agent", $"The event log could not be opened: {ex.Message}", ToolTipIcon.Warning);
        }
    }

    private void ShowAbout()
    {
        MessageBox.Show(
            $"Endpoint Security Agent UI{Environment.NewLine}" +
            $"Version {Version()} — {Environment.NewLine}" +
            $"Status pipe: {IpcPipeNames.UserPipeName(IpcPipeNames.ResolvePipeId())}{Environment.NewLine}" +
            $"Admin pipe: {IpcPipeNames.AdminPipeName(IpcPipeNames.ResolvePipeId())}",
            "About Endpoint Security Agent",
            MessageBoxButtons.OK,
            MessageBoxIcon.Information);
    }

    private void Notify(string title, string message, ToolTipIcon icon) =>
        _notifyIcon.ShowBalloonTip(6000, title, message, icon);

    private static string Version()
    {
        var informational = typeof(TrayHost).Assembly
            .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .Cast<System.Reflection.AssemblyInformationalVersionAttribute>()
            .FirstOrDefault()
            ?.InformationalVersion;

        return string.IsNullOrWhiteSpace(informational) ? "0.0.0" : informational;
    }

    private static string Truncate(string value) =>
        value.Length <= AgentStatusSummary.MaxTooltipLength
            ? value
            : value[..AgentStatusSummary.MaxTooltipLength];
}
