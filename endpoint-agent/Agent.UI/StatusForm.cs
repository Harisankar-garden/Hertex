using EndpointAgent.Core.Ipc;

namespace EndpointAgent.UI;

/// <summary>
/// The detail window shown when the user opens the tray icon.
///
/// It is read-only on purpose: the UI has no privileges, so everything in it
/// is a report from the agent service.
/// </summary>
internal sealed class StatusForm : Form
{
    private readonly Label _headline;
    private readonly TextBox _details;

    /// <summary>Creates the window with the first status it should show.</summary>
    public StatusForm(AgentStatusSummary summary)
    {
        ArgumentNullException.ThrowIfNull(summary);

        Text = "Endpoint Security Agent";
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MinimizeBox = false;
        MaximizeBox = false;
        ClientSize = new Size(460, 260);
        Padding = new Padding(12);

        _headline = new Label
        {
            Dock = DockStyle.Top,
            Height = 28,
            Font = new Font(Font, FontStyle.Bold),
            Text = summary.Headline,
        };

        _details = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = SystemColors.Window,
        };

        var close = new Button
        {
            Dock = DockStyle.Bottom,
            Height = 28,
            Text = "Close",
        };
        close.Click += (_, _) => Close();

        Controls.Add(_details);
        Controls.Add(_headline);
        Controls.Add(close);

        Apply(summary);
    }

    /// <summary>Replaces the contents with a newer status.</summary>
    public void Apply(AgentStatusSummary summary)
    {
        ArgumentNullException.ThrowIfNull(summary);

        _headline.Text = summary.Headline;
        _details.Text = string.Join(Environment.NewLine, summary.Details);
    }
}
