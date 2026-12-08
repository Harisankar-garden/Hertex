namespace EndpointAgent.Core.Connection;

/// <summary>Connection state of the persistent policy stream.</summary>
public enum PolicyStreamState
{
    /// <summary>No stream is active.</summary>
    Disconnected,
    /// <summary>A connection attempt is in progress.</summary>
    Connecting,
    /// <summary>The stream is active and receiving bundles.</summary>
    Connected,
    /// <summary>The stream was lost; a jittered reconnect is scheduled.</summary>
    Reconnecting,
}
