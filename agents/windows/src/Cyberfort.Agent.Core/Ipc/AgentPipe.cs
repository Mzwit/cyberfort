namespace Cyberfort.Agent.Core.Ipc;

/// <summary>
/// Local control channel between the CYBERFORT service (SYSTEM) and the app (the signed-in user): one JSON
/// request line, one JSON response line, then the connection closes. Requests carry "cmd". Any signed-in
/// user may read status and history, start scans, check for updates, delete quarantined items and activate
/// a licence. Anything that lowers protection (restoring a quarantined file, turning off real-time
/// protection or scheduled scans, adding exclusions) needs an elevated administrator client (UAC).
/// </summary>
public static class AgentPipe
{
    public const string Name = "CyberfortAgent.v1";
    public const int MaxRequestBytes = 16384;
}
