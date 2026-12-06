namespace Cyberfort.Agent.Core.Ipc;

/// <summary>
/// Local control channel between the CYBERFORT service (SYSTEM) and the tray app (the signed-in user):
/// one JSON request line, one JSON response line, then the connection closes. Requests carry "cmd":
/// status | activate {key} | scan {type: quick|full}. Nothing on it can weaken protection.
/// </summary>
public static class AgentPipe
{
    public const string Name = "CyberfortAgent.v1";
    public const int MaxRequestBytes = 4096;
}
