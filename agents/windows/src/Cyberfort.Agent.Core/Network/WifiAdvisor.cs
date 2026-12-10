namespace Cyberfort.Agent.Core.Network;

public enum WifiRating { Unsafe, Weak, Good, Strong }

/// <summary>The Wi-Fi connection Windows reports for one wireless adapter.</summary>
public sealed record WifiConnection(string Ssid, string? Profile, bool SecurityEnabled, int AuthAlgorithm, int CipherAlgorithm, int SignalQuality);

public sealed record WifiAssessment(WifiRating Rating, string Security, string Advice);

/// <summary>
/// Rates the security of the Wi-Fi network the PC is connected to, from the authentication and cipher
/// that Windows negotiated (DOT11_AUTH_ALGORITHM and DOT11_CIPHER_ALGORITHM in wlantypes.h). It looks
/// only at how the link is encrypted; it does not scan the router or other devices on the network.
/// </summary>
public static class WifiAdvisor
{
    // DOT11_AUTH_ALGORITHM
    public const int AuthOpen = 1, AuthSharedKey = 2, AuthWpa = 3, AuthWpaPsk = 4, AuthWpaNone = 5, AuthRsna = 6, AuthRsnaPsk = 7,
        AuthWpa3Ent192 = 8, AuthWpa3Sae = 9, AuthOwe = 10, AuthWpa3Ent = 11;

    // DOT11_CIPHER_ALGORITHM
    public const int CipherNone = 0, CipherWep40 = 1, CipherTkip = 2, CipherCcmp = 4, CipherWep104 = 5, CipherGcmp = 8,
        CipherGcmp256 = 9, CipherCcmp256 = 10, CipherWep = 0x101;

    public static string AuthName(int auth) => auth switch
    {
        AuthOpen => "Open",
        AuthSharedKey => "WEP (shared key)",
        AuthWpa => "WPA-Enterprise",
        AuthWpaPsk => "WPA-Personal",
        AuthWpaNone => "WPA (ad hoc)",
        AuthRsna => "WPA2-Enterprise",
        AuthRsnaPsk => "WPA2-Personal",
        AuthWpa3Ent192 => "WPA3-Enterprise 192-bit",
        AuthWpa3Sae => "WPA3-Personal",
        AuthOwe => "Enhanced Open (OWE)",
        AuthWpa3Ent => "WPA3-Enterprise",
        _ => $"Unknown ({auth})",
    };

    public static string CipherName(int cipher) => cipher switch
    {
        CipherNone => "none",
        CipherWep40 or CipherWep104 or CipherWep => "WEP",
        CipherTkip => "TKIP",
        CipherCcmp => "AES-CCMP",
        CipherCcmp256 => "AES-CCMP-256",
        CipherGcmp => "AES-GCMP",
        CipherGcmp256 => "AES-GCMP-256",
        _ => $"unknown ({cipher})",
    };

    public static WifiAssessment Assess(WifiConnection c)
    {
        var security = c.SecurityEnabled || c.AuthAlgorithm == AuthOwe
            ? $"{AuthName(c.AuthAlgorithm)}, {CipherName(c.CipherAlgorithm)}"
            : "No encryption";
        var wep = c.CipherAlgorithm is CipherWep40 or CipherWep104 or CipherWep || c.AuthAlgorithm == AuthSharedKey;
        if (wep)
            return new(WifiRating.Unsafe, security,
                "This network uses WEP, which can be cracked in minutes. Anyone nearby can read and change your traffic. " +
                "Avoid signing in to anything here, and if it is your router, switch it to WPA2 or WPA3.");
        if (!c.SecurityEnabled && c.AuthAlgorithm != AuthOwe)
            return new(WifiRating.Unsafe, security,
                "This Wi-Fi is open: anyone nearby can see which sites you visit and read anything not protected by HTTPS. " +
                "Only use sites that show a padlock, avoid banking here, and keep this network set to Public.");
        if (c.AuthAlgorithm == AuthOwe)
            return new(WifiRating.Good, security,
                "Enhanced Open encrypts your connection, but anyone can join this network. Keep it set to Public so other devices can't reach your PC.");
        if (c.CipherAlgorithm == CipherTkip || c.AuthAlgorithm is AuthWpa or AuthWpaPsk or AuthWpaNone)
            return new(WifiRating.Weak, security,
                "This network uses the original WPA or TKIP encryption, which has known weaknesses. " +
                "If it is your router, switch it to WPA2 (AES) or WPA3.");
        if (c.AuthAlgorithm is AuthWpa3Sae or AuthWpa3Ent or AuthWpa3Ent192)
            return new(WifiRating.Strong, security, "This network uses WPA3, the strongest Wi-Fi security available.");
        if (c.AuthAlgorithm is AuthRsna or AuthRsnaPsk)
            return new(WifiRating.Good, security,
                c.AuthAlgorithm == AuthRsnaPsk
                    ? "WPA2 with AES is secure as long as the Wi-Fi password is long and not shared widely. WPA3 is stronger if your router supports it."
                    : "WPA2-Enterprise with AES: each user signs in separately. This is a secure setup.");
        return new(WifiRating.Weak, security, "Windows reported a security type CYBERFORT doesn't recognise, so it can't confirm this network is safe.");
    }
}
