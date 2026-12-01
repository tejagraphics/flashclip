using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace FlashClip;

internal sealed record Peer(string Name, byte[] Token);
internal sealed record Settings(bool Enabled = true, int LimitMiB = 64, Peer? Peer = null);
internal sealed record Invitation(byte[] Secret, DateTimeOffset Expires);

internal sealed class State : IDisposable
{
    private readonly object gate = new();
    private Settings settings;
    private Invitation? invitation;
    private readonly string settingsPath;
    public string Staging { get; }
    public X509Certificate2 Certificate { get; }
    public byte[] Fingerprint { get; }
    public Settings Current { get { lock (gate) return settings; } }
    public event Action? Changed;

    public State(string root)
    {
        Directory.CreateDirectory(root);
        Staging = Directory.CreateDirectory(Path.Combine(root, "Incoming")).FullName;
        settingsPath = Path.Combine(root, "settings.bin");
        settings = File.Exists(settingsPath)
            ? JsonSerializer.Deserialize<Settings>(ReadProtected(settingsPath)) ?? throw new InvalidDataException("Missing settings.")
            : new Settings();

        var identity = Path.Combine(root, "identity.bin");
        if (!File.Exists(identity))
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest("CN=FlashClip", key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
            using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
            WriteProtected(identity, cert.Export(X509ContentType.Pfx));
        }
        // Schannel requires an available private key when accepting TLS.
        Certificate = X509CertificateLoader.LoadPkcs12(ReadProtected(identity), null, X509KeyStorageFlags.UserKeySet);
        Fingerprint = SHA256.HashData(Certificate.RawData);
    }

    public string Invite()
    {
        lock (gate)
        {
            if (settings.Peer is not null) throw new InvalidOperationException("Revoke the paired phone before pairing another.");
            invitation = new Invitation(RandomNumberGenerator.GetBytes(16), DateTimeOffset.UtcNow.AddMinutes(5));
            return Convert.ToBase64String([.. Fingerprint[..4], .. invitation.Secret])
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }
    }

    public void CancelInvite() { lock (gate) invitation = null; }

    public Invitation? GetInvitation()
    {
        lock (gate) return invitation is { } value && value.Expires > DateTimeOffset.UtcNow ? value : null;
    }

    public Peer? Pair(Invitation expected, string name)
    {
        Peer peer;
        lock (gate)
        {
            if (!ReferenceEquals(invitation, expected) || expected.Expires <= DateTimeOffset.UtcNow || settings.Peer is not null)
                return null;
            peer = new Peer(name, RandomNumberGenerator.GetBytes(32));
            Save(settings with { Peer = peer });
            invitation = null;
        }
        Changed?.Invoke();
        return peer;
    }

    public void Configure(bool enabled, int limitMiB)
    {
        lock (gate) Save(settings with { Enabled = enabled, LimitMiB = Math.Clamp(limitMiB, 1, 2048) });
        Changed?.Invoke();
    }

    public void Revoke()
    {
        lock (gate)
        {
            Save(settings with { Peer = null });
            invitation = null;
        }
        Changed?.Invoke();
    }

    private void Save(Settings next)
    {
        WriteProtected(settingsPath, JsonSerializer.SerializeToUtf8Bytes(next));
        settings = next;
    }

    private static byte[] ReadProtected(string path) =>
        ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);

    private static void WriteProtected(string path, byte[] data)
    {
        var temporary = path + ".new";
        File.WriteAllBytes(temporary, ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser));
        File.Move(temporary, path, overwrite: true);
    }

    public void Dispose() => Certificate.Dispose();
}

