using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace FlashClip;

internal sealed class Wire(Stream stream)
{
    internal const int TcpPort = 45881;
    internal const int DiscoveryPort = 45882;
    internal const int MaxFiles = 128;
    internal const int MaxChunk = 64 * 1024;
    internal static readonly byte[] Hello = "FCL1"u8.ToArray();
    internal static readonly byte[] Query = "FCLQ1"u8.ToArray();
    internal static readonly byte[] Answer = "FCLR1"u8.ToArray();
    internal static readonly UTF8Encoding Utf8 = new(false, true);
    private readonly byte[] number = new byte[8];

    public async ValueTask<byte> Byte(CancellationToken ct)
    {
        await stream.ReadExactlyAsync(number.AsMemory(0, 1), ct);
        return number[0];
    }

    public async ValueTask<ushort> UInt16(CancellationToken ct)
    {
        await stream.ReadExactlyAsync(number.AsMemory(0, 2), ct);
        return BinaryPrimitives.ReadUInt16BigEndian(number);
    }

    public async ValueTask<int> Int32(CancellationToken ct)
    {
        await stream.ReadExactlyAsync(number.AsMemory(0, 4), ct);
        return BinaryPrimitives.ReadInt32BigEndian(number);
    }

    public async ValueTask<long> Int64(CancellationToken ct)
    {
        await stream.ReadExactlyAsync(number.AsMemory(), ct);
        return BinaryPrimitives.ReadInt64BigEndian(number);
    }

    public async ValueTask<byte[]> Bytes(int count, CancellationToken ct)
    {
        var bytes = new byte[count];
        await stream.ReadExactlyAsync(bytes.AsMemory(), ct);
        return bytes;
    }

    public async ValueTask<string> String(int maxBytes, CancellationToken ct)
    {
        var count = await UInt16(ct);
        if (count > maxBytes) throw new InvalidDataException("Metadata is too long.");
        return Utf8.GetString(await Bytes(count, ct));
    }

    public ValueTask Read(Memory<byte> destination, CancellationToken ct) =>
        stream.ReadExactlyAsync(destination, ct);

    public ValueTask Write(byte[] bytes, CancellationToken ct) =>
        stream.WriteAsync(bytes.AsMemory(), ct);

    public ValueTask Reply(bool success, string message, CancellationToken ct)
    {
        var text = Utf8.GetBytes(message);
        var response = new byte[3 + text.Length];
        response[0] = success ? (byte)0 : (byte)1;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(1), checked((ushort)text.Length));
        text.CopyTo(response, 3);
        return Write(response, ct);
    }

    public static byte[] Proof(byte[] secret, bool server, byte[] clientNonce, byte[] serverNonce, byte[] fingerprint)
    {
        byte[] data = [.. Hello, server ? (byte)1 : (byte)2, .. clientNonce, .. serverNonce, .. fingerprint];
        return HMACSHA256.HashData(secret, data);
    }

    public static string FileName(string name)
    {
        if (name.Length == 0 || name.Length > 160 || name != name.Trim() || name.EndsWith('.') ||
            name.Any(c => c < ' ' || "<>:\"/\\|?*".Contains(c)) || name is "." or "..")
            throw new InvalidDataException("A file name is invalid.");
        var stem = name.Split('.')[0].TrimEnd().ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
            stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && "123456789¹²³".Contains(stem[3]))
            throw new InvalidDataException("A file name is reserved by Windows.");
        return name;
    }
}

