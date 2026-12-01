using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FlashClip.Tests;

internal sealed record Input(string Name, string Mime, byte[] Data, bool Streamed = false);

internal sealed class TestClient(TcpClient tcp, SslStream tls) : IAsyncDisposable
{
    private readonly Wire wire = new(tls);
    private static readonly CancellationToken Ct = CancellationToken.None;

    public static Task<TestClient> Open(Receiver receiver, State state) => Open(receiver.Port, cert =>
        SHA256.HashData(cert.GetRawCertData()).SequenceEqual(state.Fingerprint));

    public static async Task<TestClient> Open(int port, Func<X509Certificate, bool> validate)
    {
        var tcp = new TcpClient { NoDelay = true };
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        var tls = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
            cert is not null && validate(cert));
        try
        {
            await tls.AuthenticateAsClientAsync("FlashClip");
            return new TestClient(tcp, tls);
        }
        catch
        {
            await tls.DisposeAsync();
            tcp.Dispose();
            throw;
        }
    }

    public async Task<byte[]> Pair(string code)
    {
        var invite = Convert.FromBase64String(code.Replace('-', '+').Replace('_', '/') + "=");
        var challenge = RandomNumberGenerator.GetBytes(16);
        await wire.Write([.. Wire.Hello, 1, .. challenge], Ct);
        Program.Check(await Status(), "pairing opened");
        var nonce = await wire.Bytes(16, Ct);
        var server = await wire.Bytes(32, Ct);
        var pin = SHA256.HashData(tls.RemoteCertificate!.GetRawCertData());
        Program.Check(invite[..4].SequenceEqual(pin[..4]), "certificate selector");
        Program.Check(server.SequenceEqual(Wire.Proof(invite[4..], true, challenge, nonce, pin)), "mutual pairing proof");
        await wire.Write([.. Wire.Proof(invite[4..], false, challenge, nonce, pin), .. Text("Integration phone")], Ct);
        Program.Check(await Status(), "pairing accepted");
        return await wire.Bytes(32, Ct);
    }

    public async Task<bool> Authenticate(byte[] token)
    {
        await wire.Write([.. Wire.Hello, 2, .. token], Ct);
        return await Status();
    }

    public async Task<byte[]> PairWords(Func<string[], Task> verify, Func<Task> approve)
    {
        await wire.Write([.. Wire.Hello, 4], Ct);
        Program.Check(await Status(), "word-pairing session accepted");
        var pin = SHA256.HashData(tls.RemoteCertificate!.GetRawCertData());
        var commitment = await wire.Bytes(32, Ct);
        var phone = RandomNumberGenerator.GetBytes(32);
        byte[] Hash(string label, byte[] first, byte[]? second = null) =>
            SHA256.HashData([.. Wire.Utf8.GetBytes(label), .. pin, .. first, .. second ?? []]);
        await wire.Write(Hash("FlashClip/phone/v2", phone, commitment), Ct);
        var server = await wire.Bytes(32, Ct);
        Program.Check(commitment.SequenceEqual(Hash("FlashClip/server/v2", server)), "server commitment");
        await wire.Write(phone, Ct);
        Program.Check(await Status(), "word comparison started");
        var hash = Hash("FlashClip/words/v2", server, phone);
        var selected = new List<int>();
        while (selected.Count < 3)
        {
            foreach (var value in hash)
            {
                var index = value % 41;
                if (value < 246 && !selected.Contains(index)) selected.Add(index);
                if (selected.Count == 3) break;
            }
            hash = Hash("FlashClip/more-words/v2", hash);
        }
        string[] dictionary = [
            "original", "baby", "parent", "set", "zombies", "graySON", "SONitor", "SONny", "SONcrates",
            "SONeybun", "SONgus", "goku", "henSON", "SONglasses", "khan", "kinsperSON", "timmy", "clowns",
            "chum", "brainrot", "matey", "shon", "la", "woodrow", "jackSON", "boss", "tucker", "playsta",
            "sahur", "toliver", "biSON", "daughter", "harley", "steel", "SONch", "dySON", "SONopoly",
            "SONton", "SONflower", "SONtario", "one"
        ];
        await verify(selected.Select(index => dictionary[index]).ToArray());
        await wire.Write([1, .. Text("Word pairing test")], Ct);
        var status = Status();
        await Task.Delay(125);
        Program.Check(!status.IsCompleted, "the phone cannot finalize pairing without Windows approval");
        await approve();
        Program.Check(await status.WaitAsync(TimeSpan.FromSeconds(5)), "Windows approved word pairing");
        return await wire.Bytes(32, Ct);
    }

    public async Task<bool> TryBeginWordPairing()
    {
        await wire.Write([.. Wire.Hello, 4], Ct);
        return await Status();
    }

    public async Task Ping()
    {
        await wire.Write([1], Ct);
        Program.Check(await Status(), "persistent connection ping");
    }

    public async Task<bool> Send(params Input[] files)
    {
        using var header = new MemoryStream();
        header.WriteByte(2);
        header.Write(U16(files.Length));
        var length = new byte[8];
        foreach (var file in files)
        {
            header.Write(Text(file.Name));
            header.Write(Text(file.Mime));
            BinaryPrimitives.WriteInt64BigEndian(length, file.Streamed ? -1L : file.Data.LongLength);
            header.Write(length);
        }
        await wire.Write(header.ToArray(), Ct);
        if (!await Status()) return false;
        foreach (var file in files)
        {
            if (!file.Streamed) await wire.Write(file.Data, Ct);
            else
            {
                var offset = 0;
                while (offset < file.Data.Length)
                {
                    var size = Math.Min(file.Data.Length - offset, Wire.MaxChunk);
                    var chunk = new byte[size + 4];
                    BinaryPrimitives.WriteInt32BigEndian(chunk, size);
                    file.Data.AsSpan(offset, size).CopyTo(chunk.AsSpan(4));
                    await wire.Write(chunk, Ct);
                    offset += size;
                    // A receiver can reject a streaming batch before the file completes.
                }
                await wire.Write(new byte[4], Ct);
            }
        }
        await wire.Write([0xa5], Ct);
        return await Status();
    }

    public async Task Report(int ms)
    {
        var data = new byte[5];
        data[0] = 3;
        BinaryPrimitives.WriteInt32BigEndian(data.AsSpan(1), ms);
        await wire.Write(data, Ct);
    }

    private async Task<bool> Status()
    {
        var status = await wire.Byte(Ct);
        _ = await wire.String(1024, Ct);
        return status == 0;
    }

    private static byte[] Text(string value)
    {
        var contents = Wire.Utf8.GetBytes(value);
        return [.. U16(contents.Length), .. contents];
    }

    private static byte[] U16(int value)
    {
        var bytes = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, checked((ushort)value));
        return bytes;
    }

    public async ValueTask DisposeAsync()
    {
        await tls.DisposeAsync();
        tcp.Dispose();
    }
}

