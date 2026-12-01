using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;

namespace FlashClip;

internal sealed record StagedFile(string Path, string Mime, long Length);
internal sealed record TransferReport(int Files, double ReceiverMs, int? ShareMs);

internal sealed class Receiver : IAsyncDisposable
{
    private readonly State state;
    private readonly Func<IReadOnlyList<StagedFile>, Func<bool>, Task> publish;
    private readonly bool loopbackOnly;
    private readonly CancellationTokenSource stop = new();
    private readonly TcpListener tcp;
    private readonly UdpClient udp;
    private readonly Task listener;
    private readonly Task discovery;
    private readonly SemaphoreSlim slots = new(8);
    private readonly HashSet<Task> sessions = [];
    private TcpClient? active;
    public bool Connected => Volatile.Read(ref active) is not null;
    public int Port => ((IPEndPoint)tcp.LocalEndpoint).Port;
    public int DiscoveryPort => ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
    public event Action? ConnectionChanged;
    public event Action<TransferReport>? Transferred;

    public Receiver(State state, Func<IReadOnlyList<StagedFile>, Func<bool>, Task> publish,
        bool loopbackOnly = false)
    {
        this.state = state;
        this.publish = publish;
        this.loopbackOnly = loopbackOnly;
        var address = loopbackOnly ? IPAddress.Loopback : IPAddress.Any;
        tcp = new TcpListener(address, loopbackOnly ? 0 : Wire.TcpPort) { ExclusiveAddressUse = true };
        udp = new UdpClient(AddressFamily.InterNetwork);
        try
        {
            tcp.Start(16);
            udp.Client.ExclusiveAddressUse = true;
            udp.Client.Bind(new IPEndPoint(address, loopbackOnly ? 0 : Wire.DiscoveryPort));
        }
        catch
        {
            udp.Dispose();
            tcp.Stop();
            throw;
        }
        listener = Task.Run(Listen);
        discovery = Task.Run(Discover);
    }

    private bool IsLocal(IPAddress remote, IPAddress? local = null)
    {
        if (loopbackOnly) return IPAddress.IsLoopback(remote);
        if (remote.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(remote)) return false;
        var bytes = remote.GetAddressBytes();
        if (bytes[0] == 0 || bytes[0] >= 224) return false;
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up &&
                adapter.NetworkInterfaceType is NetworkInterfaceType.Wireless80211 or NetworkInterfaceType.Ethernet
                    or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.FastEthernetFx
                    or NetworkInterfaceType.FastEthernetT)
            .SelectMany(adapter => adapter.GetIPProperties().UnicastAddresses)
            .Any(ip => ip.Address.AddressFamily == AddressFamily.InterNetwork &&
                (local is null || ip.Address.Equals(local)) &&
                ip.PrefixLength > 0 && ip.Address.IsInSameSubnet(remote, ip.PrefixLength));
    }

    private async Task Discover()
    {
        // The random request nonce prevents stale datagrams from being treated as current.
        var name = Wire.Utf8.GetBytes(Environment.MachineName[..Math.Min(Environment.MachineName.Length, 63)]);
        while (!stop.IsCancellationRequested)
        {
            try
            {
                var packet = await udp.ReceiveAsync(stop.Token);
                var data = packet.Buffer;
                if (data.Length != 25 || !data.AsSpan(0, 5).SequenceEqual(Wire.Query) ||
                    !data.AsSpan(21, 4).SequenceEqual(state.Fingerprint.AsSpan(0, 4)) ||
                    !IsLocal(packet.RemoteEndPoint.Address)) continue;
                byte[] reply = [.. Wire.Answer, .. data[5..21], 0, 0, .. name];
                BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(21, 2), checked((ushort)Port));
                await udp.SendAsync(reply.AsMemory(), packet.RemoteEndPoint, stop.Token);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
            catch (ObjectDisposedException) when (stop.IsCancellationRequested) { break; }
            catch (SocketException) { }
            catch (NetworkInformationException) { }
        }
    }

    private async Task Listen()
    {
        while (!stop.IsCancellationRequested)
        {
            TcpClient? client = null;
            try
            {
                client = await tcp.AcceptTcpClientAsync(stop.Token);
                var remote = ((IPEndPoint)client.Client.RemoteEndPoint!).Address;
                var local = ((IPEndPoint)client.Client.LocalEndPoint!).Address;
                if (!IsLocal(remote, local) || !slots.Wait(0)) continue;
                var session = RunSession(client);
                client = null;
                lock (sessions) sessions.Add(session);
                _ = session.ContinueWith(completed =>
                {
                    lock (sessions) sessions.Remove(completed);
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
            catch (ObjectDisposedException) when (stop.IsCancellationRequested) { break; }
            catch (SocketException) when (stop.IsCancellationRequested) { break; }
            catch (SocketException) { await Task.Delay(250); }
            catch (NetworkInformationException) { }
            finally { client?.Dispose(); }
        }
    }

    private async Task RunSession(TcpClient client)
    {
        try
        {
            client.NoDelay = true;
            client.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            using var tls = new SslStream(client.GetStream());
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(7));
            var ct = deadline.Token;
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = state.Certificate,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                AllowRenegotiation = false
            }, ct);
            var wire = new Wire(tls);
            if (!(await wire.Bytes(4, ct)).AsSpan().SequenceEqual(Wire.Hello)) return;
            var mode = await wire.Byte(ct);
            if (mode == 1)
            {
                await Pair(wire, ct);
                return;
            }
            if (mode != 2) return;
            var peer = state.Current.Peer;
            var token = await wire.Bytes(32, ct);
            if (peer is null || !CryptographicOperations.FixedTimeEquals(peer.Token, token))
            {
                await wire.Reply(false, "Pairing was revoked or is invalid. Pair again.", ct);
                return;
            }

            var previous = Interlocked.Exchange(ref active, client);
            previous?.Dispose();
            ConnectionChanged?.Invoke();
            bool IsCurrent() => ReferenceEquals(Volatile.Read(ref active), client) &&
                ReferenceEquals(state.Current.Peer, peer) && !stop.IsCancellationRequested;
            await wire.Reply(true, Environment.MachineName, ct);
            TransferReport? last = null;

            while (IsCurrent())
            {
                deadline.CancelAfter(TimeSpan.FromSeconds(75));
                var command = await wire.Byte(ct);
                deadline.CancelAfter(TimeSpan.FromSeconds(30));
                switch (command)
                {
                    case 1:
                        await wire.Reply(true, "", ct);
                        break;
                    case 2:
                        last = await Receive(wire, deadline, IsCurrent);
                        break;
                    case 3:
                        var shareMs = await wire.Int32(ct);
                        if (last is not null && shareMs is >= 0 and <= 3_600_000)
                            Transferred?.Invoke(last with { ShareMs = shareMs });
                        last = null;
                        break;
                    default:
                        return;
                }
            }
        }
        catch (Exception error) when (error is IOException or SocketException or AuthenticationException
            or OperationCanceledException or ObjectDisposedException or ArgumentException or UnauthorizedAccessException
            or InvalidDataException or CryptographicException)
        {
            Debug.WriteLine(error.Message);
        }
        finally
        {
            client.Dispose();
            if (ReferenceEquals(Interlocked.CompareExchange(ref active, null, client), client))
                ConnectionChanged?.Invoke();
            slots.Release();
        }
    }

    private async Task Pair(Wire wire, CancellationToken ct)
    {
        var invitation = state.GetInvitation();
        if (invitation is null)
        {
            await wire.Reply(false, "Open Pair phone on Windows first.", ct);
            return;
        }
        var clientNonce = await wire.Bytes(16, ct);
        var serverNonce = RandomNumberGenerator.GetBytes(16);
        await wire.Reply(true, "", ct);
        await wire.Write([.. serverNonce, .. Wire.Proof(invitation.Secret, true, clientNonce, serverNonce, state.Fingerprint)], ct);
        var proof = await wire.Bytes(32, ct);
        var valid = CryptographicOperations.FixedTimeEquals(proof,
            Wire.Proof(invitation.Secret, false, clientNonce, serverNonce, state.Fingerprint));
        if (!valid)
        {
            await wire.Reply(false, "Pairing code did not match.", ct);
            return;
        }
        var name = (await wire.String(128, ct)).Trim();
        if (name.Length == 0 || name.Any(char.IsControl))
            throw new InvalidDataException("Invalid device name.");
        var peer = state.Pair(invitation, name);
        await wire.Reply(peer is not null, peer is null ? "Pairing code expired or was already used." : Environment.MachineName, ct);
        if (peer is not null) await wire.Write(peer.Token, ct);
    }

    private sealed record Entry(string Name, string Mime, long Size);

    private async Task<TransferReport?> Receive(Wire wire, CancellationTokenSource timeout, Func<bool> current)
    {
        using var maximumDuration = new CancellationTokenSource(TimeSpan.FromHours(1));
        using var transferTimeout = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, maximumDuration.Token);
        var ct = transferTimeout.Token;
        var started = Stopwatch.GetTimestamp();
        var config = state.Current;
        var limit = (long)config.LimitMiB * 1024 * 1024;
        var accepted = false;
        var committed = false;
        string? folder = null;
        byte[]? buffer = null;

        try
        {
            var count = await wire.UInt16(ct);
            if (count is 0 or > Wire.MaxFiles) throw new InvalidDataException("Choose up to 128 files.");
            var entries = new List<Entry>(count);
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            long knownTotal = 0;
            for (var i = 0; i < count; i++)
            {
                var name = Wire.FileName(await wire.String(640, ct));
                var mime = await wire.String(128, ct);
                var size = await wire.Int64(ct);
                if (size < -1 || size > limit || size >= 0 && (knownTotal += size) > limit)
                    throw new InvalidDataException($"The batch exceeds the {config.LimitMiB} MiB limit.");
                var candidate = name;
                for (var suffix = 2; !names.Add(candidate); suffix++)
                    candidate = Path.GetFileNameWithoutExtension(name) + " (" + suffix + ")" + Path.GetExtension(name);
                entries.Add(new Entry(candidate, mime, size));
            }
            if (!config.Enabled || !current())
            {
                await wire.Reply(false, "Clipboard transfers are disabled or the phone was disconnected.", ct);
                return null;
            }

            var stagingFolder = Path.Combine(state.Staging, Guid.NewGuid().ToString("N"));
            folder = Directory.CreateDirectory(stagingFolder).FullName;
            await wire.Reply(true, "", ct);
            accepted = true;
            var files = new List<StagedFile>(count);
            buffer = ArrayPool<byte>.Shared.Rent(Wire.MaxChunk);
            long total = 0;
            foreach (var entry in entries)
            {
                var destination = Path.Combine(folder, entry.Name);
                long size = 0;
                await using (var file = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                    Wire.MaxChunk, FileOptions.Asynchronous | FileOptions.SequentialScan))
                {
                    while (entry.Size < 0 || size < entry.Size)
                    {
                        timeout.CancelAfter(TimeSpan.FromSeconds(30));
                        var length = entry.Size < 0
                            ? await wire.Int32(ct)
                            : (int)Math.Min(Wire.MaxChunk, entry.Size - size);
                        if (length == 0 && entry.Size < 0) break;
                        if (length < 0 || length > Wire.MaxChunk || (total += length) > limit)
                            throw new InvalidDataException($"The batch exceeds the {config.LimitMiB} MiB limit or has an invalid chunk.");
                        await wire.Read(buffer.AsMemory(0, length), ct);
                        await file.WriteAsync(buffer.AsMemory(0, length), ct);
                        size += length;
                    }
                }
                // Mark all received data as originating outside this computer for Windows attachment warnings.
                await File.WriteAllTextAsync(destination + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n", ct);
                files.Add(new StagedFile(destination, entry.Mime, size));
            }
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            if (await wire.Byte(ct) != 0xa5) throw new InvalidDataException("The transfer did not finish correctly.");
            Directory.SetLastWriteTimeUtc(folder, DateTime.UtcNow);
            await publish(files, () => !ct.IsCancellationRequested && current() && state.Current.Enabled &&
                total <= (long)state.Current.LimitMiB * 1024 * 1024);
            committed = true;
            var report = new TransferReport(files.Count, Stopwatch.GetElapsedTime(started).TotalMilliseconds, null);
            Transferred?.Invoke(report);
            await wire.Reply(true, "", ct);
            return report;
        }
        catch (InvalidDataException error)
        {
            await wire.Reply(false, error.Message, ct);
            // A rejected manifest or payload may have unread bytes. Close to discard that frame.
            throw;
        }
        catch (Exception error) when ((error is IOException or UnauthorizedAccessException) && !committed)
        {
            Debug.WriteLine(error.Message);
            await wire.Reply(false, accepted
                ? "Windows could not save the files or open the clipboard."
                : "Windows could not create the staging folder.", ct);
            throw;
        }
        finally
        {
            if (buffer is not null) ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            if (!committed && folder is not null)
            {
                try { Directory.Delete(folder, recursive: true); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    public void Disconnect()
    {
        var client = Interlocked.Exchange(ref active, null);
        if (client is null) return;
        client.Dispose();
        ConnectionChanged?.Invoke();
    }

    public async ValueTask DisposeAsync()
    {
        await stop.CancelAsync();
        Disconnect();
        tcp.Stop();
        udp.Dispose();
        await Task.WhenAll(listener, discovery);
        Task[] pending;
        lock (sessions) pending = [.. sessions];
        await Task.WhenAll(pending);
        slots.Dispose();
        stop.Dispose();
    }
}

internal static class Subnet
{
    public static bool IsInSameSubnet(this IPAddress local, IPAddress remote, int prefix)
    {
        var mask = uint.MaxValue << (32 - prefix);
        return (BinaryPrimitives.ReadUInt32BigEndian(local.GetAddressBytes()) & mask) ==
            (BinaryPrimitives.ReadUInt32BigEndian(remote.GetAddressBytes()) & mask);
    }
}

