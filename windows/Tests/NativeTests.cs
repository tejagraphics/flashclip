using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace FlashClip.Tests;

internal static class NativeTests
{
    public static async Task Run(string root, Control owner, bool isolated)
    {
        var executable = Environment.GetEnvironmentVariable("FLASHCLIP_NATIVE_EXE")
            ?? throw new InvalidOperationException("Set FLASHCLIP_NATIVE_EXE to the absolute path of the native receiver.");
        Check(isolated, "test must run on a private Windows window station");
        Clipboard.Clear();
        var fresh = Directory.CreateDirectory(Path.Combine(root, "n-" + Guid.NewGuid().ToString("N")[..8])).FullName;
        using var receiver = Start(executable, fresh, "run");
        try
        {
            var (port, discovery) = await Ports(receiver, fresh);
            var baseline = Memory(receiver);
            var pair = await Command(executable, fresh, "legacy-pair");
            var invite = Regex.Match(pair, @"(?m)^[a-zA-Z0-9_-]{27}\r?$").Value.Trim();
            Check(invite.Length == 27, "one-time code generated");
            var selector = Convert.FromBase64String(invite.Replace('-', '+').Replace('_', '/') + "=")[..4];
            await Discover(port, discovery, selector);
            TokenPin pairing = new();
            await using (var client = await TestClient.Open(port, cert =>
            {
                pairing.Pin = SHA256.HashData(cert.GetRawCertData());
                return pairing.Pin.AsSpan(0, 4).SequenceEqual(selector);
            }))
            {
                pairing.Token = await client.Pair(invite);
            }
            await using (var stranger = await TestClient.Open(port, pairing.Matches))
                Check(!await stranger.Authenticate(RandomNumberGenerator.GetBytes(32)), "unauthorized token rejected");
            await using (var client = await TestClient.Open(port, pairing.Matches))
            {
                Check(await client.Authenticate(pairing.Token), "authenticated persistent native TLS");
                var text = Encoding.UTF8.GetBytes("A file, café 😀");
                Check(await client.Send(new Input("Café.txt", "text/plain", text)), "single file transfer");
                var first = Files(owner);
                Check(first.Count == 1 && File.ReadAllBytes(first[0]).SequenceEqual(text), "real CF_HDROP file bytes");
                Check(File.ReadAllText(first[0] + ":Zone.Identifier").Contains("ZoneId=3"), "Windows attachment mark");
                var paste = Directory.CreateDirectory(Path.Combine(fresh, "Paste")).FullName;
                ShellPaste.Copy(paste);
                Check(File.ReadAllBytes(Path.Combine(paste, "Café.txt")).SequenceEqual(text), "Windows Shell paste");

                var png = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLbtAAAAABJRU5ErkJggg==");
                Check(await client.Send(new Input("Screen.png", "image/png", png)), "screenshot share");
                Check(ClipboardBridge.IsClipboardFormatAvailable(RegisterClipboardFormat("PNG")), "PNG clipboard format");
                Check(File.ReadAllBytes(Files(owner)[0]).SequenceEqual(png), "PNG file bytes");

                var data = RandomNumberGenerator.GetBytes(200_003);
                Check(await client.Send(new Input("report.pdf", "application/pdf", data, true),
                    new Input("Report.pdf", "application/pdf", text), new Input("Empty.bin", "application/octet-stream", [])),
                    "streamed and multiple files");
                var files = Files(owner);
                Check(files.Count == 3 && File.ReadAllBytes(files[0]).SequenceEqual(data) &&
                   Path.GetFileName(files[1]) == "Report (2).pdf" && new FileInfo(files[2]).Length == 0,
                   "streamed data, unique filenames and empty file");

                var samples = new double[30];
                for (var index = 0; index < samples.Length; ++index)
                {
                    var start = Stopwatch.GetTimestamp();
                    Check(await client.Send(new Input("rapid.bin", "application/octet-stream", text)), "repeated file shares");
                    samples[index] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                }
                Array.Sort(samples);
                Console.WriteLine($"30 rapid shares, Windows loopback p50 {samples[14]:F2} ms, p95 {samples[28]:F2} ms.");

                await Task.Delay(1200);
                receiver.Refresh();
                var cpu = receiver.TotalProcessorTime;
                for (var heartbeat = 0; heartbeat < 2; heartbeat++)
                {
                    await Task.Delay(5000);
                    await client.Ping();
                }
                receiver.Refresh();
                Console.WriteLine("Idle before pairing: " + baseline);
                Console.WriteLine("Idle connected after transfers: " + Memory(receiver));
                Console.WriteLine($"Idle process CPU over 10 seconds with two pings: {(receiver.TotalProcessorTime - cpu).TotalMilliseconds:F1} ms.");
                await Command(executable, fresh, "pause");
                Check(!await client.Send(new Input("paused.bin", "application/octet-stream", text)), "pause rejects");
                await Command(executable, fresh, "resume");
                await Command(executable, fresh, "limit", "1");
                Check(!await client.Send(new Input("large.bin", "application/octet-stream", new byte[1048577])), "file limit rejects");
            }

            await using (var reconnected = await TestClient.Open(port, pairing.Matches))
            {
                Check(await reconnected.Authenticate(pairing.Token), "reconnect authenticates");
                Check(!await reconnected.Send(new Input(@"..\escape.bin", "application/octet-stream", [1])),
                    "invalid file path rejected");
            }
            await Command(executable, fresh, "revoke");
            await using (var revoked = await TestClient.Open(port, pairing.Matches))
                Check(!await revoked.Authenticate(pairing.Token), "revocation takes effect");
        }
        finally
        {
            Clipboard.Clear();
            await Stop(receiver, executable, fresh);
        }
        Console.WriteLine("PASS native discovery, pairing, TLS, file stream, Explorer paste, PNG, no text format, rapid transfer, pause, limit, reconnect and revoke.");
        await WordPairing(executable, root);
        await Migration(executable, root);
    }

    private static async Task WordPairing(string executable, string root)
    {
        var path = Directory.CreateDirectory(Path.Combine(root, "words-" + Guid.NewGuid().ToString("N")[..8])).FullName;
        using var receiver = Start(executable, path, "run");
        try
        {
            var (port, discovery) = await Ports(receiver, path);
            await using (var unsolicited = await TestClient.Open(port, _ => true))
                Check(!await unsolicited.TryBeginWordPairing(), "pairing is closed by default");
            using var setup = Start(executable, path, "setup");
            IntPtr window = IntPtr.Zero;
            await WaitFor(() =>
            {
                window = FindWindow("FlashClipSetup", "FlashClip Setup");
                return window != IntPtr.Zero && GetDlgItem(window, 6) != IntPtr.Zero;
            }, "Windows setup window is ready");
            Check(Text(window, 9) == "No phone paired", "setup displays pairing status");
            Click(window, 6);
            await WaitFor(() => Text(window, 10).Contains("Transfers paused"), "pause transfers in setup");
            Click(window, 6);
            await WaitFor(() => Text(window, 10).Contains("Transfers enabled"), "resume transfers in setup");
            Click(window, 1);
            await WaitFor(() => Text(window, 11).Contains("Find Windows"), "generate words in setup");
            Click(window, 4);
            await WaitFor(() => Text(window, 11).Contains("cancelled"), "cancel pairing in setup");
            await using (var cancelled = await TestClient.Open(port, _ => true))
                Check(!await cancelled.TryBeginWordPairing(), "cancellation closes the invitation");
            Click(window, 1);
            await WaitFor(() => Text(window, 11).Contains("Find Windows"), "reopen pairing in setup");
            using var udp = new UdpClient();
            var nonce = RandomNumberGenerator.GetBytes(16);
            byte[] request = [.. "FCLQ2"u8, .. nonce];
            await udp.SendAsync(request, new IPEndPoint(IPAddress.Loopback, discovery));
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var response = (await udp.ReceiveAsync(timeout.Token)).Buffer;
            Check(response[..5].SequenceEqual("FCLR2"u8.ToArray()) && response[5..21].SequenceEqual(nonce) &&
                BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(21, 2)) == port, "word-pairing discovery");
            TokenPin pairing = new();
            await using (var phone = await TestClient.Open(port, cert =>
            {
                pairing.Pin = SHA256.HashData(cert.GetRawCertData());
                return true;
            }))
            {
                pairing.Token = await phone.PairWords(async expected =>
                {
                    await WaitFor(() => Text(window, 8).Length > 0, "Windows displays three words");
                    var displayed = Text(window, 8).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    Check(displayed.SequenceEqual(expected), "both peers derive the same ordered phrase");
                    await using var intruder = await TestClient.Open(port, pairing.Matches);
                    Check(!await intruder.TryBeginWordPairing(), "one attempt per Windows pairing window");
                }, async () =>
                {
                    await WaitFor(() => IsWindowEnabled(GetDlgItem(window, 2)), "Windows requests explicit approval");
                    Click(window, 2);
                });
            }
            await WaitFor(() => Text(window, 9).Contains("Word pairing test"), "Windows shows the paired phone");
            await using var saved = await TestClient.Open(port, pairing.Matches);
            Check(await saved.Authenticate(pairing.Token), "word-paired phone reconnects via the saved token");
            Click(window, 3);
            IntPtr confirm = IntPtr.Zero;
            await WaitFor(() =>
            {
                confirm = FindWindow("#32770", "FlashClip");
                return confirm != IntPtr.Zero && GetDlgItem(confirm, 6) != IntPtr.Zero;
            }, "setup asks before removing the phone");
            Click(confirm, 6);
            await WaitFor(() => Text(window, 9) == "No phone paired", "phone is removed in setup");
            await using (var revoked = await TestClient.Open(port, pairing.Matches))
                Check(!await revoked.Authenticate(pairing.Token), "removing the phone invalidates its token");
            Check(PostMessage(window, 0x10, IntPtr.Zero, IntPtr.Zero), "close setup");
            await setup.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Check(!receiver.HasExited, "closing setup leaves receiver running");
            Console.WriteLine("PASS Windows setup controls, pairing, cancellation, approval, removal, pause and resume, and background operation.");
            using var controls = Start(executable, path, "setup");
            try
            {
                await WaitFor(() =>
                {
                    window = FindWindow("FlashClipSetup", "FlashClip Setup");
                    return window != IntPtr.Zero && Text(window, 10).Contains("Receiver running");
                }, "receiver status when reopening setup");
                Click(window, 5);
                await WaitFor(() => Text(window, 11).Contains("Stop requested"), "setup sends the stop request");
                await receiver.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(8));
                await WaitFor(() => Text(window, 10).Contains("Receiver stopped"), "stop receiver from setup");
                Click(window, 5);
                await WaitFor(() => Text(window, 10).Contains("Receiver running"), "start receiver from setup");
                Click(window, 5);
                await WaitFor(() => Text(window, 10).Contains("Receiver stopped"), "stop restarted receiver");
                Console.WriteLine("PASS start and stop receiver from Windows Setup.");
            }
            finally
            {
                if (!controls.HasExited)
                {
                    PostMessage(window, 0x10, IntPtr.Zero, IntPtr.Zero);
                    await controls.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                }
                await Command(executable, path, "stop");
            }
        }
        finally { await Stop(receiver, executable, path); }
    }

    private static async Task WaitFor(Func<bool> condition, string check)
    {
        for (var attempt = 0; attempt < 60; ++attempt)
        {
            if (condition()) return;
            await Task.Delay(75);
        }
        Check(false, check);
    }

    private static void Click(IntPtr window, int id)
    {
        var item = GetDlgItem(window, id);
        Check(item != IntPtr.Zero && IsWindowEnabled(item) &&
            PostMessage(window, 0x111, new IntPtr(id), item), $"click setup button {id}");
    }

    private static string Text(IntPtr window, int id)
    {
        var buffer = new StringBuilder(1024);
        SendMessage(GetDlgItem(window, id), 0x0d, new IntPtr(buffer.Capacity), buffer);
        return buffer.ToString();
    }

    private static async Task Migration(string executable, string root)
    {
        var path = Directory.CreateDirectory(Path.Combine(root, "v1-" + Guid.NewGuid().ToString("N")[..8])).FullName;
        using var legacy = new State(path);
        _ = legacy.Invite();
        var peer = legacy.Pair(legacy.GetInvitation()!, "Original phone")!;
        legacy.Configure(true, 32);
        using var receiver = Start(executable, path, "run");
        try
        {
            var (port, discovery) = await Ports(receiver, path);
            await Discover(port, discovery, legacy.Fingerprint[..4]);
            await using var client = await TestClient.Open(port, cert =>
                SHA256.HashData(cert.GetRawCertData()).SequenceEqual(legacy.Fingerprint));
            Check(await client.Authenticate(peer.Token), "v1 certificate and phone token survive native upgrade");
            var status = await Command(executable, path, "status");
            Check(status.Contains("32 MiB"), "v1 size setting preserved");
            Console.WriteLine("PASS upgrade retains the v1 certificate pin, phone token and configured file limit.");
        }
        finally { await Stop(receiver, executable, path); }
    }

    private static List<string> Files(Control owner)
    {
        Check(ClipboardBridge.OpenClipboard(owner.Handle), "open native clipboard");
        try
        {
            Check(ClipboardBridge.TryReadOpenFiles(out var paths) && paths.Count > 0, "file clipboard format");
            Check(!ClipboardBridge.IsClipboardFormatAvailable(ClipboardBridge.UnicodeText), "clipboard contains no text format");
            return paths;
        }
        finally { ClipboardBridge.CloseClipboard(); }
    }

    private static async Task Discover(int port, int discovery, byte[] selector)
    {
        using var udp = new UdpClient();
        var nonce = RandomNumberGenerator.GetBytes(16);
        byte[] query = [.. Wire.Query, .. nonce, .. selector];
        await udp.SendAsync(query, new IPEndPoint(IPAddress.Loopback, discovery));
        using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var answer = (await udp.ReceiveAsync(cancel.Token)).Buffer;
        Check(answer[..5].SequenceEqual(Wire.Answer) && answer[5..21].SequenceEqual(nonce) &&
            BinaryPrimitives.ReadUInt16BigEndian(answer.AsSpan(21, 2)) == port, "native UDP discovery");
    }

    private static Process Start(string executable, string root, params string[] args)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardInput = true, CreateNoWindow = true
        };
        foreach (var argument in new[] { "--test", root }.Concat(args)) start.ArgumentList.Add(argument);
        return Process.Start(start)!;
    }

    private static async Task<string> Command(string executable, string root, params string[] args)
    {
        using var process = Start(executable, root, args);
        var result = await process.StandardOutput.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(12));
        await process.WaitForExitAsync();
        Check(process.ExitCode == 0, string.Join(' ', args) + ": " + result);
        return result;
    }

    private static async Task<(int Tcp, int Discovery)> Ports(Process receiver, string root)
    {
        for (var index = 0; index < 75; index++)
        {
            if (receiver.HasExited) throw new InvalidOperationException(await receiver.StandardOutput.ReadToEndAsync());
            var portFile = Path.Combine(root, "ports.txt");
            if (File.Exists(portFile))
            {
                var lines = File.ReadAllLines(portFile);
                if (lines.Length == 2) return (int.Parse(lines[0]), int.Parse(lines[1]));
            }
            await Task.Delay(100);
        }
        throw new TimeoutException("Native receiver did not open its test ports.");
    }

    private static async Task Stop(Process receiver, string executable, string root)
    {
        if (receiver.HasExited) return;
        await Command(executable, root, "stop");
        try { await receiver.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(6)); }
        catch (TimeoutException) { receiver.Kill(); throw; }
    }

    private static string Memory(Process process)
    {
        process.Refresh();
        var size = (uint)Marshal.SizeOf<MemoryCounters>();
        var memory = new MemoryCounters { Size = size };
        var hasPrivateSet = K32GetProcessMemoryInfo(process.Handle, ref memory, size);
        return $"{process.WorkingSet64 / 1048576d:F2} MiB total working set, " +
            (hasPrivateSet ? $"{(ulong)memory.PrivateWorkingSet / 1048576d:F2} MiB private working set, " : "") +
            $"{process.PrivateMemorySize64 / 1048576d:F2} MiB private committed.";
    }

    private static void Check(bool result, string reason) => Program.Check(result, reason);

    private sealed class TokenPin
    {
        public byte[] Pin = [];
        public byte[] Token = [];
        public bool Matches(X509Certificate certificate) => SHA256.HashData(certificate.GetRawCertData()).SequenceEqual(Pin);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryCounters
    {
        public uint Size, Faults;
        public nuint PeakWorkingSet, WorkingSet, PeakPagedPool, PagedPool, PeakNonpagedPool, NonpagedPool,
            Pagefile, PeakPagefile, PrivateUsage, PrivateWorkingSet;
        public ulong SharedCommit;
    }

    [DllImport("kernel32.dll")]
    private static extern bool K32GetProcessMemoryInfo(IntPtr process, ref MemoryCounters counters, uint size);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterClipboardFormat(string name);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindow(string className, string title);
    [DllImport("user32.dll")]
    private static extern IntPtr GetDlgItem(IntPtr window, int id);
    [DllImport("user32.dll")]
    private static extern bool IsWindowEnabled(IntPtr window);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool PostMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr wparam, StringBuilder text);
}
