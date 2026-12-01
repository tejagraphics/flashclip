using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

namespace FlashClip.Tests;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args is [var childRoot, "--child", var logPath, var mode])
        {
            using var log = new StreamWriter(logPath) { AutoFlush = true };
            Console.SetOut(log);
            Console.SetError(log);
            return RunWindow([childRoot, mode], DesktopIsolation.IsPrivate());
        }
        if (args.Length is < 1 or > 2)
        {
            Console.Error.WriteLine("Provide a writable directory for test artifacts.");
            return 2;
        }

        using var isolated = DesktopIsolation.TryCreate();
        if (isolated is not null)
        {
            var result = isolated.RunChild(Path.GetFullPath(args[0]), args.Length == 2 ? args[1] : "");
            if (result.HasValue) return result.Value;
        }
        return RunWindow(args, false);
    }

    private static int RunWindow(string[] args, bool isolated)
    {
        Application.SetHighDpiMode(HighDpiMode.SystemAware);
        Application.EnableVisualStyles();
        using var owner = new Form { ShowInTaskbar = false, Opacity = 0 };
        _ = owner.Handle;
        var clipboard = new ClipboardBridge(owner);
        var useClipboard = false;
        if (ClipboardBridge.OpenClipboard(owner.Handle))
        {
            useClipboard = CountClipboardFormats() == 0 &&
                (isolated || (args.Length == 2 && args[1] == "--interactive-if-empty"));
            ClipboardBridge.CloseClipboard();
        }
        else Console.WriteLine("OpenClipboard error: " + Marshal.GetLastWin32Error());
        Console.WriteLine("Native Win32 clipboard available: " + useClipboard);
        var exitCode = 0;
        owner.Shown += async (_, _) =>
        {
            try
            {
                var root = Path.GetFullPath(args[0]);
                if (args.Length == 2 && args[1] == "--idle") await MeasureIdle(root);
                else if (args.Length == 2 && args[1] == "--native")
                    await NativeTests.Run(root, owner, isolated).WaitAsync(TimeSpan.FromSeconds(85));
                else if (args.Length == 2 && args[1] == "--android-fixture")
                    await WaitForAndroid(root, clipboard, useClipboard);
                else await Run(root, owner, clipboard, useClipboard, isolated).WaitAsync(TimeSpan.FromSeconds(80));
            }
            catch (Exception error)
            {
                exitCode = 1;
                Console.Error.WriteLine(error);
            }
            finally { owner.Close(); }
        };
        Application.Run(owner);
        return exitCode;
    }

    private static async Task Run(string root, Control owner, ClipboardBridge clipboard, bool native, bool isolated)
    {
        string testRoot = Path.Combine(root, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(testRoot);
        using var state = new State(testRoot);
        IReadOnlyList<StagedFile> current = [];
        TransferReport? last = null;
        int commits = 0;
        var clipboardSequence = GetClipboardSequenceNumber();
        async Task Publish(IReadOnlyList<StagedFile> files, Func<bool> allowed)
        {
            Check(allowed(), "receiver permits commit");
            if (native)
            {
                await clipboard.Publish(files, () => allowed() && (isolated || clipboardSequence == GetClipboardSequenceNumber()));
                clipboardSequence = GetClipboardSequenceNumber();
            }
            else _ = ClipboardBridge.Prepare(files);
            current = files;
            Interlocked.Increment(ref commits);
        }
        await using var receiver = new Receiver(state, Publish, loopbackOnly: true);
        receiver.Transferred += value => Volatile.Write(ref last, value);
        using (var udp = new UdpClient())
        {
            var nonce = RandomNumberGenerator.GetBytes(16);
            byte[] query = [.. Wire.Query, .. nonce, .. state.Fingerprint[..4]];
            await udp.SendAsync(query, new IPEndPoint(IPAddress.Loopback, receiver.DiscoveryPort));
            using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var answer = (await udp.ReceiveAsync(cancel.Token)).Buffer;
            Check(answer[..5].SequenceEqual(Wire.Answer) && answer[5..21].SequenceEqual(nonce), "UDP discovery");
            Check(BinaryPrimitives.ReadUInt16BigEndian(answer.AsSpan(21, 2)) == receiver.Port, "discovered TCP port");
        }

        byte[] token;
        await using (var pairing = await TestClient.Open(receiver, state))
            token = await pairing.Pair(state.Invite());
        await using (var stranger = await TestClient.Open(receiver, state))
            Check(!await stranger.Authenticate(RandomNumberGenerator.GetBytes(32)), "unauthorized token rejected");
        Check(commits == 0, "unauthorized client did not change clipboard");
        Console.WriteLine("PASS discovery, certificate-bound pairing, unauthorized token rejection");

        var text = Encoding.UTF8.GetBytes("FlashClip café 😀");
        var screenshot = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLbtAAAAABJRU5ErkJggg==");
        await using (var client = await TestClient.Open(receiver, state))
        {
            Check(await client.Authenticate(token), "authenticated persistent session");
            Check(await client.Send(new Input("Café.txt", "text/plain", text)), "single text file");
            Check(File.ReadAllBytes(current[0].Path).SequenceEqual(text), "single-file bytes");
            Check(File.ReadAllText(current[0].Path + ":Zone.Identifier").Contains("ZoneId=3"), "received file marked with attachment zone");
            var formats = ClipboardBridge.Prepare(current);
            Check(Encoding.Unicode.GetString(formats[ClipboardBridge.UnicodeText]) == "FlashClip café 😀\0", "native Unicode text");
            Check(formats[ClipboardBridge.Hdrop].AsSpan(20).SequenceEqual(Encoding.Unicode.GetBytes(current[0].Path + "\0\0")),
                "native DROPFILES layout");
            if (native)
            {
                NativeClipboard(owner, current.Select(file => file.Path), ClipboardBridge.UnicodeText);
                var paste = Directory.CreateDirectory(Path.Combine(testRoot, "ShellPaste")).FullName;
                ShellPaste.Copy(paste);
                Check(File.ReadAllBytes(Path.Combine(paste, "Café.txt")).SequenceEqual(text), "Windows Shell copied the native clipboard file");
            }

            Check(await client.Send(new Input("Screen.png", "image/png", screenshot)), "screenshot transfer");
            var image = ClipboardBridge.Prepare(current);
            Check(image.ContainsKey(ClipboardBridge.Dib), "screenshot DIB");
            Check(File.ReadAllBytes(current[0].Path).SequenceEqual(screenshot), "screenshot bytes");
            if (native) NativeClipboard(owner, current.Select(file => file.Path), ClipboardBridge.Dib);

            var streamed = RandomNumberGenerator.GetBytes(135_200);
            Check(await client.Send(new Input("report.pdf", "application/pdf", streamed, true),
                new Input("Report.pdf", "application/pdf", text), new Input("empty.txt", "text/plain", [])), "multi-file share");
            Check(current.Count == 3 && current[0].Length == streamed.Length && current[2].Length == 0, "all batch entries committed");
            Check(File.ReadAllBytes(current[0].Path).SequenceEqual(streamed), "unknown-length binary data");
            Check(Path.GetFileName(current[1].Path) == "Report (2).pdf", "duplicate names are distinct");
            if (native) NativeClipboard(owner, current.Select(file => file.Path), 0);

            var keep = Path.GetDirectoryName(current[0].Path)!;
            Directory.SetLastWriteTimeUtc(keep, DateTime.UtcNow.AddDays(-2));
            if (native)
            {
                clipboard.Sweep(state.Staging);
                Check(Directory.Exists(keep), "current clipboard staging survived cleanup");
            }
            Console.WriteLine("PASS single and multiple files, Unicode, PNG/DIB, unknown sizes, empty file, duplicate names");
            if (native) Console.WriteLine("PASS real CF_HDROP, CF_UNICODETEXT, CF_DIB, Windows Shell file copy, clipboard-aware cleanup");

            var samples = new double[60];
            for (int i = 0; i < samples.Length; i++)
            {
                var start = Stopwatch.GetTimestamp();
                Check(await client.Send(new Input("rapid.bin", "application/octet-stream", text)), "rapid transfer " + i);
                samples[i] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            }
            Array.Sort(samples);
            await client.Report(123);
            await client.Ping();
            Check(Volatile.Read(ref last)?.ShareMs == 123, "share timer report follows acknowledgment");
            Console.WriteLine($"PASS 60 rapid shares on one connection. Loopback {text.Length} B, p50 {samples[29]:F2} ms, p95 {samples[56]:F2} ms, max {samples[^1]:F2} ms.");
            state.Configure(false, 1);
            Check(!await client.Send(new Input("paused.bin", "application/octet-stream", text)), "paused receiver rejects share");
            state.Configure(true, 1);
            Check(!await client.Send(new Input("large.bin", "application/octet-stream", new byte[1024 * 1024 + 1])), "configured limit");
        }

        await using (var recovered = await TestClient.Open(receiver, state))
        {
            Check(await recovered.Authenticate(token), "reconnect after socket loss");
            Check(await recovered.Send(new Input("recovered.txt", "text/plain", text)), "transfer after reconnect");
            state.Revoke();
            receiver.Disconnect();
        }
        await using (var revoked = await TestClient.Open(receiver, state))
            Check(!await revoked.Authenticate(token), "revoked token rejected");
        Check(RejectName("..\\escape.txt") && RejectName("CON.txt") && RejectName("raw:stream"), "Windows filenames are constrained");
        Console.WriteLine("PASS receive pause, file-size limit, reconnect, revocation and filename checks");
        Console.WriteLine("Completed receiver batches: " + commits);

        if (native)
        {
            owner.Invoke(() =>
            {
                if (clipboardSequence == GetClipboardSequenceNumber()) Clipboard.Clear();
            });
        }
        try { Directory.Delete(testRoot, recursive: true); }
        catch (IOException) { }
    }

    private static async Task MeasureIdle(string root)
    {
        var testRoot = Path.Combine(root, Guid.NewGuid().ToString("N"));
        using var state = new State(testRoot);
        await using var receiver = new Receiver(state, (_, _) => Task.CompletedTask, loopbackOnly: true);
        byte[] token;
        await using (var pairing = await TestClient.Open(receiver, state))
            token = await pairing.Pair(state.Invite());
        await using var client = await TestClient.Open(receiver, state);
        Check(await client.Authenticate(token), "idle authenticated connection");
        await Task.Delay(1500);
        using var process = Process.GetCurrentProcess();
        var cpuStart = process.TotalProcessorTime;
        var start = Stopwatch.GetTimestamp();
        await Task.Delay(15_000);
        await client.Ping();
        await Task.Delay(5_000);
        process.Refresh();
        var cpuMs = (process.TotalProcessorTime - cpuStart).TotalMilliseconds;
        var elapsedMs = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        Console.WriteLine($"Idle receiver harness, {elapsedMs / 1000:F1} s, 1 authenticated socket, 1 ping: " +
            $"{cpuMs:F1} ms process CPU ({100 * cpuMs / elapsedMs:F3}% of one core), " +
            $"{process.WorkingSet64 / 1048576d:F1} MiB working set, {process.PrivateMemorySize64 / 1048576d:F1} MiB private bytes.");
    }

    private static async Task WaitForAndroid(string root, ClipboardBridge clipboard, bool native)
    {
        Directory.CreateDirectory(root);
        using var state = new State(Path.Combine(root, "android-receiver"));
        async Task Publish(IReadOnlyList<StagedFile> files, Func<bool> allowed)
        {
            Check(allowed(), "Android test fixture permitted");
            if (native) await clipboard.Publish(files, allowed);
            else _ = ClipboardBridge.Prepare(files);
            Console.WriteLine("Android files: " + string.Join(", ", files.Select(file => Path.GetFileName(file.Path))) +
                " (" + files.Sum(file => file.Length) + " B)");
        }
        await using var receiver = new Receiver(state, Publish, loopbackOnly: true);
        receiver.Transferred += report =>
        {
            if (report.ShareMs is { } latency) Console.WriteLine($"Android share-to-ACK: {latency} ms");
        };
        receiver.ConnectionChanged += () => Console.WriteLine("Android socket connected: " + receiver.Connected);
        File.WriteAllLines(Path.Combine(root, "fixture-ports.tmp"),
            [receiver.Port.ToString(), receiver.DiscoveryPort.ToString(), state.Invite()]);
        File.Move(Path.Combine(root, "fixture-ports.tmp"), Path.Combine(root, "fixture-ports.txt"), true);
        using var stop = new CancellationTokenSource();
        var relay = RelayDiscovery(receiver.DiscoveryPort, stop.Token);
        var deadline = Stopwatch.StartNew();
        var dropped = false;
        while (deadline.Elapsed < TimeSpan.FromSeconds(95) && !File.Exists(Path.Combine(root, "fixture-done")))
        {
            if (!dropped && File.Exists(Path.Combine(root, "fixture-disconnect")))
            {
                dropped = true;
                receiver.Disconnect();
            }
            await Task.Delay(150);
        }
        await stop.CancelAsync();
        try { await relay; }
        catch (OperationCanceledException) { }
        if (native) Clipboard.Clear();
    }

    private static async Task RelayDiscovery(int destination, CancellationToken stop)
    {
        using var incoming = new UdpClient(new IPEndPoint(IPAddress.Loopback, Wire.DiscoveryPort));
        using var forwarded = new UdpClient(AddressFamily.InterNetwork);
        forwarded.Connect(IPAddress.Loopback, destination);
        while (!stop.IsCancellationRequested)
        {
            var query = await incoming.ReceiveAsync(stop);
            await forwarded.SendAsync(query.Buffer.AsMemory(), stop);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
            timeout.CancelAfter(TimeSpan.FromMilliseconds(250));
            try
            {
                var response = await forwarded.ReceiveAsync(timeout.Token);
                await incoming.SendAsync(response.Buffer.AsMemory(), query.RemoteEndPoint, stop);
            }
            catch (OperationCanceledException) when (!stop.IsCancellationRequested) { }
        }
    }

    private static bool RejectName(string name)
    {
        try { Wire.FileName(name); return false; } catch (InvalidDataException) { return true; }
    }

    private static void NativeClipboard(Control owner, IEnumerable<string> expected, uint secondary)
    {
        Check(ClipboardBridge.OpenClipboard(owner.Handle), "open native clipboard");
        try
        {
            Check(ClipboardBridge.TryReadOpenFiles(out var files) && files.SequenceEqual(expected), "native DragQueryFile");
            Check(secondary == 0 || ClipboardBridge.IsClipboardFormatAvailable(secondary), "native alternate clipboard data");
        }
        finally { ClipboardBridge.CloseClipboard(); }
    }

    internal static void Check(bool yes, string reason)
    {
        if (!yes) throw new InvalidOperationException("FAIL " + reason);
    }

    [DllImport("user32.dll")] private static extern int CountClipboardFormats();
    [DllImport("user32.dll")] private static extern uint GetClipboardSequenceNumber();
}

internal sealed class DesktopIsolation(IntPtr station, IntPtr desktop, string desktopPath) : IDisposable
{
    internal static DesktopIsolation? TryCreate()
    {
        // Unprivileged callers can create the station named for their logon ID.
        var station = CreateWindowStation(null, 0, 0x0002003e, IntPtr.Zero);
        if (station == IntPtr.Zero) { Log("CreateWindowStation"); return null; }
        var stationName = Name(station);
        if (stationName is null || stationName.Equals("WinSta0", StringComparison.OrdinalIgnoreCase))
        {
            CloseWindowStation(station);
            return null;
        }
        var previous = GetProcessWindowStation();
        if (!SetProcessWindowStation(station)) { Log("SetProcessWindowStation"); CloseWindowStation(station); return null; }
        var desktopName = "FlashClipTest-" + Guid.NewGuid().ToString("N");
        var desktop = CreateDesktop(desktopName, IntPtr.Zero, IntPtr.Zero, 0, 0x000201ff, IntPtr.Zero);
        if (desktop == IntPtr.Zero) Log("CreateDesktop");
        SetProcessWindowStation(previous);
        if (desktop != IntPtr.Zero) return new DesktopIsolation(station, desktop, stationName + "\\" + desktopName);
        CloseWindowStation(station);
        return null;
    }

    public int? RunChild(string root, string mode)
    {
        Directory.CreateDirectory(root);
        var log = Path.Combine(root, "clipboard-test-" + Guid.NewGuid().ToString("N") + ".log");
        var image = Environment.ProcessPath!;
        var command = new StringBuilder("\"" + image + "\"");
        if (Path.GetFileNameWithoutExtension(image).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            command.Append(" \"").Append(typeof(Program).Assembly.Location).Append('"');
        command.Append(" \"").Append(root.TrimEnd(Path.DirectorySeparatorChar)).Append("\" --child \"")
            .Append(log).Append("\" \"").Append(mode).Append('"');
        var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>(), Desktop = desktopPath };
        if (!CreateProcess(image, command, IntPtr.Zero, IntPtr.Zero, false, 0x08000000, IntPtr.Zero, null,
            ref startup, out var child))
        {
            Log("CreateProcess");
            return null;
        }
        try
        {
            var wait = WaitForSingleObject(child.Process, 110_000);
            if (File.Exists(log)) Console.Write(File.ReadAllText(log));
            if (wait != 0 || !GetExitCodeProcess(child.Process, out var code)) return 1;
            return (int)code;
        }
        finally { CloseHandle(child.Thread); CloseHandle(child.Process); }
    }

    public static bool IsPrivate() => Name(GetProcessWindowStation()) is { } name &&
        !name.Equals("WinSta0", StringComparison.OrdinalIgnoreCase);

    private static string? Name(IntPtr station)
    {
        var name = new StringBuilder(256);
        return GetUserObjectInformation(station, 2, name, name.Capacity * 2, out _) ? name.ToString() : null;
    }

    private static void Log(string operation) =>
        Console.WriteLine(operation + " error: " + Marshal.GetLastWin32Error());

    public void Dispose()
    {
        CloseDesktop(desktop);
        CloseWindowStation(station);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Size;
        public string? Reserved, Desktop, Title;
        public int X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
        public short Show, ReservedSize;
        public IntPtr ReservedData, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ChildProcess
    {
        public IntPtr Process, Thread;
        public uint ProcessId, ThreadId;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateWindowStation(string? name, int flags, uint access, IntPtr attributes);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern bool GetUserObjectInformation(IntPtr handle, int index,
        StringBuilder value, int size, out int needed);
    [DllImport("user32.dll")] private static extern IntPtr GetProcessWindowStation();
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SetProcessWindowStation(IntPtr handle);
    [DllImport("user32.dll")] private static extern bool CloseWindowStation(IntPtr handle);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateDesktop(string name, IntPtr device, IntPtr devMode, uint flags, uint access, IntPtr attributes);
    [DllImport("user32.dll")] private static extern bool CloseDesktop(IntPtr handle);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcess(string application, StringBuilder command, IntPtr processAttributes,
        IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string? directory,
        ref StartupInfo startup, out ChildProcess child);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr handle, uint timeout);
    [DllImport("kernel32.dll")] private static extern bool GetExitCodeProcess(IntPtr handle, out uint code);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
}

