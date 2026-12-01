using System.Buffers.Binary;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace FlashClip;

internal sealed class ClipboardBridge(Control owner)
{
    internal const uint Hdrop = 15, UnicodeText = 13, Dib = 8;
    private const uint MoveableZeroed = 0x42;
    private const long PreviewBytes = 16 * 1024 * 1024;
    private const long PreviewPixels = 8_000_000;
    private const int TextBytes = 1024 * 1024;
    private static readonly uint Png = RegisterClipboardFormat("PNG");
    private static readonly uint PreferredDrop = RegisterClipboardFormat("Preferred DropEffect");
    private static readonly uint NoHistory = RegisterClipboardFormat("CanIncludeInClipboardHistory");
    private static readonly uint NoCloud = RegisterClipboardFormat("CanUploadToCloudClipboard");

    public async Task Publish(IReadOnlyList<StagedFile> files, Func<bool> allowed)
    {
        var payload = Prepare(files);
        await owner.InvokeAsync(async ct =>
        {
            using var hdrop = new GlobalBlock(payload[Hdrop]);
            payload.Remove(Hdrop);
            var extras = new List<(uint Format, GlobalBlock Data)>();
            try
            {
                foreach (var (format, bytes) in payload)
                {
                    if (format != 0) extras.Add((format, new GlobalBlock(bytes)));
                }
                for (var attempt = 0; attempt < 16; attempt++)
                {
                    if (!allowed()) throw new IOException("The transfer is no longer enabled.");
                    if (OpenClipboard(owner.Handle))
                    {
                        try
                        {
                            if (!allowed()) throw new IOException("The transfer is no longer enabled.");
                            if (!EmptyClipboard()) throw ClipboardError();
                            foreach (var (format, block) in extras)
                            {
                                if ((format == NoHistory || format == NoCloud) && !block.Set(format))
                                    throw ClipboardError();
                            }
                            if (!hdrop.Set(Hdrop)) throw ClipboardError();
                            foreach (var (format, block) in extras)
                            {
                                if (format != NoHistory && format != NoCloud) block.Set(format);
                            }
                            return;
                        }
                        finally { CloseClipboard(); }
                    }
                    await Task.Delay(attempt < 4 ? 8 : 35, ct);
                }
                throw ClipboardError();
            }
            finally { foreach (var (_, block) in extras) block.Dispose(); }
        }, CancellationToken.None);
    }

    internal static Dictionary<uint, byte[]> Prepare(IReadOnlyList<StagedFile> files)
    {
        var paths = Encoding.Unicode.GetBytes(string.Join('\0', files.Select(file => file.Path)) + "\0\0");
        var drop = new byte[20 + paths.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(drop, 20);
        BinaryPrimitives.WriteUInt32LittleEndian(drop.AsSpan(16), 1);
        paths.CopyTo(drop, 20);
        var formats = new Dictionary<uint, byte[]>
        {
            [Hdrop] = drop, [PreferredDrop] = [1, 0, 0, 0], [NoHistory] = new byte[4], [NoCloud] = new byte[4]
        };
        if (files.Count != 1) return formats;
        var file = files[0];
        var extension = Path.GetExtension(file.Path).ToLowerInvariant();
        if (file.Length <= TextBytes && (file.Mime.Equals("text/plain", StringComparison.OrdinalIgnoreCase) || extension == ".txt"))
        {
            try
            {
                var raw = File.ReadAllBytes(file.Path).AsSpan();
                var contents = raw.StartsWith(new byte[] { 0xff, 0xfe })
                    ? new UnicodeEncoding(false, false, true).GetString(raw[2..])
                    : raw.StartsWith(new byte[] { 0xfe, 0xff })
                        ? new UnicodeEncoding(true, false, true).GetString(raw[2..])
                        : Wire.Utf8.GetString(raw.StartsWith(new byte[] { 0xef, 0xbb, 0xbf }) ? raw[3..] : raw);
                if (!contents.Contains('\0')) formats[UnicodeText] = Encoding.Unicode.GetBytes(contents + '\0');
            }
            catch (DecoderFallbackException) { }
        }

        if (file.Length <= PreviewBytes && (file.Mime.StartsWith("image/", StringComparison.OrdinalIgnoreCase) ||
            extension is ".png" or ".jpg" or ".jpeg" or ".bmp" or ".gif" or ".tif" or ".tiff"))
        {
            try
            {
                using var stream = File.OpenRead(file.Path);
                var decoder = BitmapDecoder.Create(stream, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnDemand);
                if (decoder is PngBitmapDecoder or JpegBitmapDecoder or BmpBitmapDecoder or GifBitmapDecoder or TiffBitmapDecoder)
                {
                    var frame = decoder.Frames[0];
                    if ((long)frame.PixelWidth * frame.PixelHeight <= PreviewPixels &&
                        frame.PixelWidth <= 8192 && frame.PixelHeight <= 8192)
                    {
                        var converted = new FormatConvertedBitmap(frame, PixelFormats.Bgr24, null, 0);
                        var encoder = new BmpBitmapEncoder();
                        encoder.Frames.Add(BitmapFrame.Create(converted));
                        using var bitmap = new MemoryStream();
                        encoder.Save(bitmap);
                        formats[Dib] = bitmap.ToArray()[14..];
                        if (decoder is PngBitmapDecoder && Png != 0) formats[Png] = File.ReadAllBytes(file.Path);
                    }
                }
            }
            catch (Exception error) when (error is IOException or FileFormatException or NotSupportedException
                or ArgumentException or InvalidOperationException or COMException or OverflowException) { }
        }
        return formats;
    }

    public void Sweep(string root)
    {
        var retired = new List<string>();
        try
        {
            var cutoff = DateTime.UtcNow.AddHours(-24);
            var candidates = Directory.EnumerateDirectories(root)
                .Select(path => new DirectoryInfo(path))
                .Where(dir => (dir.Attributes & FileAttributes.ReparsePoint) == 0 &&
                    (dir.Name.StartsWith("retired-", StringComparison.Ordinal) && Guid.TryParseExact(dir.Name[8..], "N", out _) ||
                     Guid.TryParseExact(dir.Name, "N", out _) && dir.LastWriteTimeUtc < cutoff))
                .Take(24).ToArray();
            if (candidates.Length == 0 || !OpenClipboard(owner.Handle)) return;
            try
            {
                if (!TryReadOpenFiles(out var referenced)) return;
                foreach (var directory in candidates)
                {
                    var prefix = directory.FullName + Path.DirectorySeparatorChar;
                    if (referenced.Any(path => path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))) continue;
                    if (directory.Name.StartsWith("retired-", StringComparison.Ordinal))
                    {
                        retired.Add(directory.FullName);
                        continue;
                    }
                    var destination = Path.Combine(root, "retired-" + Guid.NewGuid().ToString("N"));
                    try
                    {
                        directory.MoveTo(destination);
                        retired.Add(destination);
                    }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
            finally { CloseClipboard(); }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        _ = Task.Run(() =>
        {
            foreach (var path in retired)
            {
                try { Directory.Delete(path, recursive: true); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        });
    }

    internal static bool TryReadOpenFiles(out List<string> files)
    {
        files = [];
        if (!IsClipboardFormatAvailable(Hdrop)) return true;
        var drop = GetClipboardData(Hdrop);
        if (drop == IntPtr.Zero) return false;
        var count = DragQueryFile(drop, uint.MaxValue, null, 0);
        if (count > 100_000) return false;
        for (uint i = 0; i < count; i++)
        {
            var length = DragQueryFile(drop, i, null, 0);
            if (length is 0 or > 32767) return false;
            var path = new StringBuilder((int)length + 1);
            if (DragQueryFile(drop, i, path, (uint)path.Capacity) != length) return false;
            var full = path.ToString();
            if (full.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) full = @"\\" + full[8..];
            else if (full.StartsWith(@"\\?\", StringComparison.Ordinal)) full = full[4..];
            if (!Path.IsPathFullyQualified(full)) return false;
            try { files.Add(Path.GetFullPath(full)); }
            catch (ArgumentException) { return false; }
            catch (IOException) { return false; }
        }
        return true;
    }

    private static IOException ClipboardError() =>
        new("The Windows clipboard is busy or unavailable.", new Win32Exception(Marshal.GetLastWin32Error()));

    private sealed class GlobalBlock : IDisposable
    {
        private IntPtr handle;
        public GlobalBlock(byte[] bytes)
        {
            handle = GlobalAlloc(MoveableZeroed, (nuint)bytes.Length);
            if (handle == IntPtr.Zero) throw ClipboardError();
            var address = GlobalLock(handle);
            if (address == IntPtr.Zero) { Dispose(); throw ClipboardError(); }
            try { Marshal.Copy(bytes, 0, address, bytes.Length); }
            finally { GlobalUnlock(handle); }
        }

        public bool Set(uint format)
        {
            if (SetClipboardData(format, handle) == IntPtr.Zero) return false;
            handle = IntPtr.Zero;
            return true;
        }

        public void Dispose()
        {
            if (handle != IntPtr.Zero) GlobalFree(handle);
            handle = IntPtr.Zero;
        }
    }

    [DllImport("user32.dll", SetLastError = true)] internal static extern bool OpenClipboard(IntPtr window);
    [DllImport("user32.dll")] internal static extern bool CloseClipboard();
    [DllImport("user32.dll", SetLastError = true)] private static extern bool EmptyClipboard();
    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr SetClipboardData(uint format, IntPtr data);
    [DllImport("user32.dll")] internal static extern IntPtr GetClipboardData(uint format);
    [DllImport("user32.dll")] internal static extern bool IsClipboardFormatAvailable(uint format);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern uint RegisterClipboardFormat(string format);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] private static extern uint DragQueryFile(IntPtr drop, uint index, StringBuilder? path, uint capacity);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr GlobalAlloc(uint flags, nuint bytes);
    [DllImport("kernel32.dll", SetLastError = true)] internal static extern IntPtr GlobalLock(IntPtr handle);
    [DllImport("kernel32.dll")] internal static extern bool GlobalUnlock(IntPtr handle);
    [DllImport("kernel32.dll")] private static extern IntPtr GlobalFree(IntPtr handle);
}

