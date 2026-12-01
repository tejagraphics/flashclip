package local.flashclip.fixture;

import android.app.Activity;
import android.content.*;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.pdf.PdfDocument;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.util.Log;
import android.widget.TextView;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;

public class FixtureActivity extends Activity {
    private static final String TAG = "FlashClipFixture";

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        TextView sheet = new TextView(this);
        sheet.setText("FlashClip integration test\n\nScreenshot and document transfer fixture");
        sheet.setTextSize(28);
        sheet.setPadding(24, 100, 24, 24);
        setContentView(sheet);
        sheet.post(() -> {
            try {
                Bitmap bitmap = Bitmap.createBitmap(sheet.getWidth(), sheet.getHeight(), Bitmap.Config.ARGB_8888);
                sheet.draw(new Canvas(bitmap));
                try (OutputStream stream = new FileOutputStream(new File(getCacheDir(), "Screenshot.png"))) {
                    bitmap.compress(Bitmap.CompressFormat.PNG, 100, stream);
                }
                bitmap.recycle();
                PdfDocument pdf = new PdfDocument();
                try {
                    PdfDocument.Page page = pdf.startPage(new PdfDocument.PageInfo.Builder(320, 280, 1).create());
                    page.getCanvas().drawText("FlashClip document test", 32, 36, new android.graphics.Paint());
                    pdf.finishPage(page);
                    try (OutputStream stream = new FileOutputStream(new File(getCacheDir(), "Report.pdf"))) {
                        pdf.writeTo(stream);
                    }
                } finally { pdf.close(); }
                java.nio.file.Files.write(new File(getCacheDir(),"Single.txt").toPath(),
                    "Fixture café".getBytes(StandardCharsets.UTF_8));
                handle(getIntent());
            } catch (Exception error) { Log.e(TAG, "Fixture", error); }
        });
    }

    @Override public void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handle(intent);
    }

    private void handle(Intent request) {
        String mode = request.getStringExtra("share");
        if (mode == null) return;
        Intent send = new Intent(mode.equals("multiple") ? Intent.ACTION_SEND_MULTIPLE : Intent.ACTION_SEND);
        send.setClassName("local.flashclip","local.flashclip.ShareActivity");
        send.setType("*/*");
        ArrayList<Uri> uris = new ArrayList<>();
        if (mode.equals("image") || mode.equals("multiple")) uris.add(uri("Screenshot.png"));
        if (mode.equals("single") || mode.equals("multiple")) uris.add(uri("Single.txt"));
        if (mode.equals("multiple")) uris.add(uri("Report.pdf"));
        if (uris.isEmpty()) {
            send.setType("text/plain");
            send.putExtra(Intent.EXTRA_TEXT, "FlashClip Android share");
        } else {
            ClipData clips = ClipData.newUri(getContentResolver(), "FlashClip files", uris.get(0));
            for (int i=1; i<uris.size(); ++i) clips.addItem(new ClipData.Item(uris.get(i)));
            send.setClipData(clips);
            send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            if (uris.size() > 1) send.putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris);
            else send.putExtra(Intent.EXTRA_STREAM, uris.get(0));
        }
        startActivity(send);
    }

    private Uri uri(String name) { return Uri.parse("content://local.flashclip.fixture.files/" + name); }

    public static class Files extends ContentProvider {
        @Override public boolean onCreate() { return true; }
        private File resolve(Uri uri) {
            String name = uri.getLastPathSegment();
            if (!("Screenshot.png".equals(name) || "Single.txt".equals(name) || "Report.pdf".equals(name)))
                throw new IllegalArgumentException("Unknown fixture file");
            return new File(getContext().getCacheDir(), name);
        }
        @Override public String getType(Uri uri) {
            String name=resolve(uri).getName();
            return name.endsWith(".png") ? "image/png" : name.endsWith(".pdf") ? "application/pdf" : "text/plain";
        }
        @Override public Cursor query(Uri uri, String[] projection, String selection, String[] args, String order) {
            File file = resolve(uri);
            MatrixCursor cursor = new MatrixCursor(new String[]{OpenableColumns.DISPLAY_NAME,OpenableColumns.SIZE});
            cursor.addRow(new Object[]{file.getName(),file.length()});
            return cursor;
        }
        @Override public ParcelFileDescriptor openFile(Uri uri,String mode) throws FileNotFoundException {
            if (!"r".equals(mode)) throw new FileNotFoundException();
            return ParcelFileDescriptor.open(resolve(uri), ParcelFileDescriptor.MODE_READ_ONLY);
        }
        @Override public Uri insert(Uri uri, ContentValues values) { throw new UnsupportedOperationException(); }
        @Override public int delete(Uri uri, String selection, String[] args) { throw new UnsupportedOperationException(); }
        @Override public int update(Uri uri, ContentValues values, String selection, String[] args) { throw new UnsupportedOperationException(); }
    }
}

