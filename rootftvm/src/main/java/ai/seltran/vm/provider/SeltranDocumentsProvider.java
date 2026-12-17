package ai.seltran.vm.provider;

import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import android.provider.DocumentsProvider;
import android.webkit.MimeTypeMap;

import androidx.annotation.Nullable;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

import ai.seltran.vm.R;
import ai.seltran.vm.utils.RomManager;

/**
 * Exposes the guest virtual SD card to Android's Storage Access Framework.
 */
public class SeltranDocumentsProvider extends DocumentsProvider {

    private static final String ROOT_ID = "rom-sdcard";
    private static final String DOC_ID_ROOT = "rom";
    private static final String ALL_MIME = "*/*";

    private static final String[] ROOT_COLUMNS = {
            Root.COLUMN_ROOT_ID,
            Root.COLUMN_DOCUMENT_ID,
            Root.COLUMN_TITLE,
            Root.COLUMN_SUMMARY,
            Root.COLUMN_FLAGS,
            Root.COLUMN_ICON,
            Root.COLUMN_MIME_TYPES,
            Root.COLUMN_AVAILABLE_BYTES
    };

    private static final String[] DOCUMENT_COLUMNS = {
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_LAST_MODIFIED,
            Document.COLUMN_FLAGS,
            Document.COLUMN_SIZE
    };

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor queryRoots(String[] projection) {
        MatrixCursor cursor = new MatrixCursor(projection != null ? projection : ROOT_COLUMNS);
        File rootDir = ensureRootDir();
        MatrixCursor.RowBuilder row = cursor.newRow();
        row.add(Root.COLUMN_ROOT_ID, ROOT_ID);
        row.add(Root.COLUMN_DOCUMENT_ID, DOC_ID_ROOT);
        row.add(Root.COLUMN_TITLE, context().getString(R.string.rootft_app_name));
        row.add(Root.COLUMN_SUMMARY, context().getString(R.string.sdcard_of_seltran));
        row.add(Root.COLUMN_FLAGS,
                Root.FLAG_SUPPORTS_CREATE | Root.FLAG_LOCAL_ONLY | Root.FLAG_SUPPORTS_IS_CHILD);
        row.add(Root.COLUMN_ICON, R.drawable.ic_rootft_launcher);
        row.add(Root.COLUMN_MIME_TYPES, ALL_MIME);
        row.add(Root.COLUMN_AVAILABLE_BYTES, rootDir == null ? 0L : rootDir.getFreeSpace());
        return cursor;
    }

    @Override
    public Cursor queryDocument(String documentId, String[] projection) throws FileNotFoundException {
        MatrixCursor cursor = new MatrixCursor(projection != null ? projection : DOCUMENT_COLUMNS);
        File file = resolveDocument(documentId);
        addFileRow(cursor, file, documentId);
        return cursor;
    }

    @Override
    public Cursor queryChildDocuments(String parentDocumentId, String[] projection, String sortOrder)
            throws FileNotFoundException {
        MatrixCursor cursor = new MatrixCursor(projection != null ? projection : DOCUMENT_COLUMNS);
        File parent = resolveDocument(parentDocumentId);
        if (!parent.isDirectory()) {
            throw new FileNotFoundException("Not a directory: " + parentDocumentId);
        }
        File[] children = parent.listFiles();
        if (children == null) {
            return cursor;
        }
        List<File> ordered = new ArrayList<>(Arrays.asList(children));
        ordered.sort(Comparator
                .comparing((File file) -> file.isDirectory() ? 0 : 1)
                .thenComparing(file -> file.getName().toLowerCase(Locale.ROOT)));
        for (File child : ordered) {
            addFileRow(cursor, child, documentIdFor(child));
        }
        return cursor;
    }

    @Override
    public ParcelFileDescriptor openDocument(String documentId, String mode,
            @Nullable CancellationSignal signal) throws FileNotFoundException {
        File file = resolveDocument(documentId);
        if (file.isDirectory()) {
            throw new FileNotFoundException("Cannot open a directory: " + documentId);
        }
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.parseMode(mode));
    }

    @Override
    public String createDocument(String parentDocumentId, String mimeType, String displayName)
            throws FileNotFoundException {
        File parent = resolveDocument(parentDocumentId);
        if (!parent.isDirectory()) {
            throw new FileNotFoundException("Parent is not a directory: " + parentDocumentId);
        }
        String safeName = safeDisplayName(displayName);
        if (safeName.isEmpty()) {
            throw new FileNotFoundException("Invalid display name");
        }
        File target = new File(parent, safeName);
        int suffix = 2;
        while (target.exists()) {
            target = new File(parent, safeName + " (" + suffix + ")");
            suffix++;
        }
        boolean created;
        if (Document.MIME_TYPE_DIR.equals(mimeType)) {
            created = target.mkdir();
        } else {
            try {
                created = target.createNewFile();
            } catch (IOException e) {
                throw new FileNotFoundException("Unable to create file: " + target);
            }
        }
        if (!created) {
            throw new FileNotFoundException("Unable to create document: " + target);
        }
        return documentIdFor(target);
    }

    @Override
    public void deleteDocument(String documentId) throws FileNotFoundException {
        if (DOC_ID_ROOT.equals(documentId)) {
            throw new FileNotFoundException("Root cannot be deleted");
        }
        File file = resolveDocument(documentId);
        if (!deleteTree(file)) {
            throw new FileNotFoundException("Unable to delete: " + documentId);
        }
    }

    @Override
    public String getDocumentType(String documentId) throws FileNotFoundException {
        return mimeTypeOf(resolveDocument(documentId));
    }

    @Override
    public boolean isChildDocument(String parentDocumentId, String documentId) {
        if (parentDocumentId == null || documentId == null) {
            return false;
        }
        try {
            File parent = resolveDocument(parentDocumentId);
            File child = resolveDocument(documentId);
            String parentPath = parent.getCanonicalPath();
            String childPath = child.getCanonicalPath();
            return childPath.startsWith(parentPath + File.separator);
        } catch (Exception ignored) {
            return false;
        }
    }

    private void addFileRow(MatrixCursor cursor, File file, String documentId) {
        boolean isDirectory = file.isDirectory();
        int flags = 0;
        if (isDirectory) {
            if (file.canWrite()) {
                flags |= Document.FLAG_DIR_SUPPORTS_CREATE;
            }
        } else if (file.canWrite()) {
            flags |= Document.FLAG_SUPPORTS_WRITE;
        }
        if (!DOC_ID_ROOT.equals(documentId)) {
            File parent = file.getParentFile();
            if (parent != null && parent.canWrite()) {
                flags |= Document.FLAG_SUPPORTS_DELETE;
            }
        }
        String mime = mimeTypeOf(file);
        if (mime.startsWith("image/")) {
            flags |= Document.FLAG_SUPPORTS_THUMBNAIL;
        }
        String name = DOC_ID_ROOT.equals(documentId)
                ? context().getString(R.string.sdcard_of_seltran)
                : file.getName();
        MatrixCursor.RowBuilder row = cursor.newRow();
        row.add(Document.COLUMN_DOCUMENT_ID, documentId);
        row.add(Document.COLUMN_DISPLAY_NAME, name);
        row.add(Document.COLUMN_MIME_TYPE, mime);
        row.add(Document.COLUMN_LAST_MODIFIED, file.lastModified());
        row.add(Document.COLUMN_FLAGS, flags);
        row.add(Document.COLUMN_SIZE, isDirectory ? 0L : file.length());
    }

    private Context context() throws IllegalStateException {
        Context context = getContext();
        if (context == null) {
            throw new IllegalStateException("Provider context is unavailable");
        }
        return context;
    }

    private File ensureRootDir() {
        File dir = RomManager.getRomSdcardDir(context());
        if (!dir.isDirectory()) {
            dir.mkdirs();
        }
        return dir;
    }

    private File resolveDocument(String documentId) throws FileNotFoundException {
        if (documentId == null || documentId.isEmpty()) {
            throw new FileNotFoundException("Empty document id");
        }
        File root = ensureRootDir();
        try {
            String rootPath = root.getCanonicalPath();
            if (DOC_ID_ROOT.equals(documentId)) {
                return root;
            }
            String prefix = DOC_ID_ROOT + "/";
            if (!documentId.startsWith(prefix)) {
                throw new FileNotFoundException("Unknown document id: " + documentId);
            }
            String relative = documentId.substring(prefix.length());
            File candidate = new File(root, relative).getCanonicalFile();
            String candidatePath = candidate.getCanonicalPath();
            if (!candidatePath.equals(rootPath)
                    && !candidatePath.startsWith(rootPath + File.separator)) {
                throw new FileNotFoundException("Document escapes root: " + documentId);
            }
            if (!candidate.exists()) {
                throw new FileNotFoundException("Not found: " + documentId);
            }
            return candidate;
        } catch (IOException e) {
            throw new FileNotFoundException("Invalid path: " + documentId);
        }
    }

    private String documentIdFor(File file) {
        File root = ensureRootDir();
        try {
            String rootPath = root.getCanonicalPath();
            String filePath = file.getCanonicalPath();
            if (filePath.equals(rootPath)) {
                return DOC_ID_ROOT;
            }
            if (!filePath.startsWith(rootPath + File.separator)) {
                return DOC_ID_ROOT;
            }
            String relative = filePath.substring(rootPath.length() + 1);
            return DOC_ID_ROOT + "/" + relative.replace(File.separatorChar, '/');
        } catch (IOException ignored) {
            return DOC_ID_ROOT;
        }
    }

    private static String mimeTypeOf(File file) {
        if (file.isDirectory()) {
            return Document.MIME_TYPE_DIR;
        }
        String name = file.getName();
        int dot = name.lastIndexOf('.');
        if (dot >= 0 && dot + 1 < name.length()) {
            String ext = name.substring(dot + 1).toLowerCase(Locale.ROOT);
            String mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
            if (mime != null) {
                return mime;
            }
        }
        return "application/octet-stream";
    }

    private static String safeDisplayName(String name) {
        if (name == null) {
            return "";
        }
        String cleaned = name.replace('/', '_').replace('\0', '_');
        while (cleaned.startsWith(".")) {
            cleaned = cleaned.substring(1);
        }
        return cleaned.trim();
    }

    private static boolean deleteTree(File file) {
        if (file == null) {
            return true;
        }
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) {
                    if (!deleteTree(child)) {
                        return false;
                    }
                }
            }
        }
        return file.delete();
    }
}
