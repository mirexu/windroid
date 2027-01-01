package dev.windroid.app;

import android.content.Context;
import android.net.Uri;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Imports a user-supplied WinDroid image (.wdimg, a ZIP container produced by
 * tools/windroid_image.py) into the app's private files/root directory.
 *
 * The first stage only accepts the audited, self-contained "cmd-core" profile
 * for arm64: eight exact files whose contents are checked against the manifest
 * before an existing tree is replaced. No Microsoft binary is bundled with the
 * app; the image comes from the user's own Windows media through the system
 * document picker.
 */
final class ImageImporter {
    private static final String TAG = "WinDroidImage";
    static final String PROFILE = "cmd-core";
    static final String IMAGE_ROOT = "root";
    private static final String MANIFEST_NAME = "manifest.json";
    private static final String PAYLOAD_PREFIX = "root/";
    private static final String STATE_FILE = "image-summary.txt";
    private static final String STAGING_DIR = "root.windroid-staging";
    private static final String BACKUP_DIR = "root.windroid-backup";

    private static final int MAX_FILES = 4096;
    private static final int MAX_MANIFEST_BYTES = 256 * 1024;
    private static final long MAX_FILE_BYTES = 512L * 1024L * 1024L;
    private static final long MAX_TOTAL_BYTES = 512L * 1024L * 1024L;

    /** Canonical, case-sensitive paths of the only supported profile. */
    static final String[] CMD_CORE_FILES = {
            "Windows/System32/apisetschema.dll",
            "Windows/System32/cmd.exe",
            "Windows/System32/en-US/cmd.exe.mui",
            "Windows/System32/kernel32.dll",
            "Windows/System32/kernelbase.dll",
            "Windows/System32/locale.nls",
            "Windows/System32/ntdll.dll",
            "Windows/System32/ucrtbase.dll",
    };

    interface Progress {
        /** Called on the worker thread after each validated payload. */
        void onMessage(String message);
    }

    static final class ImportException extends Exception {
        private static final long serialVersionUID = 1L;

        ImportException(String message) {
            super(message);
        }
    }

    static final class Summary {
        final String profile;
        final int files;
        final long rawBytes;
        final String entry;

        Summary(String profile, int files, long rawBytes, String entry) {
            this.profile = profile;
            this.files = files;
            this.rawBytes = rawBytes;
            this.entry = entry;
        }
    }

    private static final class FileSpec {
        final String path;
        final long size;
        final String sha256;

        FileSpec(String path, long size, String sha256) {
            this.path = path;
            this.size = size;
            this.sha256 = sha256;
        }
    }

    private ImageImporter() {
    }

    /**
     * Reads and validates an image from a content URI and, only when every
     * payload matches, swaps the staged tree into files/root.
     */
    static Summary importFrom(Context context, Uri uri, Progress progress)
            throws ImportException, IOException {
        final File filesDir = context.getFilesDir();
        recoverIfNeeded(filesDir);
        final InputStream raw = context.getContentResolver().openInputStream(uri);
        if (raw == null) {
            throw new ImportException("系统无法打开所选文件");
        }
        final File staging = new File(filesDir, STAGING_DIR);
        boolean committed = false;
        try (ZipInputStream zip = new ZipInputStream(
                new BufferedInputStream(raw, 64 * 1024), StandardCharsets.UTF_8)) {
            final ZipEntry first = zip.getNextEntry();
            if (first == null) {
                throw new ImportException("文件为空或不是有效的 ZIP/WinDroid 镜像");
            }
            if (!MANIFEST_NAME.equals(first.getName()) || first.isDirectory()) {
                throw new ImportException("镜像清单必须是无目录前缀的第一项 manifest.json");
            }
            if (!isSupportedCompression(first)) {
                throw new ImportException("镜像清单使用了不支持的压缩方式");
            }
            final byte[] manifestBytes = readManifest(zip);
            final Map<String, FileSpec> expected = parseManifest(manifestBytes);

            if (!deleteTree(staging) || (staging.exists() && !staging.delete())) {
                throw new IOException("无法清理旧的导入暂存目录");
            }
            if (!staging.mkdirs()) {
                throw new IOException("无法创建导入暂存目录");
            }

            final Set<String> seen = new HashSet<String>();
            long totalBytes = 0;
            int entries = 1; // manifest.json
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                entries++;
                if (entries > MAX_FILES) {
                    throw new ImportException("镜像条目数超过上限 " + MAX_FILES);
                }
                final String name = entry.getName();
                if (entry.isDirectory() || !name.startsWith(PAYLOAD_PREFIX)) {
                    throw new ImportException("镜像包含未授权的条目：" + safeName(name));
                }
                if (!isSupportedCompression(entry)) {
                    throw new ImportException("镜像负载使用了不支持的压缩方式：" + safeName(name));
                }
                final String canonical = name.substring(PAYLOAD_PREFIX.length());
                final FileSpec spec = expected.get(canonical);
                if (spec == null) {
                    throw new ImportException("镜像包含闭包之外的文件：" + safeName(name));
                }
                if (!seen.add(canonical)) {
                    throw new ImportException("镜像包含重复文件：" + canonical);
                }
                if (entry.getSize() >= 0 && entry.getSize() != spec.size) {
                    throw new ImportException("ZIP 声明大小与清单不一致：" + canonical);
                }
                if (totalBytes + spec.size > MAX_TOTAL_BYTES) {
                    throw new ImportException("镜像解包总大小超过上限");
                }
                final File destination = new File(staging, canonical);
                final File parent = destination.getParentFile();
                if (parent == null || (!parent.isDirectory() && !parent.mkdirs())) {
                    throw new IOException("无法创建目录：" + canonical);
                }
                final String actualDigest = copyAndHash(zip, destination, spec, canonical);
                if (!actualDigest.equals(spec.sha256)) {
                    throw new ImportException("SHA-256 校验失败：" + canonical);
                }
                totalBytes += spec.size;
                if (progress != null) {
                    progress.onMessage("已校验 " + seen.size() + "/" + expected.size()
                            + " 个文件：" + canonical);
                }
            }
            if (seen.size() != expected.size()) {
                final String missing = firstMissing(expected.keySet(), seen);
                throw new ImportException("镜像缺少闭包文件：" + missing);
            }
            if (!new File(staging, "Windows/System32/cmd.exe").isFile()) {
                throw new ImportException("镜像中没有可执行的 cmd.exe");
            }
            commitStaging(filesDir, staging);
            committed = true;
            final String archivedAt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
                    .format(new Date());
            final String label = String.format(Locale.US,
                    "精简镜像 %s · %d 个文件 · %,d 字节 · 导入于 %s",
                    PROFILE, expected.size(), totalBytes, archivedAt);
            writeState(filesDir, label);
            Log.i(TAG, "image import PASS: profile=" + PROFILE + " files=" + expected.size()
                    + " rawBytes=" + totalBytes);
            return new Summary(PROFILE, expected.size(), totalBytes, "Windows/System32/cmd.exe");
        } finally {
            if (!committed) {
                deleteTree(staging);
            }
        }
    }

    private static boolean isSupportedCompression(ZipEntry entry) {
        final int method = entry.getMethod();
        return method == ZipEntry.STORED || method == ZipEntry.DEFLATED;
    }

    private static byte[] readManifest(InputStream zip) throws ImportException, IOException {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        final byte[] buffer = new byte[8192];
        int count;
        while ((count = zip.read(buffer)) >= 0) {
            if (bytes.size() + count > MAX_MANIFEST_BYTES) {
                throw new ImportException("镜像清单超过 " + MAX_MANIFEST_BYTES + " 字节上限");
            }
            bytes.write(buffer, 0, count);
        }
        return bytes.toByteArray();
    }

    /**
     * Streams one payload through SHA-256 while writing it. Never reads beyond
     * the manifest-declared size, so a mismatched ZIP entry cannot enlarge the
     * on-disk staging tree beyond the validated plan.
     */
    private static String copyAndHash(InputStream zip, File destination, FileSpec spec,
                                      String canonical) throws ImportException, IOException {
        final MessageDigest digest = newSha256();
        long count = 0;
        try (OutputStream out = new BufferedOutputStream(new FileOutputStream(destination), 64 * 1024)) {
            final byte[] buffer = new byte[64 * 1024];
            int read;
            while ((read = zip.read(buffer)) >= 0) {
                count += read;
                if (count > spec.size) {
                    throw new ImportException("文件实际大小超过清单：" + canonical);
                }
                digest.update(buffer, 0, read);
                out.write(buffer, 0, read);
            }
            out.flush();
        }
        if (count != spec.size) {
            throw new ImportException("文件实际大小与清单不一致：" + canonical);
        }
        return hex(digest.digest());
    }

    private static Map<String, FileSpec> parseManifest(byte[] raw) throws ImportException {
        final JSONObject root;
        try {
            root = new JSONObject(new String(raw, StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new ImportException("manifest.json 不是有效的 JSON");
        }
        requireKeys(root, "manifest", new String[]{
                "format", "version", "profile", "architecture", "entry", "system32", "files"
        });
        if (!"windroid-image".equals(root.opt("format"))) {
            throw new ImportException("不支持的镜像格式（需要 windroid-image）");
        }
        final Object version = root.opt("version");
        if (!(version instanceof Integer) || ((Integer) version) != 1) {
            throw new ImportException("不支持的镜像版本（需要版本 1）");
        }
        if (!PROFILE.equals(root.opt("profile"))) {
            throw new ImportException("不支持的镜像配置（当前仅支持 " + PROFILE + "）");
        }
        if (!"arm64".equals(root.opt("architecture"))) {
            throw new ImportException("不支持的镜像架构（需要 arm64）");
        }
        if (!"Windows/System32/cmd.exe".equals(root.opt("entry"))
                || !"Windows/System32".equals(root.opt("system32"))) {
            throw new ImportException("不支持的入口或 System32 布局");
        }
        final Object filesValue = root.opt("files");
        if (!(filesValue instanceof JSONArray)) {
            throw new ImportException("manifest.files 必须是数组");
        }
        final JSONArray files = (JSONArray) filesValue;
        if (files.length() != CMD_CORE_FILES.length) {
            throw new ImportException("镜像文件数必须为 " + CMD_CORE_FILES.length);
        }
        final Set<String> allowed = new HashSet<String>(Arrays.asList(CMD_CORE_FILES));
        final Map<String, FileSpec> expected = new LinkedHashMap<String, FileSpec>();
        for (int i = 0; i < files.length(); i++) {
            final Object item = files.opt(i);
            if (!(item instanceof JSONObject)) {
                throw new ImportException("manifest.files 的每一项必须是对象");
            }
            final JSONObject object = (JSONObject) item;
            requireKeys(object, "manifest.files[" + i + "]", new String[]{"path", "size", "sha256"});
            final Object pathValue = object.opt("path");
            final Object sizeValue = object.opt("size");
            final Object hashValue = object.opt("sha256");
            if (!(pathValue instanceof String) || !(sizeValue instanceof Integer)
                    || !(hashValue instanceof String)) {
                throw new ImportException("manifest.files[" + i + "] 字段类型无效");
            }
            final String path = (String) pathValue;
            final long size = ((Integer) sizeValue).longValue();
            final String sha256 = (String) hashValue;
            if (!allowed.contains(path)) {
                throw new ImportException("清单包含闭包之外的文件：" + safeName(path));
            }
            if (size <= 0 || size > MAX_FILE_BYTES) {
                throw new ImportException("清单文件大小越界：" + path);
            }
            if (!sha256.matches("[0-9a-f]{64}")) {
                throw new ImportException("清单 SHA-256 格式无效：" + path);
            }
            if (expected.put(path, new FileSpec(path, size, sha256)) != null) {
                throw new ImportException("清单包含重复文件：" + path);
            }
        }
        if (!expected.keySet().equals(allowed)) {
            throw new ImportException("清单未覆盖完整的 " + PROFILE + " 文件集合");
        }
        return expected;
    }

    private static void requireKeys(JSONObject object, String where, String[] required)
            throws ImportException {
        final Set<String> wanted = new HashSet<String>(Arrays.asList(required));
        final Set<String> actual = new HashSet<String>();
        final Iterator<String> keys = object.keys();
        while (keys.hasNext()) {
            actual.add(keys.next());
        }
        if (!actual.equals(wanted)) {
            throw new ImportException(where + " 的字段集合不符合镜像格式");
        }
    }

    /** Restores an interrupted swap and removes orphaned staging state. */
    static void recoverIfNeeded(File filesDir) throws IOException {
        final File root = new File(filesDir, IMAGE_ROOT);
        final File staging = new File(filesDir, STAGING_DIR);
        final File backup = new File(filesDir, BACKUP_DIR);
        if (!root.exists() && backup.exists() && !backup.renameTo(root)) {
            throw new IOException("无法恢复上一次导入的 Windows 镜像");
        }
        if (staging.exists() && !deleteTree(staging)) {
            throw new IOException("无法清理未完成的镜像导入");
        }
        if (root.exists() && backup.exists()) {
            deleteTree(backup);
        }
    }

    private static void commitStaging(File filesDir, File staging)
            throws ImportException, IOException {
        final File root = new File(filesDir, IMAGE_ROOT);
        final File backup = new File(filesDir, BACKUP_DIR);
        if (backup.exists() && !deleteTree(backup)) {
            throw new IOException("无法清理旧的镜像备份");
        }
        final boolean hadRoot = root.exists();
        if (hadRoot && !root.renameTo(backup)) {
            throw new IOException("无法暂存已有的 Windows 目录，导入未改动原目录");
        }
        if (!staging.renameTo(root)) {
            if (hadRoot && !backup.renameTo(root)) {
                throw new IOException("新镜像启用失败，且原目录恢复失败；备份位于 "
                        + backup.getAbsolutePath());
            }
            throw new IOException("无法启用新镜像，已保留原有目录");
        }
        if (backup.exists() && !deleteTree(backup)) {
            Log.w(TAG, "imported image is active but old backup could not be fully removed: " + backup);
        }
    }

    private static void writeState(File filesDir, String label) {
        final File state = new File(filesDir, STATE_FILE);
        final File temporary = new File(filesDir, STATE_FILE + ".tmp");
        try (OutputStream out = new FileOutputStream(temporary)) {
            out.write(label.getBytes(StandardCharsets.UTF_8));
            out.write('\n');
        } catch (IOException e) {
            Log.w(TAG, "cannot write image summary", e);
            return;
        }
        if (!temporary.renameTo(state)) {
            Log.w(TAG, "cannot publish image summary");
            temporary.delete();
        }
    }

    /**
     * Human-readable state for the UI, or null when no Windows tree is present.
     * The probe runner always reads the actual files; this text is display only.
     */
    static String installedSummary(Context context) {
        final File root = new File(context.getFilesDir(), IMAGE_ROOT);
        if (!new File(root, "Windows/System32/cmd.exe").isFile()) {
            return null;
        }
        final File state = new File(context.getFilesDir(), STATE_FILE);
        if (state.isFile() && state.length() > 0 && state.length() <= 1024) {
            try (InputStream in = new FileInputStream(state)) {
                final ByteArrayOutputStream text = new ByteArrayOutputStream();
                final byte[] buffer = new byte[1024];
                int read;
                while ((read = in.read(buffer)) >= 0 && text.size() < 2048) {
                    text.write(buffer, 0, read);
                }
                final String value = new String(text.toByteArray(), StandardCharsets.UTF_8).trim();
                if (!value.isEmpty()) {
                    return value;
                }
            } catch (IOException e) {
                Log.w(TAG, "cannot read image summary", e);
            }
        }
        return "已检测到 files/root/Windows/System32/cmd.exe（手工提供或旧版导入）";
    }

    private static String firstMissing(Set<String> expected, Set<String> seen) {
        for (String path : expected) {
            if (!seen.contains(path)) {
                return path;
            }
        }
        return "unknown";
    }

    private static String safeName(String name) {
        final String cleaned = name.replaceAll("[\\p{Cntrl}]", "?");
        return cleaned.length() > 120 ? cleaned.substring(0, 120) + "…" : cleaned;
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String hex(byte[] bytes) {
        final char[] digits = "0123456789abcdef".toCharArray();
        final char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            final int value = bytes[i] & 0xFF;
            out[i * 2] = digits[value >>> 4];
            out[i * 2 + 1] = digits[value & 0x0F];
        }
        return new String(out);
    }

    /** Deletes a file or a private directory tree; returns false if anything remains. */
    private static boolean deleteTree(File file) {
        if (file == null || !file.exists()) {
            return true;
        }
        if (file.isDirectory()) {
            final File[] children = file.listFiles();
            if (children == null) {
                return false;
            }
            for (File child : children) {
                if (!deleteTree(child)) {
                    return false;
                }
            }
        }
        return file.delete() || !file.exists();
    }
}
