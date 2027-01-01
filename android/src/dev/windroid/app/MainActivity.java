package dev.windroid.app;

import android.app.Activity;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.util.TypedValue;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.IOException;

/**
 * WinDroid runtime probe: a minimal, dependency-free Android activity that
 * runs the packaged wnprobe, wnkernel, wnpe and optional wnrealntdll / wrealimage / wnrealinit executables inside the app and shows
 * the merged result. All use the exact same user-mode path the loader
 * will use: raw ARM64 svc -> seccomp RET_TRAP -> SIGSYS -> ucontext ->
 * SvcTrap; wnkernel serves the real in-process NtKernel through it.
 */
public final class MainActivity extends Activity {
    private static final String TAG = "WinDroidMain";
    private static final int REQUEST_IMPORT_IMAGE = 4097;
    private static final int COLOR_BG = 0xFFF3F5F9;
    private static final int COLOR_CARD = 0xFFFFFFFF;
    private static final int COLOR_INK = 0xFF0F172A;
    private static final int COLOR_MUTED = 0xFF64748B;
    private static final int COLOR_ACCENT = 0xFF1D4ED8;
    private static final int COLOR_OK = 0xFF15803D;
    private static final int COLOR_BAD = 0xFFB91C1C;
    private static final int COLOR_WARN = 0xFFB45309;
    private static final int COLOR_TERMINAL = 0xFF0B1220;
    private static final int COLOR_TERMINAL_TEXT = 0xFFE2E8F0;

    private TextView statusView;
    private TextView summaryView;
    private TextView logView;
    private TextView imageView;
    private Button runButton;
    private Button importButton;
    private boolean running;
    private boolean importing;

    @Override
    @SuppressWarnings("deprecation")
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (getWindow() != null) {
            getWindow().setStatusBarColor(COLOR_BG);
            getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR);
        }
        try {
            ImageImporter.recoverIfNeeded(getFilesDir());
        } catch (IOException e) {
            Log.w(TAG, "image recovery failed", e);
        }
        ScrollView page = new ScrollView(this);
        page.setFillViewport(true);
        page.setBackgroundColor(COLOR_BG);
        page.addView(buildContent());
        setContentView(page);
        runProbe();
    }

    private int dp(float value) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value,
                getResources().getDisplayMetrics()));
    }

    private GradientDrawable rounded(int color, float radiusDp) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(radiusDp));
        return drawable;
    }

    private LinearLayout.LayoutParams verticalParams(int height, int topMarginDp) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, height);
        params.topMargin = dp(topMarginDp);
        return params;
    }

    private View buildContent() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(COLOR_BG);
        root.setPadding(dp(20), dp(18), dp(20), dp(16));
        root.setFitsSystemWindows(true);

        TextView brand = new TextView(this);
        brand.setText("WinDroid");
        brand.setTextColor(COLOR_INK);
        brand.setTextSize(TypedValue.COMPLEX_UNIT_SP, 32);
        brand.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(brand);

        TextView tagline = new TextView(this);
        tagline.setText("Android · 免 root Windows 兼容层");
        tagline.setTextColor(COLOR_MUTED);
        tagline.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        root.addView(tagline, verticalParams(LinearLayout.LayoutParams.WRAP_CONTENT, 2));

        TextView intro = new TextView(this);
        intro.setText("应用内依次运行六个原生阶段：wnprobe 验证 ARM64 svc → seccomp → SIGSYS → 用户态处理器的完整链路；"
                + "wnkernel 再通过同一条链路运行 WinDroid 的用户态 NT 内核 NtKernel，覆盖 PE 导出服务绑定、虚拟内存、事件、节、文件与 NtClose 的统一关闭；"
                + "wnpe 最后加载并进入一个自制的 ARM64 PE32+ 可执行文件，修复 IAT、映射可执行内存，由 PE 内部的导入调用驱动同一套 NtKernel 服务并写入文件。"
                + "若用户在应用私有目录放入自备的 ARM64 ntdll.dll，第四阶段 wnrealntdll 会在内存中改写其系统调用存根、按导出名绑定服务，并用真实 SSN 运行同一组调用；应用本身不分发任何微软二进制。"
                + "若用户把自备的 Windows System32 目录（至少含 cmd.exe、apisetschema.dll 及其导入闭包依赖）放到应用私有目录 system32/，第五阶段 wrealimage 会静态加载真实 cmd.exe 的 API Set、转发导出、基址重定位与 IAT 修复并校验，不执行任何微软代码。"
                + "若用户把自备的 ARM64 Windows 系统目录放到应用私有目录 files/root/（即 Windows/System32 所在目录，需含 ntdll、kernelbase、kernel32、ucrtbase、apisetschema、locale.nls、cmd.exe 及 en-US 资源），第六阶段 wnrealinit 会在应用进程内初始化真实 Windows 加载器路径并运行 cmd.exe，执行 ver 与 dir C:\\ 后干净退出；应用本身不分发任何微软二进制。"
                + "也可以从系统文件选择器导入由自备 Windows 副本生成的精简 .wdimg 镜像：应用会校验清单、逐文件 SHA-256 与大小，全部通过后才替换 files/root/，导入成功会自动重新运行探针。"
                + "整个过程不需要 root。");
        intro.setTextColor(COLOR_INK);
        intro.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        intro.setLineSpacing(dp(3), 1f);
        root.addView(intro, verticalParams(LinearLayout.LayoutParams.WRAP_CONTENT, 12));

        String abi = Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "unknown";
        TextView device = new TextView(this);
        device.setText("设备  " + Build.MANUFACTURER + " " + Build.MODEL + "\n"
                + "系统  Android " + Build.VERSION.RELEASE + " · API " + Build.VERSION.SDK_INT + " · " + abi + "\n"
                + "内核  " + System.getProperty("os.version", "unknown") + "\n"
                + "应用  " + getPackageName() + " v0.7.0");
        device.setTextColor(COLOR_MUTED);
        device.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        device.setLineSpacing(dp(3), 1f);
        device.setBackground(rounded(COLOR_CARD, 16));
        device.setPadding(dp(14), dp(12), dp(14), dp(12));
        root.addView(device, verticalParams(LinearLayout.LayoutParams.WRAP_CONTENT, 14));

        LinearLayout statusCard = new LinearLayout(this);
        statusCard.setOrientation(LinearLayout.VERTICAL);
        statusCard.setBackground(rounded(COLOR_CARD, 16));
        statusCard.setPadding(dp(16), dp(14), dp(16), dp(14));
        statusView = new TextView(this);
        statusView.setText("准备运行");
        statusView.setTextColor(COLOR_INK);
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        statusView.setTypeface(Typeface.DEFAULT_BOLD);
        statusCard.addView(statusView);
        summaryView = new TextView(this);
        summaryView.setText("正在初始化探针");
        summaryView.setTextColor(COLOR_MUTED);
        summaryView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        statusCard.addView(summaryView, verticalParams(LinearLayout.LayoutParams.WRAP_CONTENT, 3));
        root.addView(statusCard, verticalParams(LinearLayout.LayoutParams.WRAP_CONTENT, 14));

        runButton = new Button(this);
        runButton.setText("重新运行探针");
        runButton.setAllCaps(false);
        runButton.setTextColor(Color.WHITE);
        runButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        runButton.setTypeface(Typeface.DEFAULT_BOLD);
        runButton.setBackgroundTintList(ColorStateList.valueOf(COLOR_ACCENT));
        runButton.setOnClickListener(v -> runProbe());
        root.addView(runButton, verticalParams(LinearLayout.LayoutParams.WRAP_CONTENT, 12));

        imageView = new TextView(this);
        imageView.setTextColor(COLOR_INK);
        imageView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        imageView.setLineSpacing(dp(3), 1f);
        imageView.setBackground(rounded(COLOR_CARD, 16));
        imageView.setPadding(dp(14), dp(12), dp(14), dp(12));
        refreshImageLabel();
        root.addView(imageView, verticalParams(LinearLayout.LayoutParams.WRAP_CONTENT, 12));

        importButton = new Button(this);
        importButton.setText("导入精简 Windows 镜像（.wdimg）");
        importButton.setAllCaps(false);
        importButton.setTextColor(Color.WHITE);
        importButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        importButton.setTypeface(Typeface.DEFAULT_BOLD);
        importButton.setBackgroundTintList(ColorStateList.valueOf(COLOR_ACCENT));
        importButton.setOnClickListener(v -> chooseImage());
        root.addView(importButton, verticalParams(LinearLayout.LayoutParams.WRAP_CONTENT, 10));

        TextView logLabel = new TextView(this);
        logLabel.setText("探针输出");
        logLabel.setTextColor(COLOR_MUTED);
        logLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        root.addView(logLabel, verticalParams(LinearLayout.LayoutParams.WRAP_CONTENT, 16));

        logView = new TextView(this);
        logView.setBackground(rounded(COLOR_TERMINAL, 16));
        logView.setPadding(dp(14), dp(12), dp(14), dp(12));
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        logView.setTextColor(COLOR_TERMINAL_TEXT);
        logView.setLineSpacing(dp(2), 1f);
        logView.setTextIsSelectable(true);
        logView.setText("$ libwnprobe_exec.so --app-domain\n$ libwnkernel_exec.so --app-domain\n$ libwnpe_exec.so --app-domain\n$ libwnrealntdll_exec.so --app-domain <files>/ntdll.dll (可选)\n$ libwrealimage_exec.so --app-domain <files>/system32 cmd.exe (可选)\n$ libwnrealinit_exec.so --app-domain <files>/root/Windows/System32 cmd.exe (可选)\n");
        root.addView(logView, verticalParams(LinearLayout.LayoutParams.WRAP_CONTENT, 8));
        return root;
    }

    private void refreshImageLabel() {
        final String installed = ImageImporter.installedSummary(this);
        if (installed == null) {
            imageView.setText("Windows 镜像  未导入\n"
                    + "请选择自备 Windows 生成的 .wdimg（当前支持精简 cmd-core 配置）；"
                    + "未导入时仍可按原方式手工提供 files/root/。");
            imageView.setTextColor(COLOR_MUTED);
        } else {
            imageView.setText("Windows 镜像  已就绪\n" + installed);
            imageView.setTextColor(COLOR_INK);
        }
    }

    private void chooseImage() {
        if (running || importing) {
            return;
        }
        final Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
                "application/octet-stream", "application/zip", "application/x-zip-compressed"
        });
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            startActivityForResult(intent, REQUEST_IMPORT_IMAGE);
        } catch (Exception e) {
            statusView.setText("无法打开文件选择器");
            statusView.setTextColor(COLOR_BAD);
            summaryView.setText(String.valueOf(e.getMessage()));
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_IMPORT_IMAGE || resultCode != RESULT_OK
                || data == null || data.getData() == null) {
            return;
        }
        startImageImport(data.getData());
    }

    private void startImageImport(Uri uri) {
        if (running || importing) {
            return;
        }
        importing = true;
        runButton.setEnabled(false);
        importButton.setEnabled(false);
        statusView.setText("正在导入 Windows 镜像…");
        statusView.setTextColor(COLOR_WARN);
        summaryView.setText("校验清单与逐文件 SHA-256，全部通过后才替换安装目录");
        logView.setText("$ import " + uri + "\n");
        final android.content.Context appContext = getApplicationContext();
        Thread worker = new Thread(() -> {
            try {
                final ImageImporter.Summary summary = ImageImporter.importFrom(appContext, uri,
                        message -> runOnUiThread(() -> {
                            if (importing) {
                                summaryView.setText(message);
                            }
                        }));
                runOnUiThread(() -> {
                    importing = false;
                    runButton.setEnabled(true);
                    importButton.setEnabled(true);
                    refreshImageLabel();
                    logView.setText("$ import " + uri + "\n"
                            + "PASS · SHA-256 verified · files=" + summary.files
                            + " · rawBytes=" + summary.rawBytes + "\n"
                            + "已安装到应用私有目录 files/root/，随后自动重新运行探针。\n");
                    statusView.setText("镜像导入完成");
                    statusView.setTextColor(COLOR_OK);
                    summaryView.setText("已校验 " + summary.files + " 个文件 · "
                            + summary.rawBytes + " 字节 · 正在重新运行探针");
                    runProbe();
                });
            } catch (Throwable t) {
                Log.e(TAG, "image import failed", t);
                runOnUiThread(() -> {
                    importing = false;
                    runButton.setEnabled(true);
                    importButton.setEnabled(true);
                    refreshImageLabel();
                    statusView.setText("镜像导入失败");
                    statusView.setTextColor(COLOR_BAD);
                    final String detail = t.getMessage() != null ? t.getMessage() : t.toString();
                    summaryView.setText("原 files/root/ 未被替换 · " + detail);
                    logView.setText("$ import " + uri + "\nFAIL · " + detail
                            + "\n未启用不完整或未通过校验的镜像。\n");
                });
            }
        }, "windroid-image-import");
        worker.start();
    }

    private void runProbe() {
        if (running || importing) {
            return;
        }
        running = true;
        runButton.setEnabled(false);
        importButton.setEnabled(false);
        statusView.setText("正在运行探针…");
        statusView.setTextColor(COLOR_WARN);
        summaryView.setText("依次执行 wnprobe、wnkernel、wnpe 与可选的 wnrealntdll、wrealimage、wnrealinit 检查");
        logView.setText("$ libwnprobe_exec.so --app-domain\n$ libwnkernel_exec.so --app-domain\n$ libwnpe_exec.so --app-domain\n$ libwnrealntdll_exec.so --app-domain <files>/ntdll.dll (可选)\n$ libwrealimage_exec.so --app-domain <files>/system32 cmd.exe (可选)\n$ libwnrealinit_exec.so --app-domain <files>/root/Windows/System32 cmd.exe (可选)\n\n");
        final android.content.Context appContext = getApplicationContext();
        Thread worker = new Thread(() -> {
            final ProbeRunner.Result result = ProbeRunner.run(appContext);
            runOnUiThread(() -> {
                running = false;
                runButton.setEnabled(true);
                importButton.setEnabled(true);
                logView.setText(result.output);
                if (result.passed) {
                    statusView.setText("ALL PASS");
                    statusView.setTextColor(COLOR_OK);
                    summaryView.setText(result.checks + " 项检查全部通过 · exit=" + result.exitCode
                            + " · " + result.elapsedMs + " ms");
                } else {
                    statusView.setText("FAILED");
                    statusView.setTextColor(COLOR_BAD);
                    summaryView.setText(result.checks + " 项检查 · " + result.failures + " 项失败 · exit="
                            + result.exitCode + " · " + result.elapsedMs + " ms");
                }
            });
        }, "windroid-probe-runner");
        worker.start();
    }
}
