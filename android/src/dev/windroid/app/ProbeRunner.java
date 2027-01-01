package dev.windroid.app;

import android.content.Context;
import android.os.Build;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * Runs six packaged native probe executables as child processes of the app and
 * captures their stdout:
 *
 *   stage 1/6  wnprobe   - raw ARM64 svc -> seccomp RET_TRAP -> SIGSYS ->
 *                          ucontext -> TrapFrame (the bare trap path).
 *   stage 2/6  wnkernel  - the real in-process NtKernel driven through that same
 *                          path: PE-derived NT service numbers, virtual memory,
 *                          manual-reset events, sections, files and NtClose.
 *   stage 3/6  wnpe      - loads a self-made ARM64 PE32+ executable, resolves
 *                          its IAT against synthetic ntdll.dll and enters the
 *                          PE entry point; the guest's own imported-service
 *                          calls reach NtKernel through the SIGSYS path.
 *   stage 4/6  wnrealntdll - optional: if the user placed ntdll.dll in the app's
 *                          files directory, parses it, rewrites its syscall
 *                          stubs in memory to the gate shape, binds services by
 *                          export name and runs the self-made hello_real PE on
 *                          the real image's SSNs. No Microsoft binary is shipped.
 *   stage 5/6  wrealimage - optional: if the user placed cmd.exe and its
 *                          dependencies (plus apisetschema.dll) in
 *                          files/system32, statically loads the real ARM64
 *                          cmd.exe import closure: API Set resolution, forwarded
 *                          exports, base relocations and IAT patching. No
 *                          Windows code is executed and nothing is shipped.
 *   stage 6/6  wnrealinit - optional: loads the real ARM64 ntdll, kernelbase,
 *                          kernel32, ucrtbase and cmd.exe into WinDroid's
 *                          user-mode NT kernel and runs the real cmd.exe
 *                          in-process to execute `ver` and `dir C:\`.
 *
 * The executables are stored in the APK's native library directory as
 * libwnprobe_exec.so, libwnkernel_exec.so, libwnpe_exec.so,
 * libwnrealntdll_exec.so, libwrealimage_exec.so and libwnrealinit_exec.so so that Android
 * extracts them as executable files (app data directories are W^X-protected
 * since Android 10).
 */
final class ProbeRunner {
    static final String TAG = "WinDroidProbe";
    static final String REPORT_FILE = "probe-report.txt";
    private static final int TIMEOUT_SECONDS = 90;

    /** Native probe executables in the order they are run. */
    private static final String[] EXECUTABLES = {
            "libwnprobe_exec.so",
            "libwnkernel_exec.so",
            "libwnpe_exec.so",
            "libwnrealntdll_exec.so",
            "libwrealimage_exec.so",
            "libwnrealinit_exec.so",
    };

    private static final String[] STAGE_TITLES = {
            "stage 1/6: wnprobe - raw ARM64 svc -> seccomp SIGSYS -> TrapFrame",
            "stage 2/6: wnkernel - real NtKernel through the SIGSYS path (virtual memory, sync, sections, files, NtClose)",
            "stage 3/6: wnpe - load and run an ARM64 PE32+ through PeExecutable + NtKernel (IAT, mmap RX, entry, file output)",
            "stage 4/6: wnrealntdll - optional user-supplied real ntdll.dll: gate rewrite, export binding, hello_real PE run",
            "stage 5/6: wrealimage - optional user-supplied Windows System32 dir: static API Set / forwarder / relocation / IAT loader validation (no Windows code executed)",
            "stage 6/6: wnrealinit - optional user-supplied Windows tree: real ntdll + kernelbase + kernel32 + ucrtbase + cmd.exe, run `ver` and `dir C:\\` in-process",
    };

    static final class Result {
        String output = "";
        int exitCode = -1;
        int checks = 0;
        int failures = 0;
        boolean passed = false;
        long elapsedMs = 0;
    }

    private static final class Stage {
        String output = "";
        int exitCode = -1;
        int checks = 0;
        int failures = 0;
        boolean passed = false;
    }

    private ProbeRunner() {
    }

    static Result run(Context context) {
        final Result result = new Result();
        final long startedAt = System.currentTimeMillis();
        final StringBuilder log = new StringBuilder();
        boolean allStagesPassed = true;
        result.exitCode = 0;

        for (int i = 0; i < EXECUTABLES.length; i++) {
            final Stage stage;
            final File rootTree = new File(context.getFilesDir(), "root");
            final File treeSystem32 = new File(rootTree, "Windows/System32");
            final File legacySystem32 = new File(context.getFilesDir(), "system32");
            if (i == 3) {
                final File treeNtdll = new File(treeSystem32, "ntdll.dll");
                final File ntdll = treeNtdll.isFile() ? treeNtdll : new File(context.getFilesDir(), "ntdll.dll");
                stage = runStage(context, EXECUTABLES[i],
                        ntdll.getAbsolutePath());
            } else if (i == 4) {
                final File system32 = new File(legacySystem32, "cmd.exe").isFile()
                        ? legacySystem32 : treeSystem32;
                if (new File(system32, "cmd.exe").isFile()) {
                    stage = runStage(context, EXECUTABLES[i], system32.getAbsolutePath(), "cmd.exe");
                } else {
                    stage = new Stage();
                    stage.exitCode = 0;
                    stage.passed = true;
                    stage.output = "SKIP (system32/cmd.exe not provided; optional real-image static loader not run)\n";
                }
            } else if (i == 5) {
                if (new File(treeSystem32, "cmd.exe").isFile()) {
                    stage = runStage(context, EXECUTABLES[i], treeSystem32.getAbsolutePath(), "cmd.exe");
                } else {
                    stage = new Stage();
                    stage.exitCode = 0;
                    stage.passed = true;
                    stage.output = "SKIP (files/root/Windows/System32/cmd.exe not provided; optional real cmd.exe execution not run)\n";
                }
            } else {
                stage = runStage(context, EXECUTABLES[i]);
            }
            log.append("==== ").append(STAGE_TITLES[i]).append(" ====\n");
            log.append(stage.output);
            if (!stage.output.endsWith("\n")) {
                log.append('\n');
            }
            result.checks += stage.checks;
            result.failures += stage.failures;
            if (!stage.passed) {
                allStagesPassed = false;
            }
            if (stage.exitCode != 0) {
                // Any failing stage makes the merged run fail with its exit code.
                result.exitCode = stage.exitCode;
            }
            Log.i(TAG, String.format(Locale.US, "stage %s: %s checks=%d failures=%d exit=%d",
                    EXECUTABLES[i], stage.passed ? "PASS" : "FAIL", stage.checks, stage.failures,
                    stage.exitCode));
        }

        result.output = log.toString();
        result.passed = allStagesPassed && result.exitCode == 0 && result.checks > 0
                && result.failures == 0;
        result.elapsedMs = System.currentTimeMillis() - startedAt;

        for (String line : result.output.split("\n")) {
            Log.i(TAG, line);
        }
        Log.i(TAG, String.format(Locale.US, "RESULT %s checks=%d failures=%d exit=%d elapsedMs=%d",
                result.passed ? "PASS" : "FAIL", result.checks, result.failures, result.exitCode,
                result.elapsedMs));
        writeReport(context, result);
        return result;
    }

    private static Stage runStage(Context context, String exeName, String... extraArgs) {
        final Stage stage = new Stage();
        final StringBuilder log = new StringBuilder();
        final File exe = new File(context.getApplicationInfo().nativeLibraryDir, exeName);
        log.append("$ ").append(exe.getAbsolutePath()).append(" --app-domain");
        for (String arg : extraArgs) {
            log.append(' ').append(arg);
        }
        log.append('\n');
        Log.i(TAG, "runner: exe=" + exe.getAbsolutePath() + " exists=" + exe.exists()
                + " canExecute=" + exe.canExecute());

        Process process = null;
        try {
            if (!exe.isFile()) {
                throw new IOException("probe executable not found: " + exe.getAbsolutePath());
            }
            // --app-domain: all probes skip app-domain-unsafe parent-side raw
            // syscalls, because an app process inherits the zygote seccomp
            // filter. Inside the probe the SIGSYS handler is installed before
            // any trapped syscall is made.
            String[] command = new String[2 + extraArgs.length];
            command[0] = exe.getAbsolutePath();
            command[1] = "--app-domain";
            System.arraycopy(extraArgs, 0, command, 2, extraArgs.length);
            ProcessBuilder builder = new ProcessBuilder(command);
            builder.redirectErrorStream(true);
            builder.directory(context.getFilesDir());
            process = builder.start();
            final Process running = process;
            final StringBuilder captured = new StringBuilder();
            Thread reader = new Thread(() -> {
                try (BufferedReader in = new BufferedReader(
                        new InputStreamReader(running.getInputStream(), StandardCharsets.UTF_8))) {
                    char[] buffer = new char[4096];
                    int count;
                    while ((count = in.read(buffer)) >= 0) {
                        captured.append(buffer, 0, count);
                    }
                } catch (IOException e) {
                    captured.append("\n[runner] read failed: ").append(e).append('\n');
                }
            }, "windroid-probe-reader");
            reader.setDaemon(true);
            reader.start();

            boolean finished = process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                process.waitFor(2, TimeUnit.SECONDS);
                captured.append("\n[runner] TIMEOUT after ").append(TIMEOUT_SECONDS).append("s\n");
            }
            reader.join(2000);
            stage.exitCode = finished && process.isAlive() == false ? process.exitValue() : -999;
            log.append(captured);
        } catch (Throwable t) {
            stage.exitCode = -1;
            log.append("[runner] ").append(t).append('\n');
            Log.e(TAG, "runner failed", t);
        } finally {
            if (process != null) {
                process.destroy();
            }
        }

        stage.output = log.toString();
        for (String line : stage.output.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("[PASS] ")) {
                stage.checks++;
            } else if (trimmed.startsWith("[FAIL] ")) {
                stage.checks++;
                stage.failures++;
            }
        }
        if (stage.output.contains("result: PASS")) {
            stage.checks++;
        } else if (stage.output.contains("result: FAIL")) {
            stage.checks++;
            stage.failures++;
        }
        final boolean skipped = stage.exitCode == 0 && stage.checks == 0 && stage.failures == 0
                && stage.output.contains("SKIP (");
        stage.passed = skipped || (stage.exitCode == 0 && stage.checks > 0 && stage.failures == 0
                && (stage.output.contains("ALL PASS") || stage.output.contains("result: PASS"))
                && !stage.output.contains("FAILED (") && !stage.output.contains("result: FAIL"));
        return stage;
    }

    private static void writeReport(Context context, Result result) {
        File report = new File(context.getFilesDir(), REPORT_FILE);
        StringBuilder text = new StringBuilder();
        text.append("WinDroid runtime probe report\n");
        text.append("time=").append(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date())).append('\n');
        text.append("device=").append(Build.MANUFACTURER).append(' ').append(Build.MODEL).append('\n');
        text.append("android=").append(Build.VERSION.RELEASE).append(" api=").append(Build.VERSION.SDK_INT).append('\n');
        text.append("abi=").append(Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "unknown").append('\n');
        text.append("kernel=").append(System.getProperty("os.version", "unknown")).append('\n');
        text.append("package=").append(context.getPackageName()).append('\n');
        text.append(String.format(Locale.US, "result=%s checks=%d failures=%d exit=%d elapsedMs=%d%n",
                result.passed ? "PASS" : "FAIL", result.checks, result.failures, result.exitCode,
                result.elapsedMs));
        text.append("-----\n");
        text.append(result.output);
        try (OutputStreamWriter writer = new OutputStreamWriter(
                new FileOutputStream(report, false), StandardCharsets.UTF_8)) {
            writer.write(text.toString());
        } catch (IOException e) {
            Log.e(TAG, "cannot write " + report, e);
        }
    }
}
