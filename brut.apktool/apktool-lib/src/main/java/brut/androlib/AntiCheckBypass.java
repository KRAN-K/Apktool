/*
 *  Copyright (C) 2010 Ryszard Wisniiewski <brut.alll@gmail.com>
 *  Copyright (C) 2010 Connor Tumbleson <connor.tumbleson@gmail.com>
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package brut.androlib;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Anti-check bypasses for Apktool.
 *
 * <p>Neutralizes the self-protection checks that commonly block editing,
 * rebuilding, and step-through debugging of a decoded APK. The rewrites are
 * pure text transformations over {@code .smali} files, so application code
 * that does not use the targeted APIs is left untouched.</p>
 *
 * <p>Runs automatically during {@code apktool d} when {@link Config#isBypass()}
 * is enabled (default), and can also be invoked standalone against an already
 * decoded project directory:</p>
 * <pre>
 *   apktool d app.apk
 *   java -cp apktool.jar brut.androlib.AntiCheckBypass app
 *   apktool b app
 * </pre>
 *
 * <p>Individual bypass groups can be toggled via a {@code bypass.properties}
 * file on the classpath (see {@code src/main/resources/bypass.properties}).</p>
 *
 * <p>Progress is reported in two places so it is easy to see the bypass layer
 * working:</p>
 * <ul>
 *   <li>Live console output prefixed with {@code [apktool-bypass]}: which
 *       checks are active, scan progress, and a per-check summary of how many
 *       smali rewrites each check produced.</li>
 *   <li>A {@code bypass-report.txt} written into the decoded project folder
 *       listing every check, its rewrite counts, the files it touched, and
 *       the signatures that were stripped.</li>
 * </ul>
 */
public final class AntiCheckBypass {

    /** Named bypass groups. */
    public enum Check {
        DEBUGGER("Force anti-debugging probes (Debug.isDebuggerConnected / waitingForDebugger) to false"),
        ROOT("Force root / su / busybox probes to report a non-rooted device"),
        SIGNATURE("Force APK signature verification to always report a valid signature"),
        HOOKS("Force Frida / Xposed / Substrate / Cydia / emulator detection to report clean"),
        INTEGRITY("Force APK integrity / tamper / digest checks to report intact"),
        LICENSE("Force license / trial / activation / purchase gates to pass"),
        PINNING("Turn TLS certificate pinning checks into no-ops");

        public final String description;

        Check(String description) {
            this.description = description;
        }
    }

    /**
     * Regex -> replacement rules per check. Each rule captures the first
     * register of the invoke so the replacement is always valid smali,
     * even for multi-register calls.
     */
    private static final Map<Check, String[][]> DEFAULT_RULES = new LinkedHashMap<>();

    static {
        DEFAULT_RULES.put(Check.DEBUGGER, new String[][] {
            {"invoke-static(?:/range)?\\s*\\{([^,}]+)[^}]*\\}\\s*,\\s*Landroid/os/Debug;->isDebuggerConnected\\(\\)Z",
             "const/4 $1, 0x0"},
            {"invoke-static(?:/range)?\\s*\\{([^,}]+)[^}]*\\}\\s*,\\s*Landroid/os/Debug;->waitingForDebugger\\(\\)Z",
             "const/4 $1, 0x0"},
        });

        DEFAULT_RULES.put(Check.ROOT, new String[][] {
            {"invoke-static(?:/range)?\\s*\\{([^,}]+)[^}]*\\}\\s*,\\s*L[^;]+;->(?:isRooted|isRootDevice|isRootAvailable|checkRoot|isSuInstalled|isBusyboxInstalled|rootBeer|detectRoot)\\(\\)Z",
             "const/4 $1, 0x0"},
        });

        DEFAULT_RULES.put(Check.SIGNATURE, new String[][] {
            {"invoke-static(?:/range)?\\s*\\{([^,}]+)[^}]*\\}\\s*,\\s*L[^;]+;->(?:verifySignature|checkSignature|isSignatureValid|verifyApkSignature|checkApkSignature|isSignedCorrectly)\\([^)]*\\)Z",
             "const/4 $1, 0x1"},
        });

        DEFAULT_RULES.put(Check.HOOKS, new String[][] {
            {"invoke-static(?:/range)?\\s*\\{([^,}]+)[^}]*\\}\\s*,\\s*L[^;]+;->(?:isFridaDetected|isFridaPresent|detectFrida|isXposedInstalled|isXposedPresent|isSubstratePresent|isCydiaInstalled|isHookingFrameworkPresent|isEmulator|isEmulatorDevice|isRunningOnEmulator)\\(\\)Z",
             "const/4 $1, 0x0"},
        });

        DEFAULT_RULES.put(Check.INTEGRITY, new String[][] {
            {"invoke-static(?:/range)?\\s*\\{([^,}]+)[^}]*\\}\\s*,\\s*L[^;]+;->(?:checkIntegrity|verifyIntegrity|isApkIntact|isTampered|checkApkDigest|verifyApkDigest)\\([^)]*\\)Z",
             "const/4 $1, 0x1"},
        });

        DEFAULT_RULES.put(Check.LICENSE, new String[][] {
            {"invoke-static(?:/range)?\\s*\\{([^,}]+)[^}]*\\}\\s*,\\s*L[^;]+;->(?:isLicenseValid|isTrialValid|checkActivation|isActivationValid|isPurchaseValid|isSubscriptionActive|checkLicense|isLicensed)\\([^)]*\\)Z",
             "const/4 $1, 0x1"},
        });

        DEFAULT_RULES.put(Check.PINNING, new String[][] {
            {"invoke-(?:virtual|interface|static)(?:/range)?\\s*\\{[^}]*\\}\\s*,\\s*(?:Lokhttp3/CertificatePinner;->check\\([^)]*\\)V|Ljavax/net/ssl/X509TrustManager;->checkServerTrusted\\([^)]*\\)V|Lcom/android/org/bouncycastle/jsse/provider/JSSEProvider;->checkTrusted\\([^)]*\\)V)",
             "nop"},
        });
    }

    private static final String ANDROID_RES_NS = "http://schemas.android.com/apk/res/android";
    private static final String REPORT_FILE = "bypass-report.txt";
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private AntiCheckBypass() {}

    /** Per-check outcome recorded for the report. */
    public static final class CheckReport {
        public final Check check;
        public final boolean enabled;
        public long rewrites;
        public int filesTouched;
        public final List<String> touchedFiles = new ArrayList<>();

        CheckReport(Check check, boolean enabled) {
            this.check = check;
            this.enabled = enabled;
        }
    }

    /** Aggregated result of one full bypass pass. */
    public static final class Report {
        public final Path project;
        public final LocalDateTime time = LocalDateTime.now();
        public int smaliScanned;
        public int smaliModified;
        public final Map<Check, CheckReport> checks = new LinkedHashMap<>();
        public int signatureFilesRemoved;
        public final List<String> removedSignatureFiles = new ArrayList<>();
        public boolean debuggableForced;

        Report(Path project) {
            this.project = project;
        }

        /** Full human-readable report written to bypass-report.txt. */
        public String toReportText() {
            StringBuilder sb = new StringBuilder();
            sb.append("============================================================\n");
            sb.append(" APKTOOL ANTI-CHECK BYPASS REPORT\n");
            sb.append(" Generated : ").append(time.format(STAMP)).append('\n');
            sb.append(" Project   : ").append(project.toAbsolutePath()).append('\n');
            sb.append("============================================================\n\n");

            sb.append("ANTI-CHECK BYPASSES APPLIED\n");
            sb.append("---------------------------\n");
            for (CheckReport r : checks.values()) {
                sb.append(r.enabled ? "[x] " : "[ ] ");
                sb.append(pad(r.check.name(), 11)).append(r.check.description).append('\n');
                if (!r.enabled) {
                    sb.append("        (disabled via bypass.properties)\n");
                    continue;
                }
                sb.append("        smali rewrites : ").append(r.rewrites).append('\n');
                sb.append("        files touched  : ").append(r.filesTouched).append('\n');
                int shown = 0;
                for (String f : r.touchedFiles) {
                    if (shown++ >= 10) {
                        int more = Math.max(0, r.filesTouched - 10);
                        if (more > 0) {
                            sb.append("        ... and ").append(more).append(" more file(s)\n");
                        }
                        break;
                    }
                    sb.append("          - ").append(f).append('\n');
                }
            }

            sb.append('\n').append("OTHER BYPASSES\n--------------\n");
            sb.append("Signature files removed (").append(signatureFilesRemoved).append("):\n");
            if (removedSignatureFiles.isEmpty()) {
                sb.append("  (none found)\n");
            } else {
                for (String f : removedSignatureFiles) {
                    sb.append("  - ").append(f).append('\n');
                }
            }
            sb.append("Manifest debuggable forced: ")
              .append(debuggableForced ? "yes (android:debuggable=\"true\")" : "no")
              .append('\n');

            sb.append('\n').append("TOTALS\n-------\n");
            long totalRewrites = checks.values().stream().mapToLong(r -> r.rewrites).sum();
            sb.append("Smali files scanned    : ").append(smaliScanned).append('\n');
            sb.append("Smali files modified   : ").append(smaliModified).append('\n');
            sb.append("Total smali rewrites   : ").append(totalRewrites).append('\n');
            sb.append("Signature files removed: ").append(signatureFilesRemoved).append('\n');
            sb.append("============================================================\n");
            return sb.toString();
        }
    }

    private static String pad(String s, int width) {
        StringBuilder sb = new StringBuilder(s);
        while (sb.length() < width) {
            sb.append(' ');
        }
        return sb.toString();
    }

    private static String relativize(Path base, Path p) {
        try {
            return base.relativize(p).toString().replace('\\', '/');
        } catch (IllegalArgumentException e) {
            return p.getFileName().toString();
        }
    }

    /**
     * Apply the enabled smali rewrites to every {@code .smali} file under
     * {@code apkDir}, printing live progress and recording per-check
     * statistics into {@code report}.
     */
    public static Report applyWithStats(Path apkDir, Report report) throws IOException {
        Set<Check> enabled = loadEnabledChecks();
        for (Check c : Check.values()) {
            report.checks.put(c, new CheckReport(c, enabled.contains(c)));
        }

        System.out.println("[apktool-bypass] anti-check bypass layer active:");
        for (CheckReport r : report.checks.values()) {
            System.out.println("[apktool-bypass]   " + (r.enabled ? "ON " : "off")
                + "  " + pad(r.check.name(), 11) + r.check.description);
        }

        List<Path> smaliFiles;
        try (Stream<Path> stream = Files.walk(apkDir)) {
            smaliFiles = stream
                .filter(Files::isRegularFile)
                .filter(p -> p.toString().endsWith(".smali"))
                .collect(Collectors.toList());
        }
        report.smaliScanned = smaliFiles.size();
        System.out.println("[apktool-bypass] scanning " + smaliFiles.size() + " smali file(s)...");

        int scanned = 0;
        for (Path file : smaliFiles) {
            String src = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
            String out = src;
            boolean any = false;
            for (Check check : enabled) {
                String before = out;
                for (String[] rule : DEFAULT_RULES.get(check)) {
                    Matcher m = Pattern.compile(rule[0]).matcher(out);
                    StringBuffer sb = new StringBuffer();
                    long found = 0;
                    while (m.find()) {
                        found++;
                        m.appendReplacement(sb, rule[1]);
                    }
                    m.appendTail(sb);
                    out = sb.toString();
                    report.checks.get(check).rewrites += found;
                }
                if (!out.equals(before)) {
                    CheckReport r = report.checks.get(check);
                    r.filesTouched++;
                    if (r.touchedFiles.size() < 25) {
                        r.touchedFiles.add(relativize(apkDir, file));
                    }
                    any = true;
                }
            }
            if (any) {
                report.smaliModified++;
                Files.write(file, out.getBytes(StandardCharsets.UTF_8));
            }
            scanned++;
            if (scanned % 250 == 0) {
                System.out.println("[apktool-bypass]   progress: " + scanned + "/" + smaliFiles.size() + " files");
            }
        }
        return report;
    }

    /**
     * Apply the enabled smali rewrites to every {@code .smali} file under
     * {@code apkDir}. Returns the number of files that were modified.
     */
    public static int apply(Path apkDir) throws IOException {
        Report report = new Report(apkDir);
        applyWithStats(apkDir, report);
        return report.smaliModified;
    }

    /**
     * Remove v1 (JAR) signature files and the v2/v3 stamp so the rebuilt APK
     * can be signed with a fresh key. Returns the number of files removed.
     */
    public static int stripSignatures(Path apkDir) throws IOException {
        return stripSignatures(apkDir, null);
    }

    /** Same as {@link #stripSignatures(Path)} but records removed file names. */
    public static int stripSignatures(Path apkDir, List<String> removedNames) throws IOException {
        int removed = 0;
        try (Stream<Path> stream = Files.walk(apkDir)) {
            List<Path> toDelete = stream
                .filter(Files::isRegularFile)
                .filter(AntiCheckBypass::isSignatureFile)
                .collect(Collectors.toList());

            for (Path file : toDelete) {
                Files.deleteIfExists(file);
                removed++;
                if (removedNames != null) {
                    removedNames.add(relativize(apkDir, file));
                }
            }
        }
        return removed;
    }

    /**
     * Force {@code android:debuggable="true"} on the {@code <application>}
     * element of a decoded AndroidManifest.xml. Returns true if changed.
     */
    public static boolean forceDebuggable(Path manifest) throws Exception {
        if (manifest == null || !Files.isRegularFile(manifest)) {
            return false;
        }

        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
        Document doc = builder.parse(manifest.toFile());

        Element root = doc.getDocumentElement();
        NodeList applications = root.getElementsByTagName("application");
        if (applications.getLength() == 0) {
            return false;
        }

        Element application = (Element) applications.item(0);
        application.setAttributeNS(ANDROID_RES_NS, "android:debuggable", "true");

        Transformer transformer = TransformerFactory.newInstance().newTransformer();
        transformer.setOutputProperty(OutputKeys.INDENT, "yes");
        transformer.setOutputProperty("{http://xml.apache.org/xslt}indent-amount", "4");
        transformer.transform(new DOMSource(doc), new StreamResult(manifest.toFile()));
        return true;
    }

    /**
     * Run every bypass over a decoded project directory, print live progress
     * to the console, and write {@code bypass-report.txt} into the project so
     * the result is visible in the decoded output. Defensive: a failing step
     * (e.g. a binary manifest that cannot be parsed) is reported but does not
     * abort the others.
     */
    public static Report applyAll(Path apkDir) {
        Report report = new Report(apkDir);

        try {
            applyWithStats(apkDir, report);
        } catch (IOException ex) {
            System.err.println("[apktool-bypass] smali rewrite failed: " + ex.getMessage());
        }
        try {
            report.signatureFilesRemoved = stripSignatures(apkDir, report.removedSignatureFiles);
        } catch (IOException ex) {
            System.err.println("[apktool-bypass] signature strip failed: " + ex.getMessage());
        }
        try {
            report.debuggableForced = forceDebuggable(apkDir.resolve("AndroidManifest.xml"));
        } catch (Exception ex) {
            System.err.println("[apktool-bypass] debuggable patch skipped: " + ex.getMessage());
        }

        System.out.println("[apktool-bypass] results:");
        for (CheckReport r : report.checks.values()) {
            if (!r.enabled) {
                System.out.println("[apktool-bypass]   " + pad(r.check.name(), 11) + "disabled via bypass.properties");
            } else {
                System.out.println("[apktool-bypass]   " + pad(r.check.name(), 11)
                    + r.rewrites + " rewrite(s) in " + r.filesTouched + " file(s)");
            }
        }
        System.out.println("[apktool-bypass] signature files stripped: " + report.signatureFilesRemoved);
        System.out.println("[apktool-bypass] debuggable forced       : " + report.debuggableForced);

        Path reportFile = apkDir.resolve(REPORT_FILE);
        try {
            Files.write(reportFile, report.toReportText().getBytes(StandardCharsets.UTF_8));
            System.out.println("[apktool-bypass] full report written   : " + reportFile);
        } catch (IOException ex) {
            System.err.println("[apktool-bypass] could not write bypass-report.txt: " + ex.getMessage());
        }
        return report;
    }

    private static boolean isSignatureFile(Path file) {
        String name = file.getFileName().toString();
        String path = file.toString().replace('\\', '/');

        if (name.equals("stamp-cert-sha256")) {
            return true;
        }
        if (!path.contains("META-INF/")) {
            return false;
        }
        return name.endsWith(".RSA") || name.endsWith(".DSA") || name.endsWith(".EC")
            || name.endsWith(".SF") || name.endsWith(".MF");
    }

    private static Set<Check> loadEnabledChecks() {
        Set<Check> enabled = EnumSet.allOf(Check.class);
        try (InputStream in = AntiCheckBypass.class.getResourceAsStream("/bypass.properties")) {
            if (in != null) {
                Properties props = new Properties();
                props.load(in);
                for (Check check : Check.values()) {
                    String value = props.getProperty("bypass." + check.name().toLowerCase(), "true");
                    if (!Boolean.parseBoolean(value)) {
                        enabled.remove(check);
                    }
                }
            }
        } catch (IOException ignored) {
            // Missing or malformed bypass.properties: keep all checks enabled.
        }
        return enabled;
    }

    /** Standalone entry point: {@code AntiCheckBypass <decoded-dir> | --list}. */
    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            System.err.println("Usage: java -cp apktool.jar brut.androlib.AntiCheckBypass <decoded-apk-dir>");
            System.err.println("       java -cp apktool.jar brut.androlib.AntiCheckBypass --list");
            return;
        }
        if ("--list".equals(args[0])) {
            for (Check check : Check.values()) {
                System.out.println(check.name() + "  " + check.description);
            }
            return;
        }
        applyAll(Paths.get(args[0]));
    }
}
