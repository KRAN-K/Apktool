/*
 *  Copyright (C) 2010 Ryszard Wisniiewski <brut.alll@gmail.com>
 *  Copyright (C) 2010 Connor Tumbleson <connor.tumbleson@gmail.com>
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *       https://www.apache.org/licenses/LICENSE-2.0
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
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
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

    private AntiCheckBypass() {}

    /**
     * Apply the enabled smali rewrites to every {@code .smali} file under
     * {@code apkDir}. Returns the number of files that were modified.
     */
    public static int apply(Path apkDir) throws IOException {
        Set<Check> enabled = loadEnabledChecks();
        int changed = 0;
        try (Stream<Path> stream = Files.walk(apkDir)) {
            List<Path> smaliFiles = stream
                .filter(Files::isRegularFile)
                .filter(p -> p.toString().endsWith(".smali"))
                .collect(Collectors.toList());

            for (Path file : smaliFiles) {
                String src = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
                String out = src;
                for (Check check : enabled) {
                    for (String[] rule : DEFAULT_RULES.get(check)) {
                        out = Pattern.compile(rule[0]).matcher(out).replaceAll(rule[1]);
                    }
                }
                if (!out.equals(src)) {
                    Files.write(file, out.getBytes(StandardCharsets.UTF_8));
                    changed++;
                }
            }
        }
        return changed;
    }

    /**
     * Remove v1 (JAR) signature files and the v2/v3 stamp so the rebuilt APK
     * can be signed with a fresh key. Returns the number of files removed.
     */
    public static int stripSignatures(Path apkDir) throws IOException {
        int removed = 0;
        try (Stream<Path> stream = Files.walk(apkDir)) {
            List<Path> toDelete = stream
                .filter(Files::isRegularFile)
                .filter(AntiCheckBypass::isSignatureFile)
                .collect(Collectors.toList());

            for (Path file : toDelete) {
                Files.deleteIfExists(file);
                removed++;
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
     * Run every bypass over a decoded project directory. Defensive: a failing
     * step (e.g. a binary manifest that cannot be parsed) is reported but does
     * not abort the others.
     */
    public static void applyAll(Path apkDir) {
        int smali = 0;
        int signatures = 0;
        boolean debuggable = false;

        try {
            smali = apply(apkDir);
        } catch (IOException ex) {
            System.err.println("[apktool-bypass] smali rewrite failed: " + ex.getMessage());
        }
        try {
            signatures = stripSignatures(apkDir);
        } catch (IOException ex) {
            System.err.println("[apktool-bypass] signature strip failed: " + ex.getMessage());
        }
        try {
            debuggable = forceDebuggable(apkDir.resolve("AndroidManifest.xml"));
        } catch (Exception ex) {
            System.err.println("[apktool-bypass] debuggable patch skipped: " + ex.getMessage());
        }

        System.out.println("[apktool-bypass] smali files rewritten  : " + smali);
        System.out.println("[apktool-bypass] signature files stripped: " + signatures);
        System.out.println("[apktool-bypass] debuggable forced       : " + debuggable);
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
