# Anti-Check Bypasses

`brut.androlib.AntiCheckBypass` removes the self-protection checks that commonly
block editing, rebuilding, and step-through debugging of a decoded APK.

## What it does

| Check | Effect |
|---|---|
| `DEBUGGER` | `Debug.isDebuggerConnected()` / `waitingForDebugger()` forced to `false` |
| `ROOT` | Root / su / busybox probes report a non-rooted device |
| `SIGNATURE` | APK signature verification always reports valid |
| `HOOKS` | Frida / Xposed / Substrate / Cydia / emulator detection reports clean |
| `INTEGRITY` | APK integrity / tamper / digest checks report intact |
| `LICENSE` | License / trial / activation / purchase gates pass |
| `PINNING` | TLS certificate pinning checks become no-ops |

It also:
- **strips signatures** (`META-INF/*.RSA|DSA|EC|SF|MF`, `stamp-cert-sha256`) so the
  rebuilt APK can be signed with your own key;
- **forces `android:debuggable="true"`** on the `<application>` element.

## Seeing it work

The bypass layer reports what it did in two ways, both automatic during
`apktool d` (no flag needed):

**1. Live console output** — every check shows as it runs:

```
[apktool-bypass] anti-check bypass layer active:
[apktool-bypass]   ON   DEBUGGER     Force anti-debugging probes ...
[apktool-bypass]   ON   ROOT         Force root / su / busybox probes ...
...
[apktool-bypass] scanning 412 smali file(s)...
[apktool-bypass]   progress: 250/412 files
[apktool-bypass] results:
[apktool-bypass]   DEBUGGER     6 rewrite(s) in 4 file(s)
[apktool-bypass]   ROOT         3 rewrite(s) in 2 file(s)
[apktool-bypass]   SIGNATURE    2 rewrite(s) in 1 file(s)
...
[apktool-bypass] signature files stripped: 5
[apktool-bypass] debuggable forced       : true
[apktool-bypass] full report written   : app/bypass-report.txt
```

**2. `bypass-report.txt` in the decoded project** — a persistent record you can
open from the file browser while debugging. It lists every check (on/off), the
number of smali rewrites each produced, up to 10 sample files per check, the
signature files that were removed, and totals:

```
============================================================
 APKTOOL ANTI-CHECK BYPASS REPORT
 Generated : 2026-12-29 21:04:11
 Project   : /home/pi/apktool-web/projects/clipbox-d5de/src
============================================================

ANTI-CHECK BYPASSES APPLIED
---------------------------
[x] DEBUGGER     Force anti-debugging probes (...)
        smali rewrites : 6
        files touched  : 4
          - smali_classes2/com/example/app/Security.smali
          ...

OTHER BYPASSES
--------------
Signature files removed (5):
  - META-INF/MANIFEST.MF
  - META-INF/CERT.RSA
  ...
Manifest debuggable forced: yes (android:debuggable="true")

TOTALS
-------
Smali files scanned    : 412
Smali files modified   : 9
Total smali rewrites   : 17
Signature files removed: 5
============================================================
```

## Usage

```
apktool d app.apk      # bypasses run automatically, progress on console
apktool b app          # rebuilds clean
```

Run it standalone against an already decoded project (applies the same pass and
writes the report):

```
java -cp apktool.jar brut.androlib.AntiCheckBypass app
```

List the checks:

```
java -cp apktool.jar brut.androlib.AntiCheckBypass --list
```

## Toggling checks

Drop a `bypass.properties` on the classpath (or beside `apktool.jar`) and set any
check to `false`:

```
bypass.debugger=true
bypass.root=true
bypass.signature=true
bypass.hooks=true
bypass.integrity=true
bypass.license=true
bypass.pinning=true
```

Disabled checks appear as `[ ]` in the report and `off` in the console output.

## Notes / limitations

- Rewrites are textual over `.smali`; they target common method names and the
  `invoke-static` form. Instance-method (`invoke-virtual`) boolean checks may need
  manual attention.
- Certificate pinning is neutralized at the call site; a custom `TrustManager` you
  wrote yourself is not rewritten.
- After stripping signatures, re-sign the rebuilt APK (e.g. with `apksigner` or
  `zipalign` + your keystore).
