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

## Usage

```
apktool d app.apk
java -cp apktool.jar brut.androlib.AntiCheckBypass app
apktool b app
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

## Notes / limitations

- Rewrites are textual over `.smali`; they target common method names and the
  `invoke-static` form. Instance-method (`invoke-virtual`) boolean checks may need
  manual attention.
- Certificate pinning is neutralized at the call site; a custom `TrustManager` you
  wrote yourself is not rewritten.
- After stripping signatures, re-sign the rebuilt APK (e.g. with `apksigner` or
  `zipalign` + your keystore).
