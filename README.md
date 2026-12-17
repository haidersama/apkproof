# apkproof

Scan an Android APK for security problems, then **prove** the findings on a live emulator or device.

```
$ apkproof verify app.apk -format html -o report.html
```

Most APK scanners stop at "this looks vulnerable". `apkproof verify` installs the app, tries the attack the finding describes (start the exported activity, query the exported provider, `run-as` the debuggable app, read the logcat output, look in the app's private storage) and marks every finding **confirmed on device**, **not reproduced** or **could not verify**. Findings that did not reproduce are left out of the totals and out of the CI gate, so the report shows what is actually exploitable instead of everything that merely looks suspicious.

* Single static Go binary. No JVM, no jadx, no Docker, no Python for the static scan.
* Never extracts anything to disk. All reads are size-capped, so a hostile APK cannot fill your disk or memory.
* Reports in text, JSON, **SARIF 2.1.0** (GitHub code scanning), and a self-contained **HTML** page, in **English or Arabic** (RTL).
* Findings are mapped to OWASP MASVS groups and CWE IDs.

## Why another APK scanner

I looked at what already exists before building this (December 2026):

| Tool | Language | What it does | What it does not do |
|---|---|---|---|
| [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | Python | Full static and dynamic framework, REST API | Heavy (Docker/Python), false positives are commonly reported, static and dynamic results come as separate reports rather than per-finding proof |
| [APKHunt](https://github.com/Cyber-Buddy/APKHunt) | Go | MASVS static checks | Static only, needs JADX installed, text output |
| [mobilepkg](https://github.com/nao1215/mobilepkg) | Go | Fast in-process manifest/DEX inspection for CI | Static only |
| [mobilegate](https://pkg.go.dev/github.com/prasadnadkarni/mobilegate) | Go | PASS/BLOCKED release gate for CI | Static only, deliberately not a findings report |
| [apkingo](https://github.com/andpalmier/apkingo) | Go | Metadata and VirusTotal/Koodous lookups | Not a vulnerability scanner |

The gap: I could not find an open-source Go tool that checks each static finding against a running device. The closest idea is in commercial scanners that only report issues they can demonstrate. apkproof brings that to a small open-source CLI.

Other things it covers that the tools above do not, as far as I could tell:

* **Weak permission guards**: an exported component "protected" by a custom permission whose `protectionLevel` is `normal` is treated as unprotected.
* **Android 12+ backup rules**: `allowBackup` is only reported when no `dataExtractionRules`/`fullBackupContent` is declared.
* **Publicly known signing keys**: the Android debug certificate and the public AOSP test key.
* **Janus** (v1-only signatures with `minSdk < 26`) and weak/expired signing certificates, read from the v1, v2 and v3 signature blocks.
* **16 KiB page-size alignment** of 64-bit native libraries (Android 15+, required by Google Play).
* **Network security configuration** parsing: cleartext domains and user-CA trust outside `debug-overrides`.
* **Arabic reports** with right-to-left layout.
* **SARIF suppressions**: findings that did not reproduce on the device are written as suppressed SARIF results (with the reason), not as active alerts.

## Install

```
go install github.com/haidersama/apkproof/cmd/apkproof@latest
```

or build from source:

```
git clone https://github.com/haidersama/apkproof && cd apkproof
go build -o apkproof ./cmd/apkproof
```

Go 1.22 or newer. `verify` also needs [`adb`](https://developer.android.com/tools/adb) and a running emulator or device.

## Usage

```
apkproof scan   app.apk                       # static analysis, no device
apkproof verify app.apk                       # static + live proof via adb
apkproof scan   app.apk -format sarif -o apkproof.sarif -fail-on high
apkproof verify app.apk -format html  -lang ar -o report.html
apkproof rules                                # list all rules
```

| Flag | Meaning |
|---|---|
| `-format text\|json\|sarif\|html` | Output format (default `text`) |
| `-o FILE` | Write the report to a file |
| `-lang en\|ar` | Report language |
| `-fail-on LEVEL` | Exit 1 if a finding at that severity or above remains. Not-reproduced findings do not count |
| `-serial ID`, `-adb PATH` | Pick the device / adb binary (`verify`) |
| `-events N` | Random UI events used to exercise the app before the log and storage checks (`verify`, default 400, `-1` disables) |
| `-keep`, `-skip-install` | Leave the app installed / assume it already is (`verify`) |

Exit codes: `0` ok, `1` gate failed, `2` error.

### What `verify` proves

| Rule | Check on the device |
|---|---|
| `APX-M001` debuggable | `run-as <pkg> id` succeeds |
| `APX-M002` backup | installed package flags contain `ALLOW_BACKUP` |
| `APX-M004` exported activity / service / receiver | `am start` / `startservice` / `broadcast` from the adb shell (uid 2000) is accepted |
| `APX-M005` exported provider | `content query` returns rows or reaches the provider code; URIs hard-coded in the app for the same authority are tried too |
| `APX-C009` logging | the app writes log lines while it is exercised |
| `APX-D001` *(runtime only)* | credentials appear in logcat for the app's PID |
| `APX-D002` *(runtime only)* | plaintext credentials in `shared_prefs`, databases or files (needs a rooted emulator, `su`, or a debuggable build) |

Evidence never contains full secrets: values are redacted to the first four and last two characters.

### GitHub Actions

```yaml
- run: go install github.com/haidersama/apkproof/cmd/apkproof@latest
- run: apkproof scan app-release.apk -format sarif -o apkproof.sarif -fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: apkproof.sarif }
```

## How it works

```
APK ──► zip (in memory, capped)
        ├─ AndroidManifest.xml ─► binary XML parser ─► components, permissions, flags
        ├─ classes*.dex ────────► string / type / method / field / class tables
        ├─ res/xml/*.xml ───────► network security config
        ├─ META-INF + signing block ─► v1/v2/v3 certificates
        ├─ lib/**/*.so ─────────► ELF: canary, NX stack, relocations, 16 KiB alignment
        └─ assets, resources.arsc ─► secret patterns
                 │
                 ▼
            static rules ──► findings ──(verify)──► adb: install, probe, monkey, logcat, storage
                                                        │
                                                        ▼
                                      text / JSON / SARIF / HTML (en, ar)
```

Manifest values, class names and file names inside the APK are attacker-controlled. Anything sent to the device shell is validated first (package names against the Android grammar, other tokens against a strict allow-list and single-quoted), and everything printed to a terminal has control characters removed. HTML output is escaped.

## Limitations (please read)

* **The DEX analysis is table-based, not bytecode-based.** It knows which methods, fields, classes and string constants exist in the app, not which code path uses them, so library code can trigger rules such as weak crypto or `Runtime.exec`. That is why those findings carry lower confidence. Bytecode and data-flow analysis is the main roadmap item.
* **The dynamic checks have been tested against scripted `adb` output, not yet against a real emulator.** The static scanner has been run on real Gradle-built APKs. Expect to adjust the output parsing for specific Android versions and report what you find.
* `verify` exercises the app with random UI events. It will not log in or reach screens behind authentication, so the log and storage checks only see what the app does on its own. A "not reproduced" result is not proof the app is safe.
* Store bundles (XAPK, bundletool `.apks` and other zips of split APKs) are scanned through their base APK, with the splits' code, native libraries and assets merged in. `verify` cannot install a bundle yet: install it with `adb install-multiple` and pass `-skip-install`.
* In an obfuscated app, class names no longer show which code is a library, so a custom TLS validator in a renamed class is reported at low severity with a note to check it by hand.
* No iOS, no AAB, no network traffic interception yet.
* A scanner finds known patterns. It does not replace a manual review.

## Roadmap

The full plan, with reasoning, sizes and risks, is in [ROADMAP.md](ROADMAP.md). The short version:

* **v0.2, trustworthy:** run `verify` against real emulators in CI on several Android versions, baseline/waiver files, MASVS and MASTG mapping, a coverage report.
* **v0.3, understand the code:** bytecode call-site analysis so findings are attributed to app code instead of libraries.
* **v0.4, prove more:** App Links verification, mitmproxy traffic capture, scripted login flows, opt-in read-only Firebase checks.
* **v0.5, supply chain:** CycloneDX SBOM from the APK, known-vulnerability lookup, rule packs.

## Legal

Only analyse apps you own or are authorised to test.

## License

MIT
