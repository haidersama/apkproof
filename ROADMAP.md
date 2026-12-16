# apkproof roadmap

Last updated: 2026-12-13. This is a plan, not a promise. Items move, shrink or get dropped when real use shows they are wrong.

## The rule for adding anything

apkproof's one real differentiator is **verify-by-exploit**: a static finding is only worth reporting loudly if it can be reproduced on a device, and a finding that did not reproduce must not fail your build.

Every roadmap item has to do at least one of these:

1. **Raise precision** (fewer false positives from static analysis).
2. **Add proof** (a new kind of finding that can be confirmed or refuted by actually trying it).
3. **Remove a blocker** that stops people using the tool at all (inputs, CI, reporting).

A feature that only adds more unverified findings makes the tool noisier and moves it toward the tools it was built to improve on. Those are rejected.

## Where things stand (v0.1)

* 32 rules across manifest, signing, code, native libraries and runtime.
* Five rules can be proven on a device: debuggable (M001), backup (M002), exported components (M004), exported providers (M005), log leaks (C009), plus runtime-only log and storage checks (D001, D002).
* Table-based DEX analysis (strings, types, methods, fields, classes). No bytecode walking.
* The on-device checks have been tested only against scripted `adb` output. **This is the biggest known weakness and the first thing on this list.**

---

## Phase 1, v0.2: make it trustworthy

Goal: someone who is not the author can run `apkproof verify` on a real emulator and trust the result.

- [ ] **Real-emulator CI.** Run `verify` against an emulator in GitHub Actions on at least two Android versions, using an intentionally vulnerable app as the fixture (for example DIVA, or the OWASP MASTG reference apps). Assert on the verdicts, not just "it did not crash". This is where parsing bugs in `dumpsys`, `am` and `content` output will show up. *Size: M.*
- [ ] **Android-version matrix.** `am`, `dumpsys package` and `content query` output differs between releases, and Android 16 added intent-redirection hardening that changes what an exploit attempt can do ([Android 16 summary](https://developer.android.com/about/versions/16/summary?hl=en)). Record per-version golden outputs and run the judges against them. *Size: M.*
- [ ] **Baseline and waiver files.** A `.apkproof.yml` (or JSON) with accepted findings, each with a reason and an expiry date, so CI only fails on new problems. *Size: S.*
- [ ] **MASVS/MASTG mapping.** Rules already carry a MASVS category. OWASP MASTG v2.0 (released 30 June 2026) restructured testing into a chain of control, weakness (MASWE), test and demo, and each test has a type such as static, dynamic, code or manual ([NowSecure summary](https://www.nowsecure.com/?p=32114), [MASTG releases](https://github.com/OWASP/mastg/releases)). Map each rule to MASWE and MASTG test IDs and emit them in JSON and SARIF taxonomies. *Size: M.*
- [ ] **Coverage report.** Print which MASTG tests apkproof covered, which it skipped and why (needs login, needs bytecode, manual only). An honest "we did not test this" list is more useful than a clean report that implies everything passed. *Size: M. Depends on the mapping above.*
- [ ] **Rule tests as data.** Move rule fixtures to a table of `(manifest/dex snippet, expected rule IDs)` so adding a rule always adds a test. *Size: S.*
- [ ] **Release binaries.** Tagged releases with checksums for Linux, macOS and Windows, built in CI. *Size: S.*

## Phase 2, v0.3: understand the code

Goal: stop blaming the app for what a library does.

Today a weak-crypto string anywhere in the DEX tables fires the rule, including inside third-party SDKs. That is why those findings carry low confidence.

- [ ] **Bytecode walking.** Parse code items and walk `const-string`, `invoke-*` and `new-instance` sites, so a finding can say "called from `com.example.app.Foo.bar`" instead of "exists somewhere". *Size: L.*
- [ ] **App code versus library code.** Attribute each class to the app (by package prefix from the manifest, plus heuristics) or to a known library, and lower confidence or suppress for library-only hits. *Size: M. Depends on bytecode walking.*
- [ ] **Targeted backward search, not whole-program taint.** FlowDroid-style whole-app taint analysis is accurate when it works but heavy, and an independent comparison of the main open-source taint tools found accuracy problems in all of them ([Zhang et al., TSE 2021](https://people.ece.ubc.ca/mjulia/publications/Analyzing_Android_Taint_Analysis_Tools_TSE_2021.pdf)). A search-based approach that starts from the sink call and searches backwards through the bytecode is cheaper ([BackDroid](https://www.github.com/VPRLab/BackDroid)). That fits a single Go binary much better than shipping a Java analysis framework. Start with a small number of sinks, not general taint. *Size: L. High risk: scope it tightly or it will never finish.*
- [ ] **New code rules that need bytecode to be accurate:**
  - empty or accept-all `TrustManager` and `HostnameVerifier` implementations (replaces the current string-based C006 guess)
  - `addJavascriptInterface` on a WebView that loads attacker-influenced URLs
  - mutable `PendingIntent` and implicit intents carrying sensitive extras
  - exported components that pass an incoming `Intent` extra straight to `startActivity` (intent redirection)
  - hardcoded keys or IVs actually passed to `SecretKeySpec` or `IvParameterSpec`, not just present as strings
- [ ] **Library fingerprinting.** Identify bundled SDKs and versions from package names, `META-INF/*.version` files and embedded strings. Needed for the supply-chain phase and also useful here. *Size: M.*

## Phase 3, v0.4: prove more things

Goal: grow the set of findings that can be confirmed, which is the part no other tool does.

- [ ] **App Links verification, static plus on-device.** M010 today only says "deep link without verification". Extend it: fetch `https://<host>/.well-known/assetlinks.json` for each declared host and compare its SHA-256 fingerprints with the certificate apkproof already parses; flag redirects, which break verification ([Android troubleshooting guide](https://developer.android.com/training/app-links/troubleshoot)). Then confirm on the emulator with `pm verify-app-links --re-verify` and `pm get-app-links` ([Verify App Links](https://developer.android.com/training/app-links/verify-applinks)). Android 17 adds `am start --debug-link` for diagnosing link resolution, which could replace parsing. *Size: M. The network fetch must be opt-in.*
- [ ] **Network traffic capture with mitmproxy.** Run the exercised app through a proxy on the emulator and confirm: cleartext requests actually sent (proves M003 and C002), secrets or tokens in query strings, and certificate-validation bypasses. Caveat from practice: apps targeting modern SDKs ignore user-installed CAs, so this needs a system CA on a writable-system emulator image ([Approov walkthrough](https://approov.io/blog/how-to-mitm-attack-the-api-of-an-android-app), [EFF write-up](https://www.eff.org/deeplinks/2022/04/mobile-mitm-intercepting-your-android-app-traffic-go)), and some SDK traffic still will not be visible ([example](https://www.github.com/ddxv/mobile-network-traffic)). Treat "no traffic seen" as not reproduced, never as safe. *Size: L.*
- [ ] **Scripted flows for authenticated testing.** Random monkey events cannot log in. Add a small flow file (tap, type, wait, assert, using `uiautomator dump` and `input`) so a human records the login once and `verify` replays it with test credentials passed through the environment, never stored in the file. Research on LLM-driven exploration reports meaningful coverage gains but also cost and reliability problems ([DroidAgent](https://arxiv.org/pdf/2311.08649v1.pdf), [LLM-Explorer](https://arxiv.org/html/2505.10593v1), [CovAgent](https://arxiv.org/html/2601.21253)), and a 2026 study concludes LLMs work best as supporting guides to security testing, not standalone testers ([Łabęda and Sepczuk](https://www.mdpi.com/2079-9292/15/10/2106)). So: deterministic recorded flows first, an LLM only as an optional helper later. *Size: M.*
- [ ] **Firebase active checks, strictly opt-in and read-only.** C011 only reports that a Firebase URL exists. Public research found thousands of Play apps leaking data through Firebase misconfiguration (Comparitech scanned 515,735 apps and found 4,282 leaking, [SecurityWeek](https://www.securityweek.com/thousands-android-apps-leak-data-due-firebase-misconfigurations/amp/)), and existing scanners extract the project ID and API key from the APK and probe the database, storage, auth and Remote Config endpoints ([Trail of Bits firebase-apk-scanner](https://trailofbits.com/skills/firebase-apk-scanner/)). apkproof could do the same extraction offline and confirm with a single unauthenticated read request. **Rules for this feature:** off by default behind an explicit flag, GET requests only, no account creation, no writes, and a loud warning that it contacts a third-party backend. Those scanners create test data in the target, and apkproof should not. *Size: M. See the risks section.*
- [ ] **Storage and backup verification extended.** Check `allowBackup` with a real `adb backup` or `bmgr` run where the Android version allows it, and look for world-readable files and databases created by the exercised app. *Size: S/M.*

## Phase 4, v0.5: supply chain and reporting

- [ ] **SBOM from the APK.** Emit CycloneDX listing the libraries and native components found in the binary. Build-time tools see only what was declared; the MASTG guidance itself says to scan dependencies in the build, not the APK ([MASTG-TECH-0131](https://mas.owasp.org/MASTG/techniques/android/MASTG-TECH-0131.html)), and some enterprise scanners refuse raw APKs for the same reason ([Sonatype support](https://support.sonatype.com/hc/en-us/articles/360000387687)). Commercial products already do binary-level mobile SBOMs ([NowSecure](https://www.nowsecure.com/solutions/by-need/dynamic-mobile-sbom/), [Appknox](https://cybersectools.com/tools/appknox-sbom.md)). A free, offline, single-binary version is a real gap. *Size: L. Depends on library fingerprinting.*
- [ ] **Known-vulnerability lookup.** Match fingerprinted libraries against the OSV database, with an offline snapshot option so it works without network. Be conservative: report "version X matched, vulnerable code reachability unknown". Emit OpenVEX statements for what the user has reviewed; at least one other tool (droidsaw, in Rust) already appears to emit OpenVEX and CycloneDX VEX for native libraries. *Size: L.*
- [ ] **Native library version detection.** Read version strings from `.so` files (OpenSSL, libcurl, zlib, SQLite and so on) for the same lookup. *Size: M.*
- [ ] **Reports.** Fuller Arabic coverage (every string, including evidence labels), PDF export for people who need to hand a document to a client, and a diff mode that compares two scans of the same app. *Size: M.*
- [ ] **Rule packs.** Let teams add rules from a YAML file (string or manifest-attribute match, severity, CWE, MASVS ID) without recompiling, with the rule's `verify` step optional. *Size: M.*

## Later, and only if there is demand

* **AAB and split APKs.** XAPK, `.apks` and other zips of split APKs are now scanned through their base APK with the splits merged in (added after the first real-app scan, where an XAPK would not open). Still to do: accept `.aab` directly, pulled split sets as a folder, and installing a bundle in `verify` with `install-multiple`. MobSF already converts XAPK, split APK and AAB inputs to a base APK first ([MobSF static analysis notes](https://www.greptile.com/grepository/mobsf/mobile-security-framework-mobsf/docs/android-static-analysis)), so this is catching up, not leading. *Size: M.*
* **Optional Frida plugin.** Pinning and root-detection bypass, and runtime hooks for crypto and keystore use, as a separate opt-in module so the core stays one dependency-free binary. Frida needs a server binary on the device and a Python or Node client, which goes against the single-binary goal. Also, defeating pinning is a testing aid that must be used only on apps you are authorised to test. *Size: L.*
* **LLM-assisted triage.** Explain a finding, suggest a fix, or help write a login flow. Local or user-supplied model only, with no APK content sent anywhere by default. Never allowed to change a verdict: a verdict comes from a probe, not from a model. *Size: M.*
* **iOS (IPA).** A different platform with different tooling (code signing and sandboxing limit automation, [source](https://thesis.unipd.it/handle/20.500.12608/98450)). Probably a separate project that shares the report and rule format, not a feature of this one.

## Non-goals

* Malware classification or family detection.
* Deobfuscation, unpacking packed apps, or repackaging and re-signing APKs.
* Generating weaponised exploits. The `verify` step proves reachability with the smallest harmless probe (start a component, run a read-only query) and stops.
* Anything that writes to or modifies a remote backend.
* Replacing a manual penetration test.

## Honest risks

This section exists so the plan gets challenged.

1. **MobSF is the incumbent.** Most people will not switch for a small precision gain. The only reason to exist is that "confirmed on a device" is more useful in CI than "might be vulnerable". If real-emulator CI (phase 1) shows the verifier is flaky across Android versions, the differentiator is gone and the project should say so.
2. **A verifier can produce false comfort.** "Not reproduced" currently means "this probe did not work in this run", which is not "safe". Reports already say so; every new verifier must keep saying it.
3. **Random exercise is shallow.** Most real apps hide the interesting behaviour behind login. Until scripted flows exist, the runtime checks only see unauthenticated behaviour.
4. **Bytecode analysis is a time sink.** It is the item most likely to eat months. Ship it in small slices (call-site attribution first, a few sinks second) and cut it off if precision does not improve.
5. **Active network checks can cross a legal line.** Firebase and App Links checks contact servers that may belong to someone else. They stay opt-in, read-only, rate-limited, and documented. The README already says to analyse only apps you own or are authorised to test, and the code should make the unsafe path harder to take by accident.
6. **Moving target.** Android 16 and 17 change app-link handling and intent behaviour, and 16 KiB page support. Rules written against today's behaviour will need updating every release. The version-matrix CI in phase 1 is what keeps this manageable.

## Suggested order if time is short

1. Real-emulator CI and the version matrix.
2. Baseline file and MASTG mapping.
3. App Links verification (small, uses code that already exists, adds a new provable finding).
4. Scripted login flows.
5. Bytecode call-site attribution.
6. SBOM and OSV lookup.

## Sources

* [OWASP MASTG releases](https://github.com/OWASP/mastg/releases) and [NowSecure on MASTG v2.0](https://www.nowsecure.com/?p=32114)
* [Android 16 behaviour changes summary](https://developer.android.com/about/versions/16/summary?hl=en)
* [Android App Links: verify](https://developer.android.com/training/app-links/verify-applinks) and [troubleshoot](https://developer.android.com/training/app-links/troubleshoot)
* [Trail of Bits firebase-apk-scanner](https://trailofbits.com/skills/firebase-apk-scanner/) and [SecurityWeek on Firebase leaks](https://www.securityweek.com/thousands-android-apps-leak-data-due-firebase-misconfigurations/amp/)
* [MASTG-TECH-0131 (SCA at build time)](https://mas.owasp.org/MASTG/techniques/android/MASTG-TECH-0131.html), [NowSecure mobile SBOM](https://www.nowsecure.com/solutions/by-need/dynamic-mobile-sbom/)
* [Analyzing Android taint analysis tools (TSE 2021)](https://people.ece.ubc.ca/mjulia/publications/Analyzing_Android_Taint_Analysis_Tools_TSE_2021.pdf), [BackDroid](https://www.github.com/VPRLab/BackDroid)
* [DroidAgent](https://arxiv.org/pdf/2311.08649v1.pdf), [LLM-Explorer](https://arxiv.org/html/2505.10593v1), [CovAgent](https://arxiv.org/html/2601.21253), [LLM-guided DAST study](https://www.mdpi.com/2079-9292/15/10/2106)
* [Approov: MITM an Android app's API](https://approov.io/blog/how-to-mitm-attack-the-api-of-an-android-app), [EFF: mobile MITM](https://www.eff.org/deeplinks/2022/04/mobile-mitm-intercepting-your-android-app-traffic-go)
* [MobSF static analysis notes](https://www.greptile.com/grepository/mobsf/mobile-security-framework-mobsf/docs/android-static-analysis)
