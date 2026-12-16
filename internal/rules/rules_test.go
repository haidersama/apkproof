package rules_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/haidersama/apkproof/internal/apk"
	"github.com/haidersama/apkproof/internal/fixture"
	"github.com/haidersama/apkproof/internal/model"
	"github.com/haidersama/apkproof/internal/rules"
)

// vulnManifest is modelled on the structure of deliberately vulnerable
// training apps such as DIVA.
const vulnManifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vuln.demo">
  <uses-sdk android:minSdkVersion="15" android:targetSdkVersion="23"/>
  <uses-permission android:name="android.permission.READ_SMS"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <permission android:name="com.vuln.demo.WEAK" android:protectionLevel="0"/>
  <permission android:name="com.vuln.demo.STRONG" android:protectionLevel="2"/>
  <application android:allowBackup="true" android:debuggable="true">
    <activity android:name=".MainActivity">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <activity android:name=".PrivateActivity"/>
    <activity android:name=".ApiCredsActivity">
      <intent-filter>
        <action android:name="com.vuln.demo.action.VIEW_CREDS"/>
        <category android:name="android.intent.category.DEFAULT"/>
      </intent-filter>
    </activity>
    <activity android:name=".GuardedActivity" android:exported="true" android:permission="com.vuln.demo.STRONG"/>
    <activity android:name=".WeakGuardedActivity" android:exported="true" android:permission="com.vuln.demo.WEAK"/>
    <service android:name=".SyncService" android:exported="true"/>
    <receiver android:name="com.google.firebase.FooReceiver" android:exported="true"/>
    <provider android:name=".NotesProvider" android:authorities="com.vuln.demo.provider.notes" android:exported="true" android:grantUriPermissions="true"/>
    <provider android:name=".SafeProvider" android:authorities="com.vuln.demo.provider.safe" android:exported="true" android:permission="com.vuln.demo.STRONG"/>
    <activity android:name=".LinkActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="vulnapp" android:host="open"/>
      </intent-filter>
    </activity>
  </application>
</manifest>`

func build(t *testing.T, spec fixture.APKSpec) *apk.APK {
	t.Helper()
	p := filepath.Join(t.TempDir(), "app.apk")
	if err := fixture.BuildAPK(p, spec); err != nil {
		t.Fatal(err)
	}
	a, err := apk.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func byRule(fs []model.Finding) map[string][]model.Finding {
	m := map[string][]model.Finding{}
	for _, f := range fs {
		m[f.RuleID] = append(m[f.RuleID], f)
	}
	return m
}

func components(fs []model.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Component)
	}
	return out
}

func TestVulnerableApp(t *testing.T) {
	a := build(t, fixture.APKSpec{
		ManifestXML: vulnManifest,
		V1Cert:      fixture.SelfSignedCert("Android Debug", time.Now().Add(24*time.Hour)),
		Dex: []fixture.DexSpec{{
			Strings: []string{
				"AKIAABCDEFGHIJKLMNOP", "AIzaSyA1234567890abcdefghijklmnopqrstuv",
				"AES/ECB/PKCS5Padding", "MD5", "http://api.vuln-example.net/v1/login",
				"http://schemas.android.com/apk/res/android", "https://demo-app-default-rtdb.firebaseio.com",
			},
			Methods: []string{
				"Landroid/webkit/WebView;->addJavascriptInterface",
				"Landroid/webkit/WebSettings;->setJavaScriptEnabled",
				"Ljavax/crypto/Cipher;->getInstance",
				"Ljava/security/MessageDigest;->getInstance",
				"Landroid/database/sqlite/SQLiteDatabase;->rawQuery",
				"Landroid/util/Log;->d",
				"Ljava/lang/Runtime;->exec",
				"Landroid/webkit/SslErrorHandler;->proceed",
			},
			Classes: []fixture.ClassSpec{
				{Name: "Lcom/vuln/demo/TrustAll;", Super: "Ljava/lang/Object;", Interfaces: []string{"Ljavax/net/ssl/X509TrustManager;"}},
				{Name: "Lokhttp3/internal/Fine;", Super: "Ljava/lang/Object;", Interfaces: []string{"Ljavax/net/ssl/X509TrustManager;"}},
			},
		}},
	})
	fs := rules.Run(a, rules.Options{})
	got := byRule(fs)

	for _, id := range []string{
		"APX-M001", "APX-M002", "APX-M003", "APX-M004", "APX-M005", "APX-M006", "APX-M008", "APX-M009", "APX-M010", "APX-M011",
		"APX-S001", "APX-S002", "APX-C001", "APX-C002", "APX-C003", "APX-C005", "APX-C006", "APX-C007", "APX-C008", "APX-C009", "APX-C011",
	} {
		if len(got[id]) == 0 {
			t.Errorf("expected %s to fire", id)
		}
	}

	// Exported component handling.
	comps := strings.Join(components(got["APX-M004"]), " ")
	for _, want := range []string{"com.vuln.demo.ApiCredsActivity", "com.vuln.demo.SyncService", "com.vuln.demo.WeakGuardedActivity", "com.vuln.demo.LinkActivity"} {
		if !strings.Contains(comps, want) {
			t.Errorf("M004 should flag %s, got %q", want, comps)
		}
	}
	for _, c := range components(got["APX-M004"]) {
		switch c {
		case "com.vuln.demo.MainActivity", "com.vuln.demo.PrivateActivity", "com.vuln.demo.GuardedActivity":
			t.Errorf("M004 must not flag %s", c)
		}
	}
	for _, f := range got["APX-M004"] {
		switch f.Component {
		case "com.google.firebase.FooReceiver":
			if f.Severity != model.Info {
				t.Errorf("third-party SDK component should be info, got %s", f.Severity)
			}
		case "com.vuln.demo.SyncService":
			if f.Severity != model.Medium || f.Target == nil || f.Target.Kind != "service" {
				t.Errorf("service finding wrong: %+v", f)
			}
		case "com.vuln.demo.ApiCredsActivity":
			if f.Severity != model.Low || f.Target == nil || f.Target.Action != "com.vuln.demo.action.VIEW_CREDS" {
				t.Errorf("activity finding wrong: %+v", f)
			}
		}
	}

	// Providers: unguarded one is flagged, the signature-protected one is not.
	if len(got["APX-M005"]) != 1 || got["APX-M005"][0].Component != "com.vuln.demo.NotesProvider" ||
		got["APX-M005"][0].Target.Authority != "com.vuln.demo.provider.notes" {
		t.Errorf("provider findings wrong: %+v", got["APX-M005"])
	}

	// Secrets are redacted.
	for _, ev := range got["APX-C001"][0].Evidence {
		if strings.Contains(ev, "AKIAABCDEFGHIJKLMNOP") || strings.Contains(ev, "AIzaSyA1234567890abcdefghijklmnopqrstuv") {
			t.Errorf("secret leaked in evidence: %s", ev)
		}
	}
	if got["APX-C001"][0].Severity != model.High {
		t.Errorf("AWS key should make C001 high, got %s", got["APX-C001"][0].Severity)
	}

	// Namespace URLs are not reported, real ones are.
	ev := strings.Join(got["APX-C002"][0].Evidence, "\n")
	if strings.Contains(ev, "schemas.android.com") || !strings.Contains(ev, "api.vuln-example.net") {
		t.Errorf("C002 evidence wrong:\n%s", ev)
	}

	// Library TrustManagers are ignored.
	tls := strings.Join(got["APX-C006"][0].Evidence, "\n")
	if !strings.Contains(tls, "com.vuln.demo.TrustAll") || strings.Contains(tls, "okhttp3") {
		t.Errorf("C006 evidence wrong:\n%s", tls)
	}

	// Findings are sorted most severe first.
	for i := 1; i < len(fs); i++ {
		if fs[i-1].Severity.Rank() < fs[i].Severity.Rank() {
			t.Fatalf("not sorted at %d: %s before %s", i, fs[i-1].Severity, fs[i].Severity)
		}
	}
}

func TestHardenedAppIsQuiet(t *testing.T) {
	a := build(t, fixture.APKSpec{
		ManifestXML: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.safe.app">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/>
  <application android:allowBackup="false" android:usesCleartextTraffic="false">
    <activity android:name=".Main" android:exported="true">
      <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>
    </activity>
    <provider android:name=".P" android:authorities="com.safe.p" android:exported="false"/>
  </application>
</manifest>`,
		V2Certs: [][]byte{fixture.SelfSignedCert("Release Key", time.Now().Add(24*time.Hour))},
		Dex:     []fixture.DexSpec{{Strings: []string{"hello world"}, Methods: []string{"Ljava/lang/Object;-><init>"}}},
	})
	fs := rules.Run(a, rules.Options{})
	for _, f := range fs {
		if f.Severity.Rank() >= model.Low.Rank() {
			t.Errorf("unexpected finding on a hardened app: %s %s %v", f.RuleID, f.Title, f.Evidence)
		}
	}
	if a.Signing.V1 || !a.Signing.V2 {
		t.Errorf("expected v2-only signing, got %+v", a.Signing)
	}
}

func TestUnsignedAndDebugV2(t *testing.T) {
	m := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b"><uses-sdk android:minSdkVersion="30" android:targetSdkVersion="34"/><application android:allowBackup="false"/></manifest>`
	a := build(t, fixture.APKSpec{ManifestXML: m})
	if len(byRule(rules.Run(a, rules.Options{}))["APX-S004"]) != 1 {
		t.Error("unsigned APK should raise S004")
	}
	a = build(t, fixture.APKSpec{ManifestXML: m, V2Certs: [][]byte{fixture.SelfSignedCert("Android Debug", time.Now().Add(time.Hour))}})
	got := byRule(rules.Run(a, rules.Options{}))
	if len(got["APX-S001"]) != 1 {
		t.Error("v2 debug certificate should raise S001")
	}
	if len(got["APX-S002"]) != 0 {
		t.Error("v2 signed APK must not raise Janus finding")
	}
	// Expired certificate.
	a = build(t, fixture.APKSpec{ManifestXML: m, V2Certs: [][]byte{fixture.SelfSignedCert("Old", time.Now().Add(time.Hour))}})
	got = byRule(rules.Run(a, rules.Options{Now: time.Now().AddDate(5, 0, 0)}))
	if len(got["APX-S003"]) != 1 || got["APX-S003"][0].Severity != model.Low {
		t.Errorf("expired cert should be a low S003, got %+v", got["APX-S003"])
	}
}

func TestNetworkSecurityConfig(t *testing.T) {
	nsc := `<network-security-config>
  <base-config cleartextTrafficPermitted="false"><trust-anchors><certificates src="system"/><certificates src="user"/></trust-anchors></base-config>
  <domain-config cleartextTrafficPermitted="true"><domain includeSubdomains="true">legacy.example.net</domain></domain-config>
  <debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>
</network-security-config>`
	enc, err := fixture.EncodeAXML(nsc, false)
	if err != nil {
		t.Fatal(err)
	}
	a := build(t, fixture.APKSpec{
		ManifestXML: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b"><uses-sdk android:minSdkVersion="30" android:targetSdkVersion="34"/><application android:allowBackup="false" android:networkSecurityConfig="@xml/nsc"/></manifest>`,
		Files:       map[string][]byte{"res/xml/nsc.xml": enc},
		V2Certs:     [][]byte{fixture.SelfSignedCert("Rel", time.Now().Add(time.Hour))},
	})
	if a.NSC == nil || !a.NSC.TrustsUserCAs || !a.NSC.DebugUserCAs {
		t.Fatalf("NSC parse wrong: %+v", a.NSC)
	}
	got := byRule(rules.Run(a, rules.Options{}))
	if len(got["APX-M012"]) != 1 {
		t.Fatal("M012 expected")
	}
	ev := strings.Join(got["APX-M012"][0].Evidence, "\n")
	if !strings.Contains(ev, "legacy.example.net") || !strings.Contains(ev, "user-installed") {
		t.Errorf("evidence: %s", ev)
	}
	if len(got["APX-M003"]) != 0 {
		t.Error("M003 must not fire when an NSC is present on targetSdk 34")
	}
}

func TestCatalogueIsComplete(t *testing.T) {
	for _, m := range rules.All() {
		if m.Title == "" || m.Description == "" || m.Remediation == "" || m.TitleAR == "" || m.DescriptionAR == "" || m.RemediationAR == "" {
			t.Errorf("%s has missing text", m.ID)
		}
		if m.CWE == "" || m.Category == "" {
			t.Errorf("%s missing CWE/category", m.ID)
		}
		if _, ok := model.ParseSeverity(string(m.Severity)); !ok {
			t.Errorf("%s bad severity", m.ID)
		}
	}
}

func TestOpenRejectsNonAPK(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.apk")
	if err := fixture.BuildAPK(p, fixture.APKSpec{Files: map[string][]byte{"hello.txt": []byte("hi")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := apk.Open(p); err == nil {
		t.Fatal("expected an error for a zip without a manifest")
	}
}

func TestRealWorldNoiseIsFiltered(t *testing.T) {
	a := build(t, fixture.APKSpec{
		ManifestXML: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b"><uses-sdk android:minSdkVersion="30" android:targetSdkVersion="34"/><application android:allowBackup="false"/></manifest>`,
		V2Certs:     [][]byte{fixture.SelfSignedCert("Rel", time.Now().Add(time.Hour))},
		Dex: []fixture.DexSpec{{Strings: []string{
			"-----BEGIN PRIVATE KEY-----", // header constant inside a PEM library
			"http://javax.xml.transform.dom.DOMResult/feature",
			"http://android.example/xyz",
		}}},
	})
	got := byRule(rules.Run(a, rules.Options{}))
	if len(got["APX-C001"]) != 0 {
		t.Errorf("a bare PEM header must not be reported: %+v", got["APX-C001"])
	}
	if len(got["APX-C002"]) != 0 {
		t.Errorf("Java feature URIs must not be reported: %+v", got["APX-C002"])
	}

	body := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"
	a = build(t, fixture.APKSpec{
		ManifestXML: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b"><uses-sdk android:minSdkVersion="30" android:targetSdkVersion="34"/><application android:allowBackup="false"/></manifest>`,
		V2Certs:     [][]byte{fixture.SelfSignedCert("Rel", time.Now().Add(time.Hour))},
		Dex:         []fixture.DexSpec{{Strings: []string{"-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----"}}},
	})
	got = byRule(rules.Run(a, rules.Options{}))
	if len(got["APX-C001"]) != 1 || got["APX-C001"][0].Severity != model.High {
		t.Errorf("an embedded private key must be reported: %+v", got["APX-C001"])
	}
	for _, e := range got["APX-C001"][0].Evidence {
		if strings.Contains(e, body) {
			t.Errorf("key body leaked: %s", e)
		}
	}
}

// obfuscatedClasses returns n classes with R8-style names (La;, Lb;, ...).
func obfuscatedClasses(n int) []fixture.ClassSpec {
	var out []fixture.ClassSpec
	for i := 0; i < n; i++ {
		name := string(rune('a'+i%26)) + string(rune('a'+i/26))
		out = append(out, fixture.ClassSpec{Name: "L" + name + ";", Super: "Ljava/lang/Object;"})
	}
	return out
}

func TestTLSRuleInObfuscatedApp(t *testing.T) {
	manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.ex.app"><uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/><application android:allowBackup="false"/></manifest>`
	tlsInit := []string{"Ljavax/net/ssl/SSLContext;->init"}
	cases := []struct {
		name     string
		classes  []fixture.ClassSpec
		sev      model.Severity
		conf     model.Confidence
		obfusMsg bool
	}{
		{
			// The Dec 15 real-app case: OkHttp's hostname verifier renamed to ni4.
			name: "renamed verifier in obfuscated app",
			classes: append(obfuscatedClasses(30),
				fixture.ClassSpec{Name: "Lni4;", Super: "Ljava/lang/Object;", Interfaces: []string{"Ljavax/net/ssl/HostnameVerifier;"}}),
			sev: model.Low, conf: model.ConfLow, obfusMsg: true,
		},
		{
			name: "named app class in obfuscated app is still reported",
			classes: append(obfuscatedClasses(30),
				fixture.ClassSpec{Name: "Lcom/ex/app/net/TrustAll;", Super: "Ljava/lang/Object;", Interfaces: []string{"Ljavax/net/ssl/X509TrustManager;"}}),
			sev: model.Medium, conf: model.ConfMedium,
		},
		{
			name: "short name in a readable app is still reported",
			classes: []fixture.ClassSpec{
				{Name: "Lcom/ex/app/Main;", Super: "Ljava/lang/Object;"},
				{Name: "Lcom/ex/app/tm;", Super: "Ljava/lang/Object;", Interfaces: []string{"Ljavax/net/ssl/X509TrustManager;"}},
			},
			sev: model.Medium, conf: model.ConfMedium,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := build(t, fixture.APKSpec{
				ManifestXML: manifest,
				Dex:         []fixture.DexSpec{{Methods: tlsInit, Classes: tc.classes}},
			})
			got := byRule(rules.Run(a, rules.Options{}))["APX-C006"]
			if len(got) != 1 {
				t.Fatalf("expected one C006 finding, got %+v", got)
			}
			f := got[0]
			if f.Severity != tc.sev || f.Confidence != tc.conf {
				t.Errorf("got %s/%s, want %s/%s\n%s", f.Severity, f.Confidence, tc.sev, tc.conf, strings.Join(f.Evidence, "\n"))
			}
			ev := strings.Join(f.Evidence, "\n")
			if strings.Contains(ev, "class names are obfuscated") != tc.obfusMsg {
				t.Errorf("obfuscation note presence should be %v:\n%s", tc.obfusMsg, ev)
			}
		})
	}
}

func TestTLSRuleStrongSignalSurvivesObfuscation(t *testing.T) {
	a := build(t, fixture.APKSpec{
		ManifestXML: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.ex.app"><uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/><application android:allowBackup="false"/></manifest>`,
		Dex: []fixture.DexSpec{{
			Fields: []string{"Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER"},
			Classes: append(obfuscatedClasses(30),
				fixture.ClassSpec{Name: "Lni4;", Super: "Ljava/lang/Object;", Interfaces: []string{"Ljavax/net/ssl/HostnameVerifier;"}}),
		}},
	})
	got := byRule(rules.Run(a, rules.Options{}))["APX-C006"]
	if len(got) != 1 || got[0].Severity != model.High || got[0].Confidence != model.ConfHigh {
		t.Errorf("ALLOW_ALL_HOSTNAME_VERIFIER must stay high in an obfuscated app: %+v", got)
	}
}
