package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/haidersama/apkproof/internal/fixture"
)

func buildSample(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sample.apk")
	err := fixture.BuildAPK(p, fixture.APKSpec{
		ManifestXML: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.sample.app" android:versionName="1.2">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30"/>
  <application android:allowBackup="true" android:debuggable="true">
    <activity android:name=".Exposed" android:exported="true"/>
    <provider android:name=".P" android:authorities="com.sample.p" android:exported="true"/>
  </application>
</manifest>`,
		V1Cert: fixture.SelfSignedCert("Android Debug", time.Now().Add(time.Hour)),
		Dex: []fixture.DexSpec{{
			Strings: []string{"AKIAABCDEFGHIJKLMNOP", "<script>alert(1)</script> http://evil.example.net/x"},
			Methods: []string{"Landroid/util/Log;->d"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func exec(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestScanJSONAndGate(t *testing.T) {
	p := buildSample(t)
	code, out, errs := exec(t, "scan", p, "-format", "json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var rep struct {
		Tool     string `json:"tool"`
		Mode     string `json:"mode"`
		App      struct{ Package, SHA256 string }
		Findings []struct {
			RuleID string `json:"rule_id"`
			Status string `json:"status"`
		}
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if rep.Tool != "apkproof" || rep.Mode != "scan" || rep.App.Package != "com.sample.app" || len(rep.App.SHA256) != 64 {
		t.Errorf("unexpected report header: %+v", rep)
	}
	ids := map[string]bool{}
	for _, f := range rep.Findings {
		ids[f.RuleID] = true
		if f.Status != "static" {
			t.Errorf("scan must only produce static findings, got %s", f.Status)
		}
	}
	for _, want := range []string{"APX-M001", "APX-M004", "APX-M005", "APX-S001", "APX-C001"} {
		if !ids[want] {
			t.Errorf("missing %s", want)
		}
	}

	// Flags may come after the APK path; gate trips on high findings.
	code, _, errs = exec(t, "scan", p, "-format", "json", "-fail-on", "high", "-o", filepath.Join(t.TempDir(), "r.json"))
	if code != 1 || !strings.Contains(errs, "gate failed") {
		t.Errorf("expected gate failure, got %d %q", code, errs)
	}
	code, _, _ = exec(t, "scan", "-fail-on", "critical", p, "-format", "json")
	if code != 0 {
		t.Errorf("no critical findings expected, exit %d", code)
	}
}

func TestSARIF(t *testing.T) {
	p := buildSample(t)
	code, out, errs := exec(t, "scan", p, "-format", "sarif")
	if code != 0 {
		t.Fatalf("exit %d %s", code, errs)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string
					Rules []struct{ ID string }
				}
			}
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "apkproof" || len(doc.Runs[0].Results) == 0 {
		t.Fatalf("bad SARIF: %s", out[:200])
	}
	for _, r := range doc.Runs[0].Results {
		if doc.Runs[0].Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex does not point at %s", r.RuleID)
		}
		if r.Level != "error" && r.Level != "warning" && r.Level != "note" {
			t.Errorf("bad level %q", r.Level)
		}
	}
}

func buildHostile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hostile.apk")
	err := fixture.BuildAPK(p, fixture.APKSpec{
		ManifestXML: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.hostile">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
  <application android:allowBackup="false">
    <activity android:name=".Ax&lt;script&gt;alert(1)&lt;/script&gt;" android:exported="true"/>
    <activity android:name=".CTRLCTRLCTRL" android:exported="true"/>
  </application>
</manifest>`,
		PatchManifest: func(b []byte) []byte {
			// same-length swap: put terminal escape sequences into a component name
			return bytes.Replace(b, []byte("CTRLCTRLCTRL"), []byte("\x1b[2J\x1b]0;x\x07zz"), 1)
		},
		V2Certs: [][]byte{fixture.SelfSignedCert("R", time.Now().Add(time.Hour))},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHTMLEscapesHostileEvidenceAndSupportsArabic(t *testing.T) {
	p := buildSample(t)
	code, out, errs := exec(t, "scan", p, "-format", "html", "-lang", "ar")
	if code != 0 {
		t.Fatalf("exit %d %s", code, errs)
	}
	hp := buildHostile(t)
	_, hostile, _ := exec(t, "scan", hp, "-format", "html")
	if !strings.Contains(hostile, "&lt;script&gt;alert(1)") {
		t.Error("hostile component name should appear escaped in the HTML report")
	}
	if strings.Contains(hostile, "<script>alert(1)") {
		t.Error("unescaped script tag in HTML report")
	}
	if !strings.Contains(out, `dir="rtl"`) || !strings.Contains(out, `lang="ar"`) {
		t.Error("Arabic report should be right-to-left")
	}
	if !strings.Contains(out, "التطبيق قابل للتنقيح") {
		t.Error("Arabic rule title missing")
	}
	if strings.Contains(out, "AKIAABCDEFGHIJKLMNOP") {
		t.Error("secret must be redacted in HTML")
	}
}

func TestTextStripsControlCharacters(t *testing.T) {
	p := buildHostile(t)
	_, out, _ := exec(t, "scan", p)
	if !strings.Contains(out, "CTRL") && !strings.Contains(out, "[2J") {
		t.Fatalf("hostile component should be listed (sanitised):\n%s", out)
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") {
		t.Errorf("terminal escape sequences from the APK reached the output: %q", out)
	}
}

func TestUsageAndErrors(t *testing.T) {
	if code, _, _ := exec(t); code != 2 {
		t.Error("no args should exit 2")
	}
	if code, _, _ := exec(t, "bogus"); code != 2 {
		t.Error("unknown command should exit 2")
	}
	if code, _, _ := exec(t, "scan"); code != 2 {
		t.Error("missing APK should exit 2")
	}
	if code, _, e := exec(t, "scan", "/nonexistent.apk"); code != 2 || e == "" {
		t.Error("missing file should exit 2 with a message")
	}
	notAPK := filepath.Join(t.TempDir(), "x.apk")
	_ = os.WriteFile(notAPK, []byte("hello"), 0o644)
	if code, _, e := exec(t, "scan", notAPK); code != 2 || !strings.Contains(e, "zip") {
		t.Errorf("garbage file: %d %q", code, e)
	}
	p := buildSample(t)
	if code, _, _ := exec(t, "scan", p, "-format", "pdf"); code != 2 {
		t.Error("bad format should exit 2")
	}
	if code, _, _ := exec(t, "scan", p, "-fail-on", "severe"); code != 2 {
		t.Error("bad gate should exit 2")
	}
	if code, _, _ := exec(t, "scan", p, "-lang", "fr"); code != 2 {
		t.Error("bad lang should exit 2")
	}
	if code, out, _ := exec(t, "rules"); code != 0 || !strings.Contains(out, "APX-M001") {
		t.Error("rules listing broken")
	}
	if code, out, _ := exec(t, "version"); code != 0 || !strings.HasPrefix(out, "apkproof") {
		t.Error("version broken")
	}
}

func TestVerifyWithoutAdbExplains(t *testing.T) {
	p := buildSample(t)
	code, _, errs := exec(t, "verify", p, "-adb", "/definitely/not/adb")
	if code != 2 || !strings.Contains(errs, "adb") {
		t.Errorf("expected a helpful adb error, got %d %q", code, errs)
	}
}

func TestScanAndVerifyXAPK(t *testing.T) {
	dir := t.TempDir()
	base := buildSample(t)
	baseBytes, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	split, err := fixture.APKBytes(fixture.APKSpec{
		ManifestXML: `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.sample.app" split="config.en"/>`,
	})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "sample.xapk")
	if err := fixture.BuildZip(p, map[string][]byte{
		"com.sample.app.apk": baseBytes,
		"config.en.apk":      split,
		"manifest.json":      []byte(`{"package_name":"com.sample.app"}`),
	}); err != nil {
		t.Fatal(err)
	}

	code, out, errs := exec(t, "scan", p, "-format", "json", "-fail-on", "none")
	if code != 0 {
		t.Fatalf("scan of an XAPK failed: %d %s", code, errs)
	}
	var rep struct {
		App      struct{ Package string }
		Warnings []string
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.App.Package != "com.sample.app" || len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "XAPK bundle: scanned base APK com.sample.app.apk") {
		t.Errorf("report should name the base APK: %+v", rep)
	}

	code, _, errs = exec(t, "verify", p, "-adb", "/definitely/not/adb")
	if code != 2 || !strings.Contains(errs, "adb install-multiple") || !strings.Contains(errs, "-skip-install") {
		t.Errorf("verify on a bundle should explain how to install it: %d %q", code, errs)
	}
}
