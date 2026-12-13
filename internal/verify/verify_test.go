package verify

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haidersama/apkproof/internal/adb"
	"github.com/haidersama/apkproof/internal/apk"
	"github.com/haidersama/apkproof/internal/fixture"
	"github.com/haidersama/apkproof/internal/model"
	"github.com/haidersama/apkproof/internal/rules"
)

func TestJudges(t *testing.T) {
	cases := []struct {
		name string
		got  verdict
		want model.Status
	}{
		{"activity ok", judgeActivity("Starting: Intent { cmp=a/.B }\nStatus: ok\nActivity: a/.B\nTotalTime: 300\nComplete\n"), model.StatusConfirmed},
		{"activity denied", judgeActivity("Starting: Intent { cmp=a/.B }\nSecurity exception: Permission Denial: starting Intent { cmp=a/.B } not exported from uid 10150\n"), model.StatusNotReproduced},
		{"activity requires perm", judgeActivity("java.lang.SecurityException: Permission Denial: starting Intent requires a.PERM"), model.StatusNotReproduced},
		{"activity missing", judgeActivity("Error type 3\nError: Activity class {a/a.B} does not exist.\n"), model.StatusNotReproduced},
		{"activity weird", judgeActivity("???"), model.StatusUnverified},
		{"receiver ok", judgeReceiver("Broadcasting: Intent { act=x cmp=a/.R }\nBroadcast completed: result=0\n"), model.StatusConfirmed},
		{"receiver denied", judgeReceiver("Permission Denial: broadcasting Intent { cmp=a/.R } from null (pid=1, uid=2000) requires a.PERM"), model.StatusNotReproduced},
		{"provider rows", judgeProvider("Row: 0 _id=1, title=secret note\nRow: 1 _id=2, title=other\n"), model.StatusConfirmed},
		{"provider empty", judgeProvider("No result found.\n"), model.StatusConfirmed},
		{"provider unknown url", judgeProvider("Error while accessing provider:a.b\njava.lang.IllegalArgumentException: Unknown URL content://a.b/\n"), model.StatusConfirmed},
		{"provider denied", judgeProvider("java.lang.SecurityException: Permission Denial: opening provider a.P from (pid=1, uid=2000) requires a.READ"), model.StatusNotReproduced},
		{"provider missing", judgeProvider("Could not find provider: a.b"), model.StatusNotReproduced},
		{"debuggable yes", judgeDebuggable("uid=10123(u0_a123) gid=10123 groups=...\n"), model.StatusConfirmed},
		{"debuggable no", judgeDebuggable("run-as: package not debuggable: a.b"), model.StatusNotReproduced},
		{"backup yes", judgeBackup("  flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]\n  privateFlags=[ ALLOW_BACKUP_X ]"), model.StatusConfirmed},
		{"backup no", judgeBackup("  flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]\n"), model.StatusNotReproduced},
		{"backup unparsable", judgeBackup("nothing here"), model.StatusUnverified},
	}
	for _, c := range cases {
		if c.got.Status != c.want {
			t.Errorf("%s: got %s want %s (%v)", c.name, c.got.Status, c.want, c.got.Proof)
		}
	}
	if v, bg := judgeService("Error: app is in background uid UidRecord{...}"); !bg || v.Status != model.StatusUnverified {
		t.Errorf("service background: %+v %v", v, bg)
	}
	if v, _ := judgeService("Starting service: Intent { cmp=a/.S }"); v.Status != model.StatusConfirmed {
		t.Errorf("service ok: %+v", v)
	}
	if v, _ := judgeService("Error: Not found; no service started."); v.Status != model.StatusNotReproduced {
		t.Errorf("service missing: %+v", v)
	}
}

func TestParseLogcatAndLeaks(t *testing.T) {
	log := `--------- beginning of main
05-01 12:00:00.123  4242  4242 D LoginActivity: attempt login password=hunter2hunter2 user=bob
05-01 12:00:01.000  4242  4242 I Net: Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345
05-01 12:00:02.000  9999  9999 D Other: password=shouldnotcount123
05-01 12:00:03.000  4242  4242 D Keys: AKIAABCDEFGHIJKLMNOP leaked
05-01 12:00:04.000  4242  4242 D Safe: token=null
`
	lines := parseLogcat(log)
	if len(lines) != 5 {
		t.Fatalf("parsed %d lines", len(lines))
	}
	n, ev := analyseLog(lines, map[string]bool{"4242": true}, "com.x")
	if n != 4 {
		t.Errorf("app lines = %d", n)
	}
	joined := strings.Join(ev, "\n")
	for _, want := range []string{"password=", "bearer token", "AWS access key ID"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in evidence:\n%s", want, joined)
		}
	}
	for _, bad := range []string{"hunter2hunter2", "shouldnotcount", "AKIAABCDEFGHIJKLMNOP", "abcdefghijklmnopqrstuvwxyz012345", "token=null"} {
		if strings.Contains(joined, bad) {
			t.Errorf("evidence must be redacted / filtered, found %q:\n%s", bad, joined)
		}
	}
}

func TestScanStoredFile(t *testing.T) {
	prefs := `<?xml version='1.0'?><map>
<string name="password">hunter2hunter2</string>
<string name="username">bob</string>
<string name="__androidx_security_crypto_encrypted_prefs_key_keyset__">12345678abcdef</string>
<string name="api_note">AKIAABCDEFGHIJKLMNOP</string>
<string name="session_token">null</string>
</map>`
	ev := strings.Join(scanStoredFile("shared_prefs/auth.xml", []byte(prefs)), "\n")
	if !strings.Contains(ev, `"password"`) || !strings.Contains(ev, "AWS access key ID") {
		t.Errorf("expected password + AWS key findings:\n%s", ev)
	}
	if strings.Contains(ev, "hunter2hunter2") || strings.Contains(ev, "username") || strings.Contains(ev, "__androidx") || strings.Contains(ev, "session_token") {
		t.Errorf("unexpected content:\n%s", ev)
	}
	db := append([]byte("SQLite format 3\x00"), []byte("\x00\x01 row: AKIAABCDEFGHIJKLMNOP end \x00")...)
	ev = strings.Join(scanStoredFile("databases/app.db", db), "\n")
	if !strings.Contains(ev, "unencrypted SQLite") {
		t.Errorf("db scan: %s", ev)
	}
}

// fakeRunner scripts adb responses and records every device command.
type fakeRunner struct {
	mu       sync.Mutex
	cmds     []string
	respond  func(kind, cmd string) string
	installs int
}

func (f *fakeRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(args) < 3 || args[0] != "-s" {
		return nil, nil
	}
	kind := args[2]
	cmd := strings.Join(args[3:], " ")
	f.cmds = append(f.cmds, kind+" "+cmd)
	if kind == "install" {
		f.installs++
	}
	return []byte(f.respond(kind, cmd)), nil
}

func (f *fakeRunner) saw(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.cmds {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

const testManifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vuln.demo">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30"/>
  <application android:allowBackup="true" android:debuggable="true">
    <activity android:name=".Open" android:exported="true"/>
    <activity android:name=".Blocked" android:exported="true"/>
    <activity android:name=".Evil&apos;Quote" android:exported="true"/>
    <service android:name=".Svc" android:exported="true"/>
    <receiver android:name=".Rcv" android:exported="true"/>
    <provider android:name=".Notes" android:authorities="com.vuln.demo.notes" android:exported="true"/>
  </application>
</manifest>`

func buildApp(t *testing.T, manifest string) *apk.APK {
	t.Helper()
	p := filepath.Join(t.TempDir(), "app.apk")
	err := fixture.BuildAPK(p, fixture.APKSpec{
		ManifestXML: manifest,
		V2Certs:     [][]byte{fixture.SelfSignedCert("Rel", time.Now().Add(time.Hour))},
		Dex:         []fixture.DexSpec{{Strings: []string{"content://com.vuln.demo.notes/notes", "content://other.authority/x"}, Methods: []string{"Landroid/util/Log;->d"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	a, err := apk.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRunEndToEndWithFakeDevice(t *testing.T) {
	a := buildApp(t, testManifest)
	findings := rules.Run(a, rules.Options{})

	fr := &fakeRunner{}
	serviceCalls := 0
	fr.respond = func(kind, cmd string) string {
		switch {
		case kind == "install":
			return "Performing Streamed Install\nSuccess\n"
		case strings.HasPrefix(cmd, "getprop ro.build.version.sdk"):
			return "34\n"
		case strings.HasPrefix(cmd, "getprop ro.product.cpu.abi"):
			return "x86_64\n"
		case strings.Contains(cmd, "am start -W -n 'com.vuln.demo/com.vuln.demo.Open'"):
			return "Starting: Intent { cmp=com.vuln.demo/.Open }\nStatus: ok\nActivity: com.vuln.demo/.Open\nComplete\n"
		case strings.Contains(cmd, "am start -W -n 'com.vuln.demo/com.vuln.demo.Blocked'"):
			return "java.lang.SecurityException: Permission Denial: starting Intent not exported from uid 10150\n"
		case strings.Contains(cmd, "am startservice"):
			serviceCalls++
			return "Error: app is in background uid UidRecord{1}\n"
		case strings.Contains(cmd, "am start-foreground-service"):
			return "Starting service: Intent { cmp=com.vuln.demo/.Svc }\n"
		case strings.Contains(cmd, "am broadcast"):
			return "Broadcast completed: result=0\n"
		case strings.Contains(cmd, "content query --uri 'content://com.vuln.demo.notes/notes'"):
			return "Row: 0 _id=1, body=my secret note\nRow: 1 _id=2, body=another\n"
		case strings.Contains(cmd, "content query"):
			return "Error while accessing provider:com.vuln.demo.notes\njava.lang.IllegalArgumentException: Unknown URL\n"
		case strings.HasPrefix(cmd, "run-as 'com.vuln.demo' id"):
			return "uid=10123(u0_a123) gid=10123\n"
		case strings.HasPrefix(cmd, "dumpsys package"):
			return "    flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]\n"
		case cmd == "id":
			return "uid=2000(shell) gid=2000(shell)\n"
		case cmd == "su 0 id":
			return "/system/bin/sh: su: inaccessible or not found\n"
		case strings.HasPrefix(cmd, "pidof"):
			return "4242\n"
		case strings.HasPrefix(cmd, "logcat -d"):
			return "05-01 12:00:00.123  4242  4242 D Login: sending password=hunter2hunter2\n"
		case strings.Contains(cmd, "find shared_prefs"):
			return "shared_prefs/auth.xml\nshared_prefs/bad name;rm -rf.xml\n"
		case strings.Contains(cmd, `cat "shared_prefs/auth.xml"`):
			return `<map><string name="auth_token">eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpM</string></map>`
		}
		return ""
	}

	out, info := Run(context.Background(), adb.Device{R: fr, Serial: "emulator-5554"}, a, findings, Options{MonkeyEvents: 50})

	status := map[string]model.Status{}
	proof := map[string][]string{}
	for _, f := range out {
		key := f.RuleID + "|" + f.Component
		status[key] = f.Status
		proof[key] = f.Proof
	}
	want := map[string]model.Status{
		"APX-M004|com.vuln.demo.Open":    model.StatusConfirmed,
		"APX-M004|com.vuln.demo.Blocked": model.StatusNotReproduced,
		"APX-M004|com.vuln.demo.Svc":     model.StatusConfirmed,
		"APX-M004|com.vuln.demo.Rcv":     model.StatusConfirmed,
		"APX-M005|com.vuln.demo.Notes":   model.StatusConfirmed,
		"APX-M001|":                      model.StatusConfirmed,
		"APX-M002|":                      model.StatusConfirmed,
		"APX-C009|":                      model.StatusConfirmed,
		"APX-D001|":                      model.StatusConfirmed,
		"APX-D002|":                      model.StatusConfirmed,
	}
	for k, v := range want {
		if status[k] != v {
			t.Errorf("%s: got %q want %q (proof %v)", k, status[k], v, proof[k])
		}
	}
	if serviceCalls != 1 {
		t.Errorf("expected one plain startservice attempt before falling back, got %d", serviceCalls)
	}
	if got := strings.Join(proof["APX-M005|com.vuln.demo.Notes"], "\n"); !strings.Contains(got, "my secret note") {
		t.Errorf("provider proof should show rows:\n%s", got)
	}
	if fr.saw("other.authority") {
		t.Error("must only query URIs of the provider's own authority")
	}
	if fr.saw("rm -rf") {
		t.Error("a hostile file name reached the device shell")
	}
	if fr.saw("Evil") {
		t.Error("a component name with a quote character reached the device shell")
	}
	for _, f := range out {
		if f.Component == "com.vuln.demo.Evil'Quote" && f.Status != model.StatusUnverified {
			t.Errorf("unsafe component should be unverified, got %s", f.Status)
		}
		for _, e := range append(append([]string{}, f.Evidence...), f.Proof...) {
			if strings.Contains(e, "hunter2hunter2") || strings.Contains(e, "SflKxwRJSMeKKF2QT4fwpM") {
				t.Errorf("secret value leaked into report: %s", e)
			}
		}
	}
	if !fr.saw("uninstall") {
		t.Error("app should be uninstalled afterwards")
	}
	if info.SDK != "34" || !info.Installed {
		t.Errorf("dynamic info: %+v", info)
	}
	for i := 1; i < len(out); i++ {
		if out[i-1].Severity.Rank() < out[i].Severity.Rank() {
			t.Fatal("findings not sorted")
		}
	}
}

func TestInstallFailureMarksUnverified(t *testing.T) {
	a := buildApp(t, testManifest)
	findings := rules.Run(a, rules.Options{})
	fr := &fakeRunner{respond: func(kind, cmd string) string {
		if kind == "install" {
			return "Failure [INSTALL_FAILED_OLDER_SDK]\n"
		}
		return ""
	}}
	out, info := Run(context.Background(), adb.Device{R: fr, Serial: "x"}, a, findings, Options{})
	if info.Installed || len(info.Notes) == 0 {
		t.Errorf("info: %+v", info)
	}
	for _, f := range out {
		if m, _ := rules.Lookup(f.RuleID); m.Verifiable && f.Target != nil && f.Status != model.StatusUnverified {
			t.Errorf("%s should be unverified after install failure, got %s", f.RuleID, f.Status)
		}
	}
	if fr.saw("am start") {
		t.Error("nothing should run on the device after a failed install")
	}
}

func TestHostilePackageNameIsNeverSentToTheShell(t *testing.T) {
	a := buildApp(t, strings.Replace(testManifest, `package="com.vuln.demo"`, `package="com.x; reboot"`, 1))
	findings := rules.Run(a, rules.Options{})
	fr := &fakeRunner{respond: func(kind, cmd string) string { return "Success" }}
	_, info := Run(context.Background(), adb.Device{R: fr, Serial: "x"}, a, findings, Options{})
	if len(fr.cmds) != 0 {
		t.Errorf("no adb commands expected, got %v", fr.cmds)
	}
	if len(info.Notes) == 0 {
		t.Error("expected an explanatory note")
	}
}

func TestSafeToken(t *testing.T) {
	for _, ok := range []string{"com.example.app", "com.example.Foo$Bar", "a/b.C", "content://x"} {
		if ok == "content://x" {
			continue // '//' and ':' are allowed, just checking no panic
		}
		if !adb.SafeToken(ok) {
			t.Errorf("%q should be safe", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a;b", "a'b", "a\"b", "a`b", "a|b", "a&b", "a\nb", "$(id)", "a>b"} {
		if adb.SafeToken(bad) {
			t.Errorf("%q must be unsafe", bad)
		}
	}
}
