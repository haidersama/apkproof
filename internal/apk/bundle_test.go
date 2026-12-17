package apk_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/haidersama/apkproof/internal/apk"
	"github.com/haidersama/apkproof/internal/fixture"
)

const ns = `xmlns:android="http://schemas.android.com/apk/res/android"`

func baseManifest(pkg string) string {
	return `<manifest ` + ns + ` package="` + pkg + `"><uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/><application android:allowBackup="false"/></manifest>`
}

func splitManifest(pkg, split string) string {
	return `<manifest ` + ns + ` package="` + pkg + `" split="` + split + `"><application android:hasCode="false"/></manifest>`
}

func apkBytes(t *testing.T, spec fixture.APKSpec) []byte {
	t.Helper()
	b, err := fixture.APKBytes(spec)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bundle(t *testing.T, name string, files map[string][]byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := fixture.BuildZip(p, files); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOpenXAPK(t *testing.T) {
	base := apkBytes(t, fixture.APKSpec{
		ManifestXML: baseManifest("com.ex.app"),
		Dex:         []fixture.DexSpec{{Classes: []fixture.ClassSpec{{Name: "Lcom/ex/app/Main;", Super: "Ljava/lang/Object;"}}}},
	})
	abi := apkBytes(t, fixture.APKSpec{
		ManifestXML: splitManifest("com.ex.app", "config.arm64_v8a"),
		Files:       map[string][]byte{"lib/arm64-v8a/libfoo.so": []byte("not really an ELF")},
	})
	feature := apkBytes(t, fixture.APKSpec{
		ManifestXML: splitManifest("com.ex.app", "chat"),
		Dex:         []fixture.DexSpec{{Classes: []fixture.ClassSpec{{Name: "Lcom/ex/app/chat/Room;", Super: "Ljava/lang/Object;"}}}},
		Files:       map[string][]byte{"assets/chat.json": []byte(`{"k":"v"}`)},
	})
	p := bundle(t, "Store_app.xapk", map[string][]byte{
		"com.ex.app.apk":                    base,
		"config.arm64_v8a.apk":              abi,
		"chat.apk":                          feature,
		"icon.png":                          []byte("png"),
		"Android/obb/com.ex.app/main.1.obb": []byte("obb"),
		"manifest.json": []byte(`{"package_name":"com.ex.app","split_apks":[
			{"file":"com.ex.app.apk","id":"base"},
			{"file":"config.arm64_v8a.apk","id":"config.arm64_v8a"},
			{"file":"chat.apk","id":"chat"}]}`),
	})

	a, err := apk.Open(p)
	if err != nil {
		t.Fatalf("an XAPK must open: %v", err)
	}
	if a.Manifest.Package != "com.ex.app" || a.Manifest.Split != "" {
		t.Errorf("wrong base manifest: %+v", a.Manifest)
	}
	if a.Bundle == nil || a.Bundle.Format != "XAPK" || a.Bundle.Base != "com.ex.app.apk" {
		t.Fatalf("wrong bundle info: %+v", a.Bundle)
	}
	if got := strings.Join(a.Bundle.Splits, ","); got != "chat.apk,config.arm64_v8a.apk" {
		t.Errorf("splits = %q", got)
	}
	if len(a.Dex) != 2 {
		t.Errorf("the feature split's code must be merged, got %d dex files", len(a.Dex))
	}
	if !hasText(a, "chat.apk!/assets/chat.json") {
		t.Errorf("split assets must be scanned under a prefixed name: %+v", a.Texts)
	}
	if len(a.Warnings) == 0 || !strings.HasPrefix(a.Warnings[0], "XAPK bundle: scanned base APK com.ex.app.apk") {
		t.Errorf("the first warning must say what was scanned: %q", a.Warnings)
	}
	if !anyContains(a.Warnings, "config.arm64_v8a.apk!/lib/arm64-v8a/libfoo.so") {
		t.Errorf("split native libraries must be read: %q", a.Warnings)
	}
	if a.SHA256 == "" || a.Path != p {
		t.Errorf("hash and path must describe the file the user gave: %q %q", a.SHA256, a.Path)
	}
}

func TestOpenAPKSIgnoresStandalones(t *testing.T) {
	p := bundle(t, "app.apks", map[string][]byte{
		"toc.pb":                             []byte{0x0a},
		"splits/base-master.apk":             apkBytes(t, fixture.APKSpec{ManifestXML: baseManifest("com.ex.app")}),
		"splits/base-xxhdpi.apk":             apkBytes(t, fixture.APKSpec{ManifestXML: splitManifest("com.ex.app", "config.xxhdpi")}),
		"standalones/standalone-x86_64.apk":  apkBytes(t, fixture.APKSpec{ManifestXML: baseManifest("com.ex.app")}),
		"standalones/standalone-armeabi.apk": apkBytes(t, fixture.APKSpec{ManifestXML: baseManifest("com.ex.app")}),
	})
	a, err := apk.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if a.Bundle.Format != "APKS" || a.Bundle.Base != "splits/base-master.apk" {
		t.Errorf("wrong bundle info: %+v", a.Bundle)
	}
	if len(a.Bundle.Splits) != 1 || len(a.Bundle.Skipped) != 0 {
		t.Errorf("standalone APKs must be ignored when splits/ exists: %+v", a.Bundle)
	}
}

func TestBundleSkipsForeignAPK(t *testing.T) {
	p := bundle(t, "app.xapk", map[string][]byte{
		"base.apk":  apkBytes(t, fixture.APKSpec{ManifestXML: baseManifest("com.ex.app")}),
		"extra.apk": apkBytes(t, fixture.APKSpec{ManifestXML: splitManifest("com.other.app", "config.en")}),
		"junk.apk":  []byte("not a zip"),
	})
	a, err := apk.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if a.Bundle.Base != "base.apk" || len(a.Bundle.Splits) != 0 || len(a.Bundle.Skipped) != 2 {
		t.Errorf("a split for another package and an unreadable APK must be skipped: %+v", a.Bundle)
	}
	if !anyContains(a.Warnings, `not scanned: extra.apk: belongs to package "com.other.app"`) {
		t.Errorf("the skip must be reported: %q", a.Warnings)
	}
}

func TestBundleWithoutBase(t *testing.T) {
	p := bundle(t, "app.xapk", map[string][]byte{
		"config.en.apk": apkBytes(t, fixture.APKSpec{ManifestXML: splitManifest("com.ex.app", "config.en")}),
	})
	_, err := apk.Open(p)
	if err == nil || !strings.Contains(err.Error(), "none of them is a base APK") {
		t.Fatalf("expected a clear error, got %v", err)
	}
}

func hasText(a *apk.APK, name string) bool {
	for _, t := range a.Texts {
		if t.Name == name {
			return true
		}
	}
	return false
}

func anyContains(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
