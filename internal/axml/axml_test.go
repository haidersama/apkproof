package axml_test

import (
	"testing"

	"github.com/haidersama/apkproof/internal/axml"
	"github.com/haidersama/apkproof/internal/fixture"
)

const sample = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
  <application android:allowBackup="true" android:debuggable="false" android:icon="@mipmap/ic">
    <activity android:name=".Main" android:exported="true"/>
  </application>
</manifest>`

func TestParseBothPoolEncodings(t *testing.T) {
	for _, utf16 := range []bool{false, true} {
		b, err := fixture.EncodeAXML(sample, utf16)
		if err != nil {
			t.Fatal(err)
		}
		root, err := axml.Parse(b)
		if err != nil {
			t.Fatalf("utf16=%v: %v", utf16, err)
		}
		if root.Name != "manifest" || root.Str("package") != "com.example.app" {
			t.Fatalf("root = %s pkg=%q", root.Name, root.Str("package"))
		}
		sdk := root.Elements("uses-sdk")[0]
		if v, ok := sdk.Int("targetSdkVersion"); !ok || v != 34 {
			t.Fatalf("targetSdk = %d %v", v, ok)
		}
		app := root.Elements("application")[0]
		if v, set := app.Bool("allowBackup"); !set || !v {
			t.Fatal("allowBackup should be true")
		}
		if v, set := app.Bool("debuggable"); !set || v {
			t.Fatal("debuggable should be set and false")
		}
		if _, set := app.Bool("testOnly"); set {
			t.Fatal("testOnly should be unset")
		}
		act := app.Elements("activity")[0]
		if act.Str("name") != ".Main" {
			t.Fatalf("activity name = %q", act.Str("name"))
		}
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, in := range [][]byte{nil, {1, 2, 3}, make([]byte, 64), []byte("<manifest/>")} {
		if _, err := axml.Parse(in); err == nil {
			t.Fatalf("expected error for %q", in)
		}
	}
}

func TestParseTruncatedDoesNotPanic(t *testing.T) {
	b, _ := fixture.EncodeAXML(sample, false)
	for i := 0; i < len(b); i += 7 {
		_, _ = axml.Parse(b[:i])
	}
	// corrupt bytes
	for i := 8; i < len(b); i += 5 {
		c := append([]byte{}, b...)
		c[i] ^= 0xff
		_, _ = axml.Parse(c)
	}
}
