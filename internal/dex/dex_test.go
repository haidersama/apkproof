package dex_test

import (
	"testing"

	"github.com/haidersama/apkproof/internal/dex"
	"github.com/haidersama/apkproof/internal/fixture"
)

func TestParse(t *testing.T) {
	b := fixture.BuildDex(fixture.DexSpec{
		Strings: []string{"AES/ECB/PKCS5Padding", "https://example.com"},
		Methods: []string{"Landroid/webkit/WebView;->addJavascriptInterface", "Ljava/lang/Runtime;->exec"},
		Fields:  []string{"Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER"},
		Classes: []fixture.ClassSpec{{
			Name:       "Lcom/example/TrustAll;",
			Super:      "Ljava/lang/Object;",
			Interfaces: []string{"Ljavax/net/ssl/X509TrustManager;"},
		}},
	})
	f, err := dex.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if f.Version != "035" {
		t.Fatalf("version %q", f.Version)
	}
	ms := f.MethodSet()
	if _, ok := ms["Landroid/webkit/WebView;->addJavascriptInterface"]; !ok {
		t.Fatalf("missing method, got %v", f.Methods)
	}
	if len(f.Fields) != 1 || f.Fields[0] != "Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER" {
		t.Fatalf("fields %v", f.Fields)
	}
	if len(f.Classes) != 1 || f.Classes[0].Name != "Lcom/example/TrustAll;" ||
		len(f.Classes[0].Interfaces) != 1 || f.Classes[0].Interfaces[0] != "Ljavax/net/ssl/X509TrustManager;" {
		t.Fatalf("classes %+v", f.Classes)
	}
	found := false
	for _, s := range f.Strings {
		if s == "AES/ECB/PKCS5Padding" {
			found = true
		}
	}
	if !found {
		t.Fatal("string constant missing")
	}
}

func TestParseRejectsGarbageAndSurvivesCorruption(t *testing.T) {
	if _, err := dex.Parse([]byte("nope")); err == nil {
		t.Fatal("expected error")
	}
	b := fixture.BuildDex(fixture.DexSpec{Methods: []string{"La/B;->c"}, Strings: []string{"x"}})
	for i := 0x20; i < len(b); i += 3 {
		c := append([]byte{}, b...)
		c[i] ^= 0xff
		_, _ = dex.Parse(c)
	}
	for i := 0; i < len(b); i += 11 {
		_, _ = dex.Parse(b[:i])
	}
}
