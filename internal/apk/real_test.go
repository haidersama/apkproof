package apk

import (
	"os"
	"testing"
)

// TestRealAPK runs against a real APK when APKPROOF_TEST_APK is set.
func TestRealAPK(t *testing.T) {
	p := os.Getenv("APKPROOF_TEST_APK")
	if p == "" {
		t.Skip("set APKPROOF_TEST_APK to run")
	}
	a, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("pkg=%s min=%d target=%d comps=%d dex=%d native=%d warnings=%v", a.Manifest.Package, a.Manifest.MinSDK, a.Manifest.TargetSDK, len(a.Manifest.Components), len(a.Dex), len(a.Native), a.Warnings)
	t.Logf("signing: v1=%v v2=%v v3=%v certs=%+v", a.Signing.V1, a.Signing.V2, a.Signing.V3, a.Signing.Certs)
	for _, d := range a.Dex {
		t.Logf("dex v%s strings=%d methods=%d classes=%d", d.Version, len(d.Strings), len(d.Methods), len(d.Classes))
	}
	if a.NSC != nil {
		t.Logf("nsc: %+v", *a.NSC)
	}
}
