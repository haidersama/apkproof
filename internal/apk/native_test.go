package apk

import (
	"os"
	"runtime"
	"testing"
)

func TestAnalyzeELFOnRealBinary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs an ELF binary")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	nl, err := analyzeELF("lib/arm64-v8a/libtest.so", b)
	if err != nil {
		t.Fatal(err)
	}
	if nl.ABI != "arm64-v8a" || !nl.Is64 {
		t.Fatalf("unexpected result %+v", nl)
	}
	if nl.ExecStack {
		t.Error("Go test binary should not have an executable stack")
	}
	if _, err := analyzeELF("lib/x/libbad.so", []byte("not an elf")); err == nil {
		t.Error("expected error for garbage")
	}
}
