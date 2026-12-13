package apk

import (
	"bytes"
	"debug/elf"
	"fmt"
	"strings"
)

// NativeLib records hardening properties of one shared library.
type NativeLib struct {
	Path        string
	ABI         string
	Is64        bool
	StackCanary bool
	ExecStack   bool
	TextRel     bool
	// PageAligned16K is true when every PT_LOAD segment is aligned to at
	// least 16 KiB, which Android 15+ devices with 16 KiB pages require.
	PageAligned16K bool
	Stripped       bool // true when no dynamic symbols could be read
}

func analyzeELF(name string, b []byte) (NativeLib, error) {
	nl := NativeLib{Path: name}
	parts := strings.Split(name, "/")
	if len(parts) >= 3 {
		nl.ABI = parts[1]
	}
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		return nl, fmt.Errorf("not a readable ELF: %w", err)
	}
	defer f.Close()
	nl.Is64 = f.Class == elf.ELFCLASS64

	nl.PageAligned16K = true
	loads := 0
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_GNU_STACK:
			nl.ExecStack = p.Flags&elf.PF_X != 0
		case elf.PT_LOAD:
			loads++
			if p.Align < 0x4000 {
				nl.PageAligned16K = false
			}
		}
	}
	if loads == 0 {
		nl.PageAligned16K = false
	}
	syms, err := f.DynamicSymbols()
	if err != nil {
		nl.Stripped = true
	}
	for _, s := range syms {
		if s.Name == "__stack_chk_fail" || s.Name == "__stack_chk_guard" {
			nl.StackCanary = true
		}
	}
	if vals, err := f.DynValue(elf.DT_TEXTREL); err == nil && len(vals) > 0 {
		nl.TextRel = true
	}
	return nl, nil
}
