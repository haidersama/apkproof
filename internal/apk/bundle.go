package apk

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
)

// maxInnerAPKs caps how many APKs inside one bundle are opened.
const maxInnerAPKs = 64

// Bundle describes the store bundle that held the scanned APK.
type Bundle struct {
	// Format is "XAPK" (APKPure style, with manifest.json), "APKS"
	// (bundletool output, with toc.pb) or "split APK" for any other
	// zip of split APKs.
	Format string
	// Base is the entry name of the base APK inside the bundle.
	Base string
	// Splits are the entry names of the split APKs merged into the scan.
	Splits []string
	// Skipped are inner APKs that were not merged, with the reason.
	Skipped []string
}

// xapkManifest is the part of an XAPK manifest.json that apkproof reads.
type xapkManifest struct {
	PackageName string `json:"package_name"`
	SplitAPKs   []struct {
		File string `json:"file"`
		ID   string `json:"id"`
	} `json:"split_apks"`
}

// innerAPKs lists the .apk entries of a zip, in a stable order. When the zip
// has bundletool's splits/ directory, its standalones/ directory is ignored:
// those are complete APKs for old devices and would duplicate the splits.
func innerAPKs(zr *zip.Reader) []*zip.File {
	var all []*zip.File
	hasSplitsDir := false
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".apk") {
			continue
		}
		if strings.HasPrefix(path.Clean(f.Name), "splits/") {
			hasSplitsDir = true
		}
		all = append(all, f)
	}
	var out []*zip.File
	for _, f := range all {
		if hasSplitsDir && strings.HasPrefix(path.Clean(f.Name), "standalones/") {
			continue
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

type innerAPK struct {
	name string
	apk  *APK
}

// openBundle opens a zip of APKs: it finds the base APK, parses it and merges
// in the code, native libraries and assets of the split APKs that belong to
// the same package. Nothing is written to disk; inner APKs are read into
// memory under the same budget as a plain APK.
func openBundle(zr *zip.Reader, budget *int64) (*APK, error) {
	files := innerAPKs(zr)
	b := &Bundle{Format: "split APK"}
	var meta xapkManifest
	for _, f := range zr.File {
		switch path.Clean(f.Name) {
		case "manifest.json":
			b.Format = "XAPK"
			if raw, err := readCapped(f, 1<<20, budget); err == nil {
				_ = json.Unmarshal(raw, &meta) // best effort: the APKs themselves are authoritative
			}
		case "toc.pb":
			b.Format = "APKS"
		}
	}
	if len(files) > maxInnerAPKs {
		return nil, fmt.Errorf("this %s bundle holds %d APKs, more than the %d apkproof will open", b.Format, len(files), maxInnerAPKs)
	}

	var parsed []innerAPK
	for _, f := range files {
		name := path.Clean(f.Name)
		raw, err := readCapped(f, maxEntry, budget)
		if err != nil {
			b.Skipped = append(b.Skipped, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		zr2, err := openZip(raw)
		if err != nil {
			b.Skipped = append(b.Skipped, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		// Inner APKs must be real APKs; bundles inside bundles are not followed.
		a, err := parse(zr2, raw, budget)
		if err != nil {
			b.Skipped = append(b.Skipped, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		parsed = append(parsed, innerAPK{name: name, apk: a})
	}

	base := pickBase(parsed, meta)
	if base < 0 {
		if len(parsed) == 0 {
			return nil, fmt.Errorf("this looks like a store bundle (%s, %d APKs inside) but none of them could be read: %s",
				b.Format, len(files), strings.Join(b.Skipped, "; "))
		}
		return nil, fmt.Errorf("this looks like a store bundle (%s, %d APKs inside) but none of them is a base APK; scan the base APK directly",
			b.Format, len(files))
	}

	out := parsed[base].apk
	b.Base = parsed[base].name
	pkg := out.Manifest.Package
	for i, in := range parsed {
		if i == base {
			continue
		}
		m := in.apk.Manifest
		switch {
		case m.Package != pkg:
			b.Skipped = append(b.Skipped, fmt.Sprintf("%s: belongs to package %q, not %q", in.name, m.Package, pkg))
			continue
		case m.Split == "":
			b.Skipped = append(b.Skipped, fmt.Sprintf("%s: a second base APK", in.name))
			continue
		}
		mergeSplit(out, in)
		b.Splits = append(b.Splits, in.name)
	}

	note := fmt.Sprintf("%s bundle: scanned base APK %s", b.Format, b.Base)
	if len(b.Splits) > 0 {
		note += fmt.Sprintf(" together with %d split APK(s): %s", len(b.Splits), strings.Join(b.Splits, ", "))
	}
	out.Warnings = append([]string{note}, out.Warnings...)
	for _, s := range b.Skipped {
		out.Warnings = append(out.Warnings, "not scanned: "+s)
	}
	out.Bundle = b
	return out, nil
}

// pickBase returns the index of the base APK, or -1. The XAPK manifest's
// "base" entry is preferred when it names a parsed APK that has no split
// name; otherwise the APK without a split name is used, preferring the
// conventional base file names when there is more than one.
func pickBase(parsed []innerAPK, meta xapkManifest) int {
	isBase := func(i int) bool { return parsed[i].apk.Manifest.Split == "" }
	for _, s := range meta.SplitAPKs {
		if s.ID != "base" {
			continue
		}
		for i := range parsed {
			if parsed[i].name == path.Clean(s.File) && isBase(i) {
				return i
			}
		}
	}
	var cands []int
	for i := range parsed {
		if isBase(i) {
			cands = append(cands, i)
		}
	}
	if len(cands) == 0 {
		return -1
	}
	for _, i := range cands {
		n := path.Base(parsed[i].name)
		if n == "base.apk" || n == "base-master.apk" ||
			(meta.PackageName != "" && n == meta.PackageName+".apk") {
			return i
		}
	}
	return cands[0]
}

// mergeSplit adds what the rules scan from a split APK to the base APK. Names
// are prefixed with the split's entry name so evidence says where they came
// from. The base's manifest, signing and network security config are kept.
func mergeSplit(base *APK, in innerAPK) {
	s := in.apk
	prefix := in.name + "!/"
	base.Dex = append(base.Dex, s.Dex...)
	for _, n := range s.Native {
		n.Path = prefix + n.Path
		base.Native = append(base.Native, n)
	}
	sort.Slice(base.Native, func(i, j int) bool { return base.Native[i].Path < base.Native[j].Path })
	for _, t := range s.Texts {
		base.Texts = append(base.Texts, TextFile{Name: prefix + t.Name, Data: t.Data})
	}
	for _, e := range s.Entries {
		base.Entries = append(base.Entries, prefix+e)
	}
	for _, w := range s.Warnings {
		base.Warnings = append(base.Warnings, prefix+w)
	}
}
