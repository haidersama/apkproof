// Package apk opens an Android package and extracts everything the rules need:
// the manifest, DEX identifier tables, signing information, native library
// properties and the network security configuration.
//
// Nothing is ever extracted to disk and every read is size-capped, so a
// hostile APK cannot write files or exhaust memory through zip tricks.
package apk

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/haidersama/apkproof/internal/axml"
	"github.com/haidersama/apkproof/internal/dex"
)

const (
	maxEntry     = 256 << 20 // largest single entry we will read
	maxTextEntry = 2 << 20   // largest asset/resource we scan for secrets
	maxTotal     = 1 << 30   // total bytes we will read from one APK
	maxEntries   = 100_000
)

// TextFile is a small text-like entry (asset, raw resource, arsc).
type TextFile struct {
	Name string
	Data []byte
}

// APK is a fully parsed package.
type APK struct {
	Path     string
	SHA256   string
	Size     int64
	Entries  []string
	Manifest *Manifest
	Dex      []*dex.File
	Signing  Signing
	Native   []NativeLib
	NSC      *NetworkSecurityConfig
	Texts    []TextFile
	Warnings []string
	// Bundle is set when the file was a store bundle rather than a plain APK.
	Bundle *Bundle
}

// errNoManifest is returned for a zip that is neither an APK nor a bundle.
var errNoManifest = errors.New("AndroidManifest.xml is missing or unreadable; this does not look like an APK")

// Open parses the APK at path. Store bundles (XAPK, bundletool .apks and
// similar zips of split APKs) are accepted too: the base APK is scanned and
// the code, native libraries and assets of its splits are merged into it.
func Open(p string) (*APK, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)

	zr, err := openZip(raw)
	if err != nil {
		return nil, err
	}
	var a *APK
	budget := int64(maxTotal)
	switch {
	case hasEntry(zr, "AndroidManifest.xml"):
		a, err = parse(zr, raw, &budget)
	case len(innerAPKs(zr)) > 0:
		a, err = openBundle(zr, &budget)
	default:
		err = errNoManifest
	}
	if err != nil {
		return nil, err
	}
	a.Path, a.Size, a.SHA256 = p, st.Size(), hex.EncodeToString(sum[:])
	return a, nil
}

func openZip(raw []byte) (*zip.Reader, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("not a valid zip/APK: %w", err)
	}
	if len(zr.File) > maxEntries {
		return nil, errors.New("too many entries in archive")
	}
	return zr, nil
}

func hasEntry(zr *zip.Reader, name string) bool {
	for _, f := range zr.File {
		if path.Clean(f.Name) == name {
			return true
		}
	}
	return false
}

// readCapped reads one zip entry, refusing entries larger than limit or than
// what is left of *budget, and charging what it read to *budget.
func readCapped(f *zip.File, limit int64, budget *int64) ([]byte, error) {
	if int64(f.UncompressedSize64) > limit {
		return nil, fmt.Errorf("%s is too large (%d bytes)", f.Name, f.UncompressedSize64)
	}
	if int64(f.UncompressedSize64) > *budget {
		return nil, errors.New("archive exceeds total read budget")
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s decompresses past its declared size", f.Name)
	}
	*budget -= int64(len(b))
	return b, nil
}

// parse reads one APK from its zip directory. raw is the whole APK, needed for
// the APK Signing Block. Every byte decompressed is charged to budget, which a
// bundle shares across all of its APKs.
func parse(zr *zip.Reader, raw []byte, budget *int64) (*APK, error) {
	a := &APK{}
	read := func(f *zip.File, limit int64) ([]byte, error) { return readCapped(f, limit, budget) }
	warn := func(format string, args ...any) { a.Warnings = append(a.Warnings, fmt.Sprintf(format, args...)) }

	var v1Certs [][]byte
	for _, f := range zr.File {
		name := path.Clean(f.Name)
		a.Entries = append(a.Entries, f.Name)
		if f.FileInfo().IsDir() {
			continue
		}
		lower := strings.ToLower(name)
		switch {
		case name == "AndroidManifest.xml":
			b, err := read(f, maxEntry)
			if err != nil {
				warn("manifest: %v", err)
				continue
			}
			root, err := axml.Parse(b)
			if err != nil {
				warn("manifest: %v", err)
				continue
			}
			a.Manifest = ParseManifest(root)
		case strings.HasSuffix(lower, ".dex") && !strings.Contains(name, "/"):
			b, err := read(f, maxEntry)
			if err != nil {
				warn("%s: %v", name, err)
				continue
			}
			d, err := dex.Parse(b)
			if err != nil {
				warn("%s: %v", name, err)
				continue
			}
			a.Dex = append(a.Dex, d)
		case strings.HasPrefix(name, "META-INF/") && isSigBlockFile(lower):
			b, err := read(f, 1<<20)
			if err == nil {
				v1Certs = append(v1Certs, b)
			}
		case strings.HasPrefix(name, "res/xml/") && strings.HasSuffix(lower, ".xml"):
			b, err := read(f, maxTextEntry)
			if err != nil {
				continue
			}
			if root, err := axml.Parse(b); err == nil && root.Name == "network-security-config" {
				a.NSC = parseNSC(root, name)
			}
		case strings.HasPrefix(name, "lib/") && strings.HasSuffix(lower, ".so"):
			b, err := read(f, maxEntry)
			if err != nil {
				warn("%s: %v", name, err)
				continue
			}
			if nl, err := analyzeELF(name, b); err == nil {
				a.Native = append(a.Native, nl)
			} else {
				warn("%s: %v", name, err)
			}
		case isScannableText(name, f.UncompressedSize64):
			b, err := read(f, maxTextEntry)
			if err == nil {
				a.Texts = append(a.Texts, TextFile{Name: name, Data: b})
			}
		}
	}
	if a.Manifest == nil {
		return nil, errNoManifest
	}
	a.Signing = readSigning(raw, v1Certs)
	sort.Slice(a.Native, func(i, j int) bool { return a.Native[i].Path < a.Native[j].Path })
	return a, nil
}

func isSigBlockFile(lower string) bool {
	return strings.HasSuffix(lower, ".rsa") || strings.HasSuffix(lower, ".dsa") || strings.HasSuffix(lower, ".ec")
}

func isScannableText(name string, size uint64) bool {
	if size == 0 || size > maxTextEntry {
		return false
	}
	switch {
	case strings.HasPrefix(name, "assets/"), strings.HasPrefix(name, "res/raw/"):
		ext := strings.ToLower(path.Ext(name))
		switch ext {
		case ".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp3", ".mp4", ".ogg", ".ttf", ".otf", ".woff", ".woff2", ".so", ".dex", ".zip", ".apk":
			return false
		}
		return true
	case name == "resources.arsc":
		return true
	}
	return false
}
