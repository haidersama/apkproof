// Package fixture builds small synthetic APK files for tests. It is not used
// by the apkproof binary.
package fixture

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const androidNS = "http://schemas.android.com/apk/res/android"

// ---------------------------------------------------------------- AXML

type axmlPool struct {
	idx  map[string]int
	list []string
}

func (p *axmlPool) add(s string) int {
	if p.idx == nil {
		p.idx = map[string]int{}
	}
	if i, ok := p.idx[s]; ok {
		return i
	}
	p.idx[s] = len(p.list)
	p.list = append(p.list, s)
	return len(p.list) - 1
}

func le16(v int) []byte { b := make([]byte, 2); binary.LittleEndian.PutUint16(b, uint16(v)); return b }
func le32(v int) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, uint32(v)); return b }

func (p *axmlPool) encode(useUTF16 bool) []byte {
	var data bytes.Buffer
	offsets := make([]int, len(p.list))
	for i, s := range p.list {
		offsets[i] = data.Len()
		if useUTF16 {
			u := utf16.Encode([]rune(s))
			data.Write(le16(len(u)))
			for _, c := range u {
				data.Write(le16(int(c)))
			}
			data.Write(le16(0))
		} else {
			data.WriteByte(byte(len([]rune(s))))
			data.WriteByte(byte(len(s)))
			data.WriteString(s)
			data.WriteByte(0)
		}
	}
	for data.Len()%4 != 0 {
		data.WriteByte(0)
	}
	hsz := 28
	strStart := hsz + 4*len(p.list)
	var out bytes.Buffer
	out.Write(le16(0x0001))
	out.Write(le16(hsz))
	out.Write(le32(strStart + data.Len()))
	out.Write(le32(len(p.list)))
	out.Write(le32(0))
	flags := 0
	if !useUTF16 {
		flags = 1 << 8
	}
	out.Write(le32(flags))
	out.Write(le32(strStart))
	out.Write(le32(0))
	for _, o := range offsets {
		out.Write(le32(o))
	}
	out.Write(data.Bytes())
	return out.Bytes()
}

// EncodeAXML converts textual XML to Android binary XML.
func EncodeAXML(src string, useUTF16 bool) ([]byte, error) {
	dec := xml.NewDecoder(strings.NewReader(src))
	var pool axmlPool
	var body bytes.Buffer
	line := 1

	intAttrs := map[string]bool{"minSdkVersion": true, "targetSdkVersion": true, "versionCode": true}

	for {
		tok, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			var attrs bytes.Buffer
			n := 0
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
					continue
				}
				ns := -1
				if a.Name.Space != "" {
					ns = pool.add(a.Name.Space)
				}
				name := pool.add(a.Name.Local)
				var raw, dtype, data int
				raw = -1
				switch {
				case a.Value == "true" || a.Value == "false":
					dtype = 0x12
					if a.Value == "true" {
						data = -1
					}
				case intAttrs[a.Name.Local]:
					v, _ := strconv.Atoi(a.Value)
					dtype, data = 0x10, v
				case strings.HasPrefix(a.Value, "@"):
					dtype, data = 0x01, 0x7f010000+pool.add(a.Value)
				default:
					raw = pool.add(a.Value)
					dtype, data = 0x03, raw
				}
				attrs.Write(le32(ns))
				attrs.Write(le32(name))
				attrs.Write(le32(raw))
				attrs.Write(le16(8))
				attrs.WriteByte(0)
				attrs.WriteByte(byte(dtype))
				attrs.Write(le32(data))
				n++
			}
			nsIdx := -1
			if t.Name.Space != "" {
				nsIdx = pool.add(t.Name.Space)
			}
			nameIdx := pool.add(t.Name.Local)
			size := 16 + 20 + attrs.Len()
			body.Write(le16(0x0102))
			body.Write(le16(16))
			body.Write(le32(size))
			body.Write(le32(line))
			body.Write(le32(-1))
			body.Write(le32(nsIdx))
			body.Write(le32(nameIdx))
			body.Write(le16(20))
			body.Write(le16(20))
			body.Write(le16(n))
			body.Write(le16(0))
			body.Write(le16(0))
			body.Write(le16(0))
			body.Write(attrs.Bytes())
			line++
		case xml.CharData:
			text := strings.TrimSpace(string(t))
			if text == "" {
				break
			}
			body.Write(le16(0x0104))
			body.Write(le16(16))
			body.Write(le32(28))
			body.Write(le32(line))
			body.Write(le32(-1))
			body.Write(le32(pool.add(text)))
			body.Write(le16(8))
			body.WriteByte(0)
			body.WriteByte(0x03)
			body.Write(le32(pool.add(text)))
		case xml.EndElement:
			nsIdx := -1
			if t.Name.Space != "" {
				nsIdx = pool.add(t.Name.Space)
			}
			nameIdx := pool.add(t.Name.Local)
			body.Write(le16(0x0103))
			body.Write(le16(16))
			body.Write(le32(24))
			body.Write(le32(line))
			body.Write(le32(-1))
			body.Write(le32(nsIdx))
			body.Write(le32(nameIdx))
			line++
		}
	}
	p := pool.encode(useUTF16)
	var out bytes.Buffer
	out.Write(le16(0x0003))
	out.Write(le16(8))
	out.Write(le32(8 + len(p) + body.Len()))
	out.Write(p)
	out.Write(body.Bytes())
	return out.Bytes(), nil
}

// ----------------------------------------------------------------- DEX

// ClassSpec describes a class definition.
type ClassSpec struct {
	Name       string
	Super      string
	Interfaces []string
}

// DexSpec describes a DEX file to build.
type DexSpec struct {
	Strings []string // extra string constants
	Methods []string // "Lcom/x/Y;->name"
	Fields  []string // "Lcom/x/Y;->NAME"
	Classes []ClassSpec
}

// BuildDex builds a minimal DEX file holding only identifier tables.
func BuildDex(spec DexSpec) []byte {
	var strs []string
	sidx := map[string]int{}
	addStr := func(s string) int {
		if i, ok := sidx[s]; ok {
			return i
		}
		sidx[s] = len(strs)
		strs = append(strs, s)
		return len(strs) - 1
	}
	var types []string
	tidx := map[string]int{}
	addType := func(s string) int {
		if i, ok := tidx[s]; ok {
			return i
		}
		addStr(s)
		tidx[s] = len(types)
		types = append(types, s)
		return len(types) - 1
	}
	split := func(ref string) (string, string) {
		i := strings.Index(ref, "->")
		return ref[:i], ref[i+2:]
	}

	type member struct{ cls, name int }
	var methods, fields []member
	for _, m := range spec.Methods {
		c, n := split(m)
		methods = append(methods, member{addType(c), addStr(n)})
	}
	for _, f := range spec.Fields {
		c, n := split(f)
		fields = append(fields, member{addType(c), addStr(n)})
	}
	type class struct {
		cls, super int
		ifaces     []int
	}
	var classes []class
	for _, c := range spec.Classes {
		k := class{cls: addType(c.Name), super: -1}
		if c.Super != "" {
			k.super = addType(c.Super)
		}
		for _, i := range c.Interfaces {
			k.ifaces = append(k.ifaces, addType(i))
		}
		classes = append(classes, k)
	}
	for _, s := range spec.Strings {
		addStr(s)
	}

	strIDs := 0x70
	typeIDs := strIDs + 4*len(strs)
	fieldIDs := typeIDs + 4*len(types)
	methodIDs := fieldIDs + 8*len(fields)
	classDefs := methodIDs + 8*len(methods)
	data := classDefs + 32*len(classes)

	var dataBuf bytes.Buffer
	strOffsets := make([]int, len(strs))
	for i, s := range strs {
		strOffsets[i] = data + dataBuf.Len()
		n := len(s)
		for n >= 0x80 {
			dataBuf.WriteByte(byte(n&0x7f) | 0x80)
			n >>= 7
		}
		dataBuf.WriteByte(byte(n))
		dataBuf.WriteString(s)
		dataBuf.WriteByte(0)
	}
	for dataBuf.Len()%4 != 0 {
		dataBuf.WriteByte(0)
	}
	ifaceOffsets := make([]int, len(classes))
	for i, c := range classes {
		if len(c.ifaces) == 0 {
			continue
		}
		ifaceOffsets[i] = data + dataBuf.Len()
		dataBuf.Write(le32(len(c.ifaces)))
		for _, t := range c.ifaces {
			dataBuf.Write(le16(t))
		}
		for dataBuf.Len()%4 != 0 {
			dataBuf.WriteByte(0)
		}
	}

	var out bytes.Buffer
	hdr := make([]byte, 0x70)
	copy(hdr, "dex\n035\x00")
	put := func(off, v int) { binary.LittleEndian.PutUint32(hdr[off:], uint32(v)) }
	put(0x20, data+dataBuf.Len()) // file_size
	put(0x24, 0x70)               // header_size
	put(0x28, 0x12345678)         // endian tag
	put(0x38, len(strs))
	put(0x3c, strIDs)
	put(0x40, len(types))
	put(0x44, typeIDs)
	put(0x50, len(fields))
	put(0x54, fieldIDs)
	put(0x58, len(methods))
	put(0x5c, methodIDs)
	put(0x60, len(classes))
	put(0x64, classDefs)
	out.Write(hdr)
	for _, o := range strOffsets {
		out.Write(le32(o))
	}
	for _, t := range types {
		out.Write(le32(sidx[t]))
	}
	for _, f := range fields {
		out.Write(le16(f.cls))
		out.Write(le16(0))
		out.Write(le32(f.name))
	}
	for _, m := range methods {
		out.Write(le16(m.cls))
		out.Write(le16(0))
		out.Write(le32(m.name))
	}
	for i, c := range classes {
		out.Write(le32(c.cls))
		out.Write(le32(1))
		if c.super < 0 {
			out.Write(le32(-1))
		} else {
			out.Write(le32(c.super))
		}
		out.Write(le32(ifaceOffsets[i]))
		out.Write(le32(-1))
		out.Write(le32(0))
		out.Write(le32(0))
		out.Write(le32(0))
	}
	out.Write(dataBuf.Bytes())
	return out.Bytes()
}

// --------------------------------------------------------------- certs

// SelfSignedCert returns a DER certificate with the given common name.
func SelfSignedCert(cn string, notAfter time.Time) []byte {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return der
}

// ----------------------------------------------------------------- APK

// APKSpec describes an APK to build.
type APKSpec struct {
	ManifestXML string
	UTF16       bool
	Dex         []DexSpec
	Files       map[string][]byte
	V1Cert      []byte   // placed in META-INF/CERT.RSA (raw DER, enough for our scanner)
	V2Certs     [][]byte // placed into an APK Signing Block v2 entry
	// PatchManifest, when set, may rewrite the encoded binary manifest
	// (used to inject bytes that XML cannot carry).
	PatchManifest func([]byte) []byte
}

// BuildAPK writes a synthetic APK to path.
func BuildAPK(path string, spec APKSpec) error {
	b, err := APKBytes(spec)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// BuildZip writes a plain zip with the given entries, in sorted order. Tests
// use it to wrap APKs from APKBytes into store bundles (XAPK, .apks).
func BuildZip(path string, files map[string][]byte) error {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			return err
		}
		if _, err := w.Write(files[n]); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// APKBytes builds a synthetic APK in memory.
func APKBytes(spec APKSpec) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, b []byte) error {
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	}
	if spec.ManifestXML != "" {
		m, err := EncodeAXML(spec.ManifestXML, spec.UTF16)
		if err != nil {
			return nil, err
		}
		if spec.PatchManifest != nil {
			m = spec.PatchManifest(m)
		}
		if err := add("AndroidManifest.xml", m); err != nil {
			return nil, err
		}
	}
	for i, d := range spec.Dex {
		name := "classes.dex"
		if i > 0 {
			name = fmt.Sprintf("classes%d.dex", i+1)
		}
		if err := add(name, BuildDex(d)); err != nil {
			return nil, err
		}
	}
	for n, b := range spec.Files {
		if err := add(n, b); err != nil {
			return nil, err
		}
	}
	if spec.V1Cert != nil {
		if err := add("META-INF/CERT.SF", []byte("Signature-Version: 1.0\n")); err != nil {
			return nil, err
		}
		if err := add("META-INF/CERT.RSA", append([]byte{0x30, 0x82, 0, 0}, spec.V1Cert...)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if len(spec.V2Certs) > 0 {
		out = injectSigningBlock(out, v2Value(spec.V2Certs))
	}
	return out, nil
}

func lp(b []byte) []byte { return append(le32(len(b)), b...) }

func v2Value(certs [][]byte) []byte {
	var certSeq []byte
	for _, c := range certs {
		certSeq = append(certSeq, lp(c)...)
	}
	signedData := append(lp(nil), lp(certSeq)...) // digests (empty), certificates
	signedData = append(signedData, lp(nil)...)   // additional attributes
	signer := append(lp(signedData), lp(nil)...)  // signatures
	signer = append(signer, lp(nil)...)           // public key
	return lp(lp(signer))
}

func injectSigningBlock(zipBytes, v2 []byte) []byte {
	eocd := bytes.LastIndex(zipBytes, []byte{0x50, 0x4b, 0x05, 0x06})
	cdOff := int(binary.LittleEndian.Uint32(zipBytes[eocd+16:]))

	pair := append(le64(4+len(v2)), le32(0x7109871a)...)
	pair = append(pair, v2...)
	size := len(pair) + 8 + 16
	var blk bytes.Buffer
	blk.Write(le64(size))
	blk.Write(pair)
	blk.Write(le64(size))
	blk.WriteString("APK Sig Block 42")

	out := append([]byte{}, zipBytes[:cdOff]...)
	out = append(out, blk.Bytes()...)
	out = append(out, zipBytes[cdOff:]...)
	newEOCD := eocd + blk.Len()
	binary.LittleEndian.PutUint32(out[newEOCD+16:], uint32(cdOff+blk.Len()))
	return out
}

func le64(v int) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, uint64(v)); return b }
