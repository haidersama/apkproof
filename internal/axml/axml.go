// Package axml parses Android binary XML (AXML), the format used for
// AndroidManifest.xml and compiled resource XML files inside an APK.
package axml

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"unicode/utf16"
)

const (
	chunkXML        = 0x0003
	chunkStringPool = 0x0001
	chunkResMap     = 0x0180
	chunkStartNS    = 0x0100
	chunkEndNS      = 0x0101
	chunkStartElem  = 0x0102
	chunkEndElem    = 0x0103
	chunkCDATA      = 0x0104

	typeReference = 0x01
	typeAttribute = 0x02
	typeString    = 0x03
	typeFloat     = 0x04
	typeIntDec    = 0x10
	typeIntHex    = 0x11
	typeBoolean   = 0x12

	maxStrings  = 1 << 20
	maxDepth    = 512
	maxElements = 1 << 20
)

// Attr is one XML attribute.
type Attr struct {
	NS    string
	Name  string
	Value string
	Type  uint8
	Data  uint32
}

// Node is an XML element.
type Node struct {
	Name     string
	Text     string // concatenated character data, trimmed by callers as needed
	Attrs    []Attr
	Children []*Node
	Parent   *Node
}

// Attr returns the attribute with the given local name.
func (n *Node) Attr(name string) (Attr, bool) {
	for _, a := range n.Attrs {
		if a.Name == name {
			return a, true
		}
	}
	return Attr{}, false
}

// Str returns the attribute value, or "" when it is missing.
func (n *Node) Str(name string) string {
	a, _ := n.Attr(name)
	return a.Value
}

// Bool returns the boolean value of an attribute and whether it was set.
func (n *Node) Bool(name string) (value, set bool) {
	a, ok := n.Attr(name)
	if !ok {
		return false, false
	}
	switch a.Type {
	case typeBoolean, typeIntDec, typeIntHex:
		return a.Data != 0, true
	}
	return a.Value == "true", true
}

// Int returns the integer value of an attribute and whether it was set and numeric.
func (n *Node) Int(name string) (int, bool) {
	a, ok := n.Attr(name)
	if !ok {
		return 0, false
	}
	switch a.Type {
	case typeIntDec, typeIntHex:
		return int(int32(a.Data)), true
	}
	v, err := strconv.Atoi(a.Value)
	return v, err == nil
}

// Elements returns direct children with the given element name.
func (n *Node) Elements(name string) []*Node {
	var out []*Node
	for _, c := range n.Children {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// Walk visits n and all descendants depth first.
func (n *Node) Walk(fn func(*Node)) {
	fn(n)
	for _, c := range n.Children {
		c.Walk(fn)
	}
}

// knownAttrIDs lets us recover attribute names from the resource map when a
// packer blanked the string pool entry.
var knownAttrIDs = map[uint32]string{
	0x01010001: "label",
	0x01010003: "name",
	0x01010006: "permission",
	0x01010007: "readPermission",
	0x01010008: "writePermission",
	0x0101000e: "enabled",
	0x0101000f: "debuggable",
	0x01010010: "exported",
	0x01010018: "authorities",
	0x0101001b: "grantUriPermissions",
	0x01010027: "scheme",
	0x01010028: "host",
	0x0101020c: "minSdkVersion",
	0x0101021b: "versionCode",
	0x0101021c: "versionName",
	0x01010270: "targetSdkVersion",
	0x01010272: "testOnly",
	0x01010280: "allowBackup",
	0x010104ec: "usesCleartextTraffic",
	0x010104ee: "autoVerify",
	0x01010527: "networkSecurityConfig",
}

type stringPool []string

func (p stringPool) get(i int32) string {
	if i < 0 || int(i) >= len(p) {
		return ""
	}
	return p[i]
}

// Parse decodes a binary XML document and returns its root element.
func Parse(b []byte) (*Node, error) {
	if len(b) < 8 {
		return nil, errors.New("axml: too short")
	}
	if binary.LittleEndian.Uint16(b[0:]) != chunkXML {
		return nil, errors.New("axml: bad magic (not binary XML)")
	}
	hdr := int(binary.LittleEndian.Uint16(b[2:]))
	total := int(binary.LittleEndian.Uint32(b[4:]))
	if total > len(b) || total < hdr {
		total = len(b)
	}
	if hdr < 8 {
		hdr = 8
	}

	var (
		pool     stringPool
		resMap   []uint32
		root     *Node
		cur      *Node
		depth    int
		elements int
	)

	for off := hdr; off+8 <= total; {
		typ := binary.LittleEndian.Uint16(b[off:])
		hsz := int(binary.LittleEndian.Uint16(b[off+2:]))
		sz := int(binary.LittleEndian.Uint32(b[off+4:]))
		if sz < 8 || off+sz > total {
			return nil, fmt.Errorf("axml: bad chunk size %d at %d", sz, off)
		}
		chunk := b[off : off+sz]

		switch typ {
		case chunkStringPool:
			p, err := parsePool(chunk)
			if err != nil {
				return nil, err
			}
			pool = p
		case chunkResMap:
			if hsz <= sz {
				for i := hsz; i+4 <= sz; i += 4 {
					resMap = append(resMap, binary.LittleEndian.Uint32(chunk[i:]))
				}
			}
		case chunkStartElem:
			elements++
			depth++
			if depth > maxDepth || elements > maxElements {
				return nil, errors.New("axml: document too deep or too large")
			}
			n, err := parseStart(chunk, pool, resMap)
			if err != nil {
				return nil, err
			}
			if cur != nil {
				n.Parent = cur
				cur.Children = append(cur.Children, n)
			} else if root == nil {
				root = n
			}
			cur = n
		case chunkEndElem:
			depth--
			if cur != nil {
				cur = cur.Parent
			}
		case chunkCDATA:
			// 16 byte header, then the text string index.
			if cur != nil && len(chunk) >= 20 {
				cur.Text += pool.get(int32(binary.LittleEndian.Uint32(chunk[16:])))
			}
		case chunkStartNS, chunkEndNS:
			// namespaces are resolved through the string pool
		}
		off += sz
	}
	if root == nil {
		return nil, errors.New("axml: no root element")
	}
	return root, nil
}

func parseStart(chunk []byte, pool stringPool, resMap []uint32) (*Node, error) {
	// 16 byte chunk header followed by the 20 byte element extension.
	if len(chunk) < 36 {
		return nil, errors.New("axml: truncated start element")
	}
	ext := chunk[16:]
	nameIdx := int32(binary.LittleEndian.Uint32(ext[4:]))
	attrStart := int(binary.LittleEndian.Uint16(ext[8:]))
	attrSize := int(binary.LittleEndian.Uint16(ext[10:]))
	attrCount := int(binary.LittleEndian.Uint16(ext[12:]))
	if attrSize < 20 {
		return nil, errors.New("axml: bad attribute size")
	}
	n := &Node{Name: pool.get(nameIdx)}
	for i := 0; i < attrCount; i++ {
		o := attrStart + i*attrSize
		if o < 0 || o+20 > len(ext) {
			return nil, errors.New("axml: attribute out of range")
		}
		a := ext[o:]
		ns := int32(binary.LittleEndian.Uint32(a[0:]))
		nm := int32(binary.LittleEndian.Uint32(a[4:]))
		raw := int32(binary.LittleEndian.Uint32(a[8:]))
		dtype := a[15]
		data := binary.LittleEndian.Uint32(a[16:])

		attr := Attr{NS: pool.get(ns), Name: pool.get(nm), Type: dtype, Data: data}
		if attr.Name == "" && nm >= 0 && int(nm) < len(resMap) {
			attr.Name = knownAttrIDs[resMap[nm]]
		}
		switch dtype {
		case typeString:
			if raw >= 0 {
				attr.Value = pool.get(raw)
			} else {
				attr.Value = pool.get(int32(data))
			}
		case typeBoolean:
			attr.Value = strconv.FormatBool(data != 0)
		case typeIntDec:
			attr.Value = strconv.Itoa(int(int32(data)))
		case typeIntHex:
			attr.Value = fmt.Sprintf("0x%x", data)
		case typeReference:
			attr.Value = fmt.Sprintf("@0x%08x", data)
		case typeAttribute:
			attr.Value = fmt.Sprintf("?0x%08x", data)
		case typeFloat:
			attr.Value = strconv.FormatFloat(float64(math.Float32frombits(data)), 'g', -1, 32)
		default:
			if raw >= 0 {
				attr.Value = pool.get(raw)
			} else {
				attr.Value = fmt.Sprintf("0x%x", data)
			}
		}
		n.Attrs = append(n.Attrs, attr)
	}
	return n, nil
}

func parsePool(chunk []byte) (stringPool, error) {
	if len(chunk) < 28 {
		return nil, errors.New("axml: truncated string pool")
	}
	hsz := int(binary.LittleEndian.Uint16(chunk[2:]))
	count := int(binary.LittleEndian.Uint32(chunk[8:]))
	flags := binary.LittleEndian.Uint32(chunk[16:])
	strStart := int(binary.LittleEndian.Uint32(chunk[20:]))
	utf8 := flags&(1<<8) != 0
	if count < 0 || count > maxStrings || hsz+4*count > len(chunk) {
		return nil, errors.New("axml: bad string pool")
	}
	out := make(stringPool, count)
	for i := 0; i < count; i++ {
		off := strStart + int(binary.LittleEndian.Uint32(chunk[hsz+4*i:]))
		if off < 0 || off >= len(chunk) {
			continue
		}
		if utf8 {
			out[i] = readUTF8(chunk[off:])
		} else {
			out[i] = readUTF16(chunk[off:])
		}
	}
	return out, nil
}

func readUTF8(b []byte) string {
	i := 0
	// character length (skipped), then byte length.
	if len(b) < 2 {
		return ""
	}
	if b[i]&0x80 != 0 {
		i += 2
	} else {
		i++
	}
	if i >= len(b) {
		return ""
	}
	n := int(b[i])
	if b[i]&0x80 != 0 {
		if i+1 >= len(b) {
			return ""
		}
		n = (int(b[i]&0x7f) << 8) | int(b[i+1])
		i += 2
	} else {
		i++
	}
	if n < 0 || i+n > len(b) {
		return ""
	}
	return string(b[i : i+n])
}

func readUTF16(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	n := int(binary.LittleEndian.Uint16(b))
	i := 2
	if n&0x8000 != 0 {
		if len(b) < 4 {
			return ""
		}
		n = ((n & 0x7fff) << 16) | int(binary.LittleEndian.Uint16(b[2:]))
		i = 4
	}
	if n < 0 || i+2*n > len(b) {
		return ""
	}
	u := make([]uint16, n)
	for k := 0; k < n; k++ {
		u[k] = binary.LittleEndian.Uint16(b[i+2*k:])
	}
	return string(utf16.Decode(u))
}
