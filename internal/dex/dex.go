// Package dex reads the identifier tables of a Dalvik executable (DEX) file:
// strings, types, fields, methods and class definitions. It does not decode
// bytecode, which keeps it fast and safe on hostile input.
package dex

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	headerSize = 0x70
	maxIDs     = 4_000_000
)

// Class is a class definition found in the file.
type Class struct {
	Name       string // Lcom/example/Foo;
	Super      string
	Interfaces []string
}

// File is the parsed identifier data of one DEX file.
type File struct {
	Version string
	Strings []string
	Types   []string
	Methods []string // "Lcom/example/Foo;->bar"
	Fields  []string // "Lcom/example/Foo;->BAR"
	Classes []Class
}

// MethodSet returns a set of method references for quick lookup.
func (f *File) MethodSet() map[string]struct{} {
	m := make(map[string]struct{}, len(f.Methods))
	for _, s := range f.Methods {
		m[s] = struct{}{}
	}
	return m
}

type reader struct{ b []byte }

func (r reader) u16(off int) (uint16, bool) {
	if off < 0 || off+2 > len(r.b) {
		return 0, false
	}
	return binary.LittleEndian.Uint16(r.b[off:]), true
}

func (r reader) u32(off int) (uint32, bool) {
	if off < 0 || off+4 > len(r.b) {
		return 0, false
	}
	return binary.LittleEndian.Uint32(r.b[off:]), true
}

// Parse decodes the identifier tables of a DEX file.
func Parse(b []byte) (*File, error) {
	if len(b) < headerSize {
		return nil, errors.New("dex: too short")
	}
	if string(b[0:4]) != "dex\n" || b[7] != 0 {
		return nil, errors.New("dex: bad magic")
	}
	r := reader{b}
	f := &File{Version: string(b[4:7])}

	strCnt, _ := r.u32(0x38)
	strOff, _ := r.u32(0x3c)
	typCnt, _ := r.u32(0x40)
	typOff, _ := r.u32(0x44)
	fldCnt, _ := r.u32(0x50)
	fldOff, _ := r.u32(0x54)
	mthCnt, _ := r.u32(0x58)
	mthOff, _ := r.u32(0x5c)
	clsCnt, _ := r.u32(0x60)
	clsOff, _ := r.u32(0x64)

	for _, c := range []uint32{strCnt, typCnt, fldCnt, mthCnt, clsCnt} {
		if c > maxIDs {
			return nil, fmt.Errorf("dex: implausible table size %d", c)
		}
	}
	if int(strOff)+int(strCnt)*4 > len(b) {
		return nil, errors.New("dex: string table out of range")
	}

	f.Strings = make([]string, strCnt)
	for i := 0; i < int(strCnt); i++ {
		dataOff, _ := r.u32(int(strOff) + 4*i)
		f.Strings[i] = readString(b, int(dataOff))
	}
	str := func(i uint32) string {
		if int(i) < len(f.Strings) {
			return f.Strings[i]
		}
		return ""
	}

	f.Types = make([]string, 0, typCnt)
	for i := 0; i < int(typCnt); i++ {
		idx, ok := r.u32(int(typOff) + 4*i)
		if !ok {
			break
		}
		f.Types = append(f.Types, str(idx))
	}
	typ := func(i uint32) string {
		if int(i) < len(f.Types) {
			return f.Types[i]
		}
		return ""
	}

	f.Methods = make([]string, 0, mthCnt)
	for i := 0; i < int(mthCnt); i++ {
		o := int(mthOff) + 8*i
		cls, ok1 := r.u16(o)
		nameIdx, ok2 := r.u32(o + 4)
		if !ok1 || !ok2 {
			break
		}
		f.Methods = append(f.Methods, typ(uint32(cls))+"->"+str(nameIdx))
	}

	f.Fields = make([]string, 0, fldCnt)
	for i := 0; i < int(fldCnt); i++ {
		o := int(fldOff) + 8*i
		cls, ok1 := r.u16(o)
		nameIdx, ok2 := r.u32(o + 4)
		if !ok1 || !ok2 {
			break
		}
		f.Fields = append(f.Fields, typ(uint32(cls))+"->"+str(nameIdx))
	}

	for i := 0; i < int(clsCnt); i++ {
		o := int(clsOff) + 32*i
		ci, ok1 := r.u32(o)
		si, ok2 := r.u32(o + 8)
		io, ok3 := r.u32(o + 12)
		if !ok1 || !ok2 || !ok3 {
			break
		}
		c := Class{Name: typ(ci)}
		if si != 0xffffffff {
			c.Super = typ(si)
		}
		if io != 0 {
			if n, ok := r.u32(int(io)); ok && n < 4096 {
				for k := 0; k < int(n); k++ {
					ti, ok := r.u16(int(io) + 4 + 2*k)
					if !ok {
						break
					}
					c.Interfaces = append(c.Interfaces, typ(uint32(ti)))
				}
			}
		}
		f.Classes = append(f.Classes, c)
	}
	return f, nil
}

// readString reads a string_data_item at off: a ULEB128 UTF-16 length
// followed by NUL terminated modified UTF-8.
func readString(b []byte, off int) string {
	if off < 0 || off >= len(b) {
		return ""
	}
	i := off
	for i < len(b) && b[i]&0x80 != 0 { // skip the ULEB128 length
		i++
	}
	i++
	if i > len(b) {
		return ""
	}
	end := i
	for end < len(b) && b[end] != 0 {
		end++
	}
	return string(b[i:end])
}
