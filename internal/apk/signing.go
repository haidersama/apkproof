package apk

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"time"
)

// CertInfo is a summary of one signing certificate.
type CertInfo struct {
	Subject    string
	Issuer     string
	NotAfter   time.Time
	SigAlg     string
	KeyBits    int
	DebugCert  bool
	SelfSigned bool
}

// Signing describes how the APK is signed.
type Signing struct {
	V1    bool
	V2    bool
	V3    bool
	Certs []CertInfo
}

// Unsigned reports whether no signature scheme was found at all.
func (s Signing) Unsigned() bool { return !s.V1 && !s.V2 && !s.V3 }

const (
	idV2  = 0x7109871a
	idV3  = 0xf05368c0
	idV31 = 0x1b93ad61
)

func readSigning(raw []byte, v1 [][]byte) Signing {
	var s Signing
	var certs []*x509.Certificate

	if len(v1) > 0 {
		s.V1 = true
		for _, b := range v1 {
			certs = append(certs, findCerts(b)...)
		}
	}
	if pairs := signingBlockPairs(raw); pairs != nil {
		for id, val := range pairs {
			switch id {
			case idV2:
				s.V2 = true
			case idV3, idV31:
				s.V3 = true
			default:
				continue
			}
			certs = append(certs, certsFromSignersBlock(val)...)
		}
	}
	seen := map[string]bool{}
	for _, c := range certs {
		key := string(c.Raw)
		if seen[key] {
			continue
		}
		seen[key] = true
		ci := CertInfo{
			Subject:    c.Subject.String(),
			Issuer:     c.Issuer.String(),
			NotAfter:   c.NotAfter,
			SigAlg:     c.SignatureAlgorithm.String(),
			DebugCert:  isDebugSubject(c.Subject.CommonName, c.Subject.String()),
			SelfSigned: c.Subject.String() == c.Issuer.String(),
		}
		if pk, ok := c.PublicKey.(*rsa.PublicKey); ok {
			ci.KeyBits = pk.N.BitLen()
		}
		s.Certs = append(s.Certs, ci)
	}
	return s
}

// isDebugSubject recognises the Android debug certificate and the publicly
// available AOSP test key (CN=Android, O=Android, L=Mountain View).
func isDebugSubject(cn, full string) bool {
	if cn == "Android Debug" || bytes.Contains([]byte(full), []byte("Android Debug")) {
		return true
	}
	return cn == "Android" && bytes.Contains([]byte(full), []byte("O=Android")) && bytes.Contains([]byte(full), []byte("Mountain View"))
}

// signingBlockPairs locates the APK Signing Block and returns its ID/value pairs.
func signingBlockPairs(raw []byte) map[uint32][]byte {
	const magic = "APK Sig Block 42"
	// End of central directory record: last 22+ bytes.
	start := len(raw) - 22
	if start < 0 {
		return nil
	}
	lo := len(raw) - (22 + 0xffff)
	if lo < 0 {
		lo = 0
	}
	eocd := -1
	for i := start; i >= lo; i-- {
		if raw[i] == 0x50 && raw[i+1] == 0x4b && raw[i+2] == 5 && raw[i+3] == 6 {
			eocd = i
			break
		}
	}
	if eocd < 0 {
		return nil
	}
	cd := int(binary.LittleEndian.Uint32(raw[eocd+16:]))
	if cd < 32 || cd > len(raw) {
		return nil
	}
	if string(raw[cd-16:cd]) != magic {
		return nil
	}
	size := binary.LittleEndian.Uint64(raw[cd-24:])
	if size < 24 || size > uint64(cd) {
		return nil
	}
	blockStart := cd - int(size) - 8
	if blockStart < 0 {
		return nil
	}
	pairs := raw[blockStart+8 : cd-24]
	out := map[uint32][]byte{}
	for len(pairs) >= 12 {
		l := binary.LittleEndian.Uint64(pairs)
		if l < 4 || l > uint64(len(pairs)-8) {
			break
		}
		id := binary.LittleEndian.Uint32(pairs[8:])
		out[id] = pairs[12 : 8+int(l)]
		pairs = pairs[8+int(l):]
	}
	return out
}

func readLP(b []byte) (val, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n < 0 || n > len(b)-4 {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// certsFromSignersBlock extracts certificates from a v2 or v3 signer sequence.
func certsFromSignersBlock(v []byte) []*x509.Certificate {
	var out []*x509.Certificate
	signers, _, ok := readLP(v)
	if !ok {
		return nil
	}
	for len(signers) > 0 {
		signer, rest, ok := readLP(signers)
		if !ok {
			break
		}
		signers = rest
		signedData, _, ok := readLP(signer)
		if !ok {
			continue
		}
		_, afterDigests, ok := readLP(signedData)
		if !ok {
			continue
		}
		certSeq, _, ok := readLP(afterDigests)
		if !ok {
			continue
		}
		for len(certSeq) > 0 {
			der, rest, ok := readLP(certSeq)
			if !ok {
				break
			}
			certSeq = rest
			if c, err := x509.ParseCertificate(der); err == nil {
				out = append(out, c)
			}
		}
	}
	return out
}

// findCerts scans a PKCS#7 blob for embedded DER certificates.
func findCerts(b []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for i := 0; i+4 < len(b); i++ {
		if b[i] != 0x30 || b[i+1] != 0x82 {
			continue
		}
		n := int(binary.BigEndian.Uint16(b[i+2:])) + 4
		if n < 64 || i+n > len(b) {
			continue
		}
		if c, err := x509.ParseCertificate(b[i : i+n]); err == nil {
			out = append(out, c)
			i += n - 1
		}
	}
	return out
}
