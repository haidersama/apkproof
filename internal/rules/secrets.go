package rules

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/haidersama/apkproof/internal/model"
)

type secretPattern struct {
	Name string
	Re   *regexp.Regexp
	High bool // high severity when matched
}

var secretPatterns = []secretPattern{
	{"AWS access key ID", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), true},
	// Header plus a base64 body: libraries that merely mention the header string do not match.
	{"Private key block", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----\s*[A-Za-z0-9+/=]{40,}`), true},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[0-9A-Za-z-]{10,}\b`), true},
	{"GitHub token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`), true},
	{"Stripe live secret key", regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{24,}\b`), true},
	{"SendGrid API key", regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`), true},
	{"Telegram bot token", regexp.MustCompile(`\b[0-9]{8,10}:AA[0-9A-Za-z_-]{33}\b`), true},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), false},
	{"JSON Web Token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`), false},
}

var (
	httpURL     = regexp.MustCompile(`\bhttp://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}`)
	firebaseURL = regexp.MustCompile(`https://[a-z0-9-]+(?:-default-rtdb)?\.(?:firebaseio\.com|firebasedatabase\.app)`)
)

// ignoredHosts are namespaces and loopback hosts that appear in nearly every
// app and are not real cleartext endpoints.
var ignoredHosts = map[string]bool{
	"schemas.android.com": true, "www.w3.org": true, "xmlpull.org": true, "localhost": true,
	"127.0.0.1": true, "10.0.2.2": true, "www.apache.org": true, "apache.org": true,
	"java.sun.com": true, "xml.org": true, "ns.adobe.com": true, "purl.org": true,
	"example.com": true, "example.org": true, "www.example.com": true, "schemas.microsoft.com": true,
	"www.opengis.net": true, "relaxng.org": true, "xml.apache.org": true, "www.slf4j.org": true,
	"www.gnu.org": true, "docs.oracle.com": true, "json-schema.org": true, "www.iana.org": true,
}

// isJavaIdentifierHost spots "hosts" that are really Java feature or property
// names such as javax.xml.transform.dom.DOMResult/feature.
func isJavaIdentifierHost(host string) bool {
	for _, p := range []string{"javax.", "java.", "org.xml.", "org.w3c.", "android.", "com.sun.", "sun."} {
		if strings.HasPrefix(host, p) {
			return true
		}
	}
	return false
}

func redact(s string) string {
	if len(s) <= 10 {
		return "****"
	}
	return s[:4] + "…" + s[len(s)-2:]
}

type secretHit struct {
	pattern string
	value   string
	where   string
}

func (c *ctx) secretRules() {
	var hits []secretHit
	seen := map[string]bool{}
	scanText := func(text []byte, where string) {
		for _, p := range secretPatterns {
			for _, m := range p.Re.FindAll(text, 20) {
				k := p.Name + "|" + string(m)
				if seen[k] {
					continue
				}
				seen[k] = true
				hits = append(hits, secretHit{p.Name, string(m), where})
			}
		}
	}

	httpSeen := map[string]bool{}
	var httpURLs []string
	fireSeen := map[string]bool{}
	var fire []string

	scanURLs := func(text []byte, where string) {
		for _, m := range httpURL.FindAll(text, 50) {
			u, err := url.Parse(string(m))
			if err != nil || u.Host == "" {
				continue
			}
			host := strings.ToLower(u.Hostname())
			if isJavaIdentifierHost(host) || ignoredHosts[host] || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") {
				continue
			}
			s := string(m)
			if len(s) > 120 {
				s = s[:120] + "…"
			}
			if !httpSeen[s] {
				httpSeen[s] = true
				httpURLs = append(httpURLs, fmt.Sprintf("%s (%s)", s, where))
			}
		}
		for _, m := range firebaseURL.FindAll(text, 10) {
			if !fireSeen[string(m)] {
				fireSeen[string(m)] = true
				fire = append(fire, string(m)+" ("+where+")")
			}
		}
	}

	for i, d := range c.a.Dex {
		where := "classes.dex"
		if i > 0 {
			where = fmt.Sprintf("classes%d.dex", i+1)
		}
		for _, s := range d.Strings {
			if len(s) < 8 || len(s) > 4096 {
				continue
			}
			b := []byte(s)
			scanText(b, where)
			scanURLs(b, where)
		}
	}
	for _, t := range c.a.Texts {
		scanText(t.Data, t.Name)
		scanURLs(t.Data, t.Name)
	}

	if len(hits) > 0 {
		high := false
		var ev []string
		for _, h := range hits {
			ev = append(ev, fmt.Sprintf("%s %s in %s", h.pattern, redact(h.value), h.where))
			for _, p := range secretPatterns {
				if p.Name == h.pattern && p.High {
					high = true
				}
			}
		}
		sort.Strings(ev)
		f := c.add("APX-C001", model.ConfHigh, ev...)
		if !high {
			f.Severity = model.Medium
			f.Confidence = model.ConfMedium
			f.Evidence = append(f.Evidence, "values are redacted; Google API keys and JWTs may be intentionally public — check their restrictions and expiry")
		}
	}
	if len(httpURLs) > 0 {
		sort.Strings(httpURLs)
		more := 0
		if len(httpURLs) > 15 {
			more = len(httpURLs) - 15
			httpURLs = httpURLs[:15]
		}
		if more > 0 {
			httpURLs = append(httpURLs, fmt.Sprintf("… and %d more", more))
		}
		c.add("APX-C002", model.ConfMedium, httpURLs...)
	}
	if len(fire) > 0 {
		sort.Strings(fire)
		c.add("APX-C011", model.ConfHigh, fire...)
	}
}

func (c *ctx) nativeRules() {
	var weak, unaligned []string
	for _, n := range c.a.Native {
		var issues []string
		if !n.Stripped && !n.StackCanary {
			issues = append(issues, "no stack canary")
		}
		if n.ExecStack {
			issues = append(issues, "executable stack")
		}
		if n.TextRel {
			issues = append(issues, "text relocations")
		}
		if len(issues) > 0 {
			weak = append(weak, fmt.Sprintf("%s: %s", n.Path, strings.Join(issues, ", ")))
		}
		if n.Is64 && !n.PageAligned16K {
			unaligned = append(unaligned, n.Path)
		}
	}
	if len(weak) > 0 {
		c.add("APX-N001", model.ConfMedium, weak...)
	}
	if len(unaligned) > 0 {
		f := c.add("APX-N002", model.ConfHigh, unaligned...)
		if c.a.Manifest.TargetSDK >= 35 {
			f.Severity = model.Medium
			f.Evidence = append(f.Evidence, "targetSdkVersion >= 35: Google Play requires 16 KiB support")
		}
	}
}

// SecretMatch is a credential-looking value found in arbitrary text.
type SecretMatch struct {
	Type  string
	Value string
	High  bool
}

// FindSecrets scans text for well-known credential formats. The dynamic
// verifier reuses it on logcat output and app storage.
func FindSecrets(b []byte) []SecretMatch {
	var out []SecretMatch
	for _, p := range secretPatterns {
		for _, m := range p.Re.FindAll(b, 10) {
			out = append(out, SecretMatch{Type: p.Name, Value: string(m), High: p.High})
		}
	}
	return out
}

// Redact hides the middle of a secret for display.
func Redact(s string) string { return redact(s) }
