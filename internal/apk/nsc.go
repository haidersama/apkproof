package apk

import (
	"strings"

	"github.com/haidersama/apkproof/internal/axml"
)

// NetworkSecurityConfig summarises res/xml/network_security_config.xml.
type NetworkSecurityConfig struct {
	File string
	// BaseCleartext is the base-config cleartextTrafficPermitted value, nil when unset.
	BaseCleartext *bool
	// CleartextDomains lists domain-config entries that allow cleartext.
	CleartextDomains []string
	// TrustsUserCAs is true when user-installed CAs are trusted outside debug-overrides.
	TrustsUserCAs bool
	// HasPins is true when any pin-set is declared.
	HasPins bool
	// DebugUserCAs is true when debug-overrides trusts user CAs (fine for debug builds).
	DebugUserCAs bool
}

func parseNSC(root *axml.Node, file string) *NetworkSecurityConfig {
	n := &NetworkSecurityConfig{File: file}
	for _, base := range root.Elements("base-config") {
		if v, set := base.Bool("cleartextTrafficPermitted"); set {
			n.BaseCleartext = &v
		}
		n.scanAnchors(base, false)
		n.scanPins(base)
	}
	var walk func(*axml.Node)
	walk = func(d *axml.Node) {
		if v, set := d.Bool("cleartextTrafficPermitted"); set && v {
			for _, dom := range d.Elements("domain") {
				n.CleartextDomains = append(n.CleartextDomains, domText(dom))
			}
			if len(d.Elements("domain")) == 0 {
				n.CleartextDomains = append(n.CleartextDomains, "(domain-config)")
			}
		}
		n.scanAnchors(d, false)
		n.scanPins(d)
		for _, c := range d.Elements("domain-config") {
			walk(c)
		}
	}
	for _, dc := range root.Elements("domain-config") {
		walk(dc)
	}
	for _, dbg := range root.Elements("debug-overrides") {
		n.scanAnchors(dbg, true)
	}
	return n
}

func domText(d *axml.Node) string {
	if s := strings.TrimSpace(d.Text); s != "" {
		return s
	}
	return "(domain)"
}

func (n *NetworkSecurityConfig) scanAnchors(parent *axml.Node, debug bool) {
	for _, ta := range parent.Elements("trust-anchors") {
		for _, c := range ta.Elements("certificates") {
			if c.Str("src") == "user" {
				if debug {
					n.DebugUserCAs = true
				} else {
					n.TrustsUserCAs = true
				}
			}
		}
	}
}

func (n *NetworkSecurityConfig) scanPins(parent *axml.Node) {
	if len(parent.Elements("pin-set")) > 0 {
		n.HasPins = true
	}
}
