package apk

import (
	"strings"

	"github.com/haidersama/apkproof/internal/axml"
)

// Component is an activity, service, receiver or provider.
type Component struct {
	Kind            string // activity, service, receiver, provider
	Name            string // fully qualified class name
	ExportedAttr    *bool  // value of android:exported, nil when unset
	HasIntentFilter bool
	Permission      string
	ReadPermission  string
	WritePermission string
	Authorities     []string
	GrantURIPerms   bool
	Actions         []string
	Categories      []string
	Launcher        bool
}

// DeepLink is an intent filter that accepts a URI scheme.
type DeepLink struct {
	Component  string
	Scheme     string
	Host       string
	AutoVerify bool
	Browsable  bool
}

// Manifest is the part of AndroidManifest.xml that apkproof cares about.
type Manifest struct {
	Package     string
	VersionName string
	VersionCode string
	// Split is the android split name; it is empty for a base APK.
	Split              string
	MinSDK             int
	TargetSDK          int
	Debuggable         bool
	TestOnly           bool
	AllowBackup        *bool
	UsesCleartext      *bool
	HasNSCAttr         bool
	HasFullBackupRules bool
	HasDataExtraction  bool
	Permissions        []string
	// PermLevels maps permissions declared by this app to their protectionLevel
	// (0 normal, 1 dangerous, 2 signature, 3 signatureOrSystem...).
	PermLevels map[string]int
	Components []Component
	DeepLinks  []DeepLink
}

// Exported reports whether the component is reachable by other apps.
func (m *Manifest) Exported(c Component) bool {
	if c.ExportedAttr != nil {
		return *c.ExportedAttr
	}
	if c.Kind == "provider" {
		// Providers were exported by default until API 17.
		return m.TargetSDK > 0 && m.TargetSDK < 17
	}
	return c.HasIntentFilter
}

// ParseManifest turns the parsed XML tree into a Manifest.
func ParseManifest(root *axml.Node) *Manifest {
	m := &Manifest{
		Package:     root.Str("package"),
		VersionName: root.Str("versionName"),
		VersionCode: root.Str("versionCode"),
		Split:       root.Str("split"),
	}
	if root.Name != "manifest" {
		return m
	}
	for _, s := range root.Elements("uses-sdk") {
		if v, ok := s.Int("minSdkVersion"); ok {
			m.MinSDK = v
		}
		if v, ok := s.Int("targetSdkVersion"); ok {
			m.TargetSDK = v
		}
	}
	if m.TargetSDK == 0 {
		m.TargetSDK = m.MinSDK
	}
	for _, p := range root.Elements("uses-permission") {
		if n := p.Str("name"); n != "" {
			m.Permissions = append(m.Permissions, n)
		}
	}
	for _, p := range root.Elements("uses-permission-sdk-23") {
		if n := p.Str("name"); n != "" {
			m.Permissions = append(m.Permissions, n)
		}
	}
	for _, p := range root.Elements("permission") {
		if n := p.Str("name"); n != "" {
			if m.PermLevels == nil {
				m.PermLevels = map[string]int{}
			}
			lvl, _ := p.Int("protectionLevel")
			m.PermLevels[n] = lvl
		}
	}
	for _, app := range root.Elements("application") {
		if v, set := app.Bool("debuggable"); set {
			m.Debuggable = v
		}
		if v, set := app.Bool("testOnly"); set && v {
			m.TestOnly = true
		}
		if v, set := app.Bool("allowBackup"); set {
			m.AllowBackup = &v
		}
		if v, set := app.Bool("usesCleartextTraffic"); set {
			m.UsesCleartext = &v
		}
		_, m.HasNSCAttr = app.Attr("networkSecurityConfig")
		_, m.HasFullBackupRules = app.Attr("fullBackupContent")
		_, m.HasDataExtraction = app.Attr("dataExtractionRules")
		for _, kind := range []string{"activity", "activity-alias", "service", "receiver", "provider"} {
			for _, n := range app.Elements(kind) {
				c := parseComponent(m, kind, n)
				m.Components = append(m.Components, c)
				m.DeepLinks = append(m.DeepLinks, deepLinks(c.Name, n)...)
			}
		}
	}
	if v, set := root.Bool("testOnly"); set && v {
		m.TestOnly = true
	}
	return m
}

func parseComponent(m *Manifest, kind string, n *axml.Node) Component {
	if kind == "activity-alias" {
		kind = "activity"
	}
	c := Component{
		Kind:            kind,
		Name:            qualify(m.Package, n.Str("name")),
		Permission:      n.Str("permission"),
		ReadPermission:  n.Str("readPermission"),
		WritePermission: n.Str("writePermission"),
	}
	if v, set := n.Bool("exported"); set {
		c.ExportedAttr = &v
	}
	if v, set := n.Bool("grantUriPermissions"); set {
		c.GrantURIPerms = v
	}
	if a := n.Str("authorities"); a != "" {
		for _, s := range strings.Split(a, ";") {
			if s = strings.TrimSpace(s); s != "" {
				c.Authorities = append(c.Authorities, s)
			}
		}
	}
	for _, f := range n.Elements("intent-filter") {
		c.HasIntentFilter = true
		isMain, isLauncher := false, false
		for _, a := range f.Elements("action") {
			act := a.Str("name")
			c.Actions = append(c.Actions, act)
			if act == "android.intent.action.MAIN" {
				isMain = true
			}
		}
		for _, cat := range f.Elements("category") {
			name := cat.Str("name")
			c.Categories = append(c.Categories, name)
			if name == "android.intent.category.LAUNCHER" || name == "android.intent.category.LEANBACK_LAUNCHER" {
				isLauncher = true
			}
		}
		if isMain && isLauncher {
			c.Launcher = true
		}
	}
	return c
}

func deepLinks(comp string, n *axml.Node) []DeepLink {
	var out []DeepLink
	for _, f := range n.Elements("intent-filter") {
		auto, _ := f.Bool("autoVerify")
		browsable := false
		for _, cat := range f.Elements("category") {
			if cat.Str("name") == "android.intent.category.BROWSABLE" {
				browsable = true
			}
		}
		for _, d := range f.Elements("data") {
			if s := d.Str("scheme"); s != "" {
				out = append(out, DeepLink{Component: comp, Scheme: s, Host: d.Str("host"), AutoVerify: auto, Browsable: browsable})
			}
		}
	}
	return out
}

func qualify(pkg, name string) string {
	switch {
	case name == "":
		return ""
	case strings.HasPrefix(name, "."):
		return pkg + name
	case !strings.Contains(name, "."):
		return pkg + "." + name
	}
	return name
}
