package rules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/haidersama/apkproof/internal/apk"
	"github.com/haidersama/apkproof/internal/model"
)

// thirdPartyPrefixes marks SDK components that are exported by design. They
// are still reported, but at info severity.
var thirdPartyPrefixes = []string{
	"androidx.", "com.google.android.gms.", "com.google.firebase.", "com.google.android.play.",
	"com.facebook.", "com.crashlytics.", "io.fabric.", "com.onesignal.", "com.google.android.datatransport.",
	"com.google.android.libraries.", "com.google.mlkit.", "com.huawei.", "com.xiaomi.", "com.appsflyer.",
}

func isThirdParty(name string) bool {
	for _, p := range thirdPartyPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

var sensitivePerms = map[string]string{
	"android.permission.READ_SMS":                      "read SMS",
	"android.permission.SEND_SMS":                      "send SMS",
	"android.permission.RECEIVE_SMS":                   "receive SMS",
	"android.permission.READ_CONTACTS":                 "read contacts",
	"android.permission.READ_CALL_LOG":                 "read call log",
	"android.permission.RECORD_AUDIO":                  "record audio",
	"android.permission.CAMERA":                        "camera",
	"android.permission.ACCESS_FINE_LOCATION":          "precise location",
	"android.permission.ACCESS_BACKGROUND_LOCATION":    "background location",
	"android.permission.READ_PHONE_STATE":              "phone identifiers",
	"android.permission.SYSTEM_ALERT_WINDOW":           "draw over other apps",
	"android.permission.REQUEST_INSTALL_PACKAGES":      "install packages",
	"android.permission.MANAGE_EXTERNAL_STORAGE":       "all-files access",
	"android.permission.QUERY_ALL_PACKAGES":            "list all installed apps",
	"android.permission.BIND_ACCESSIBILITY_SERVICE":    "accessibility service",
	"android.permission.BIND_DEVICE_ADMIN":             "device admin",
	"android.permission.WRITE_EXTERNAL_STORAGE":        "legacy external storage write",
	"android.permission.READ_EXTERNAL_STORAGE":         "legacy external storage read",
	"android.permission.READ_MEDIA_IMAGES":             "read photos",
	"android.permission.BODY_SENSORS":                  "body sensors",
	"android.permission.USE_BIOMETRIC":                 "biometrics",
	"android.permission.ACCESS_COARSE_LOCATION":        "approximate location",
	"android.permission.GET_ACCOUNTS":                  "list accounts",
	"android.permission.WRITE_SETTINGS":                "modify system settings",
	"android.permission.RECEIVE_BOOT_COMPLETED":        "",
	"android.permission.READ_PRIVILEGED_PHONE_STATE":   "privileged phone state",
	"android.permission.CALL_PHONE":                    "place calls",
	"android.permission.PROCESS_OUTGOING_CALLS":        "intercept outgoing calls",
	"android.permission.READ_CALENDAR":                 "read calendar",
	"android.permission.ACTIVITY_RECOGNITION":          "activity recognition",
	"android.permission.USE_FULL_SCREEN_INTENT":        "full screen intents",
	"android.permission.SCHEDULE_EXACT_ALARM":          "",
	"android.permission.INSTALL_PACKAGES":              "install packages silently",
	"android.permission.CHANGE_WIFI_STATE":             "",
	"android.permission.ACCESS_MEDIA_LOCATION":         "photo location metadata",
	"android.permission.READ_MEDIA_VIDEO":              "read videos",
	"android.permission.READ_MEDIA_AUDIO":              "read audio",
	"android.permission.BLUETOOTH_CONNECT":             "",
	"android.permission.POST_NOTIFICATIONS":            "",
	"android.permission.FOREGROUND_SERVICE_LOCATION":   "",
	"android.permission.FOREGROUND_SERVICE_MICROPHONE": "",
}

func (c *ctx) manifestRules() {
	m := c.a.Manifest

	if m.Debuggable {
		f := c.add("APX-M001", model.ConfHigh, `android:debuggable="true"`)
		f.Target = &model.Target{Kind: "app", Name: m.Package}
	}
	if m.TestOnly {
		c.add("APX-M007", model.ConfHigh, `android:testOnly="true"`)
	}

	// Backup.
	if m.AllowBackup == nil || *m.AllowBackup {
		var ev []string
		if m.AllowBackup == nil {
			ev = append(ev, "android:allowBackup not set (defaults to true)")
		} else {
			ev = append(ev, `android:allowBackup="true"`)
		}
		if m.TargetSDK >= 31 && !m.HasDataExtraction {
			ev = append(ev, "no android:dataExtractionRules declared (targetSdk >= 31)")
		} else if m.TargetSDK < 31 && !m.HasFullBackupRules {
			ev = append(ev, "no android:fullBackupContent rules declared")
		}
		// Only worth reporting when there are no backup rules at all.
		if (m.TargetSDK >= 31 && !m.HasDataExtraction) || (m.TargetSDK < 31 && !m.HasFullBackupRules) {
			f := c.add("APX-M002", model.ConfHigh, ev...)
			f.Target = &model.Target{Kind: "app", Name: m.Package}
		}
	}

	// Cleartext.
	switch {
	case m.UsesCleartext != nil && *m.UsesCleartext:
		c.add("APX-M003", model.ConfHigh, `android:usesCleartextTraffic="true"`)
	case m.UsesCleartext == nil && !m.HasNSCAttr && m.TargetSDK > 0 && m.TargetSDK < 28:
		c.add("APX-M003", model.ConfMedium,
			fmt.Sprintf("targetSdkVersion=%d allows cleartext by default and no networkSecurityConfig restricts it", m.TargetSDK))
	}
	if n := c.a.NSC; n != nil {
		var ev []string
		if n.BaseCleartext != nil && *n.BaseCleartext {
			ev = append(ev, "base-config permits cleartext traffic")
		}
		for _, d := range n.CleartextDomains {
			ev = append(ev, "cleartext permitted for "+d)
		}
		if n.TrustsUserCAs {
			ev = append(ev, "trusts user-installed CAs outside debug-overrides")
		}
		if len(ev) > 0 {
			ev = append(ev, "file: "+n.File)
			c.add("APX-M012", model.ConfHigh, ev...)
		}
	}

	// SDK levels.
	if m.TargetSDK > 0 && m.TargetSDK < 33 {
		f := c.add("APX-M008", model.ConfHigh, fmt.Sprintf("targetSdkVersion=%d", m.TargetSDK))
		if m.TargetSDK < 28 {
			f.Severity = model.Medium
		}
	}
	if m.MinSDK > 0 && m.MinSDK < 24 {
		c.add("APX-M009", model.ConfHigh, fmt.Sprintf("minSdkVersion=%d", m.MinSDK))
	}

	// Components.
	for _, comp := range m.Components {
		if !m.Exported(comp) || comp.Launcher {
			continue
		}
		weakPerm := ""
		protected := false
		for _, p := range []string{comp.Permission, comp.ReadPermission, comp.WritePermission} {
			if p == "" {
				continue
			}
			if lvl, declared := m.PermLevels[p]; declared && lvl&0xf == 0 {
				weakPerm = p
				continue
			}
			protected = true
		}
		if comp.Kind == "provider" {
			c.providerFinding(comp, weakPerm)
			continue
		}
		if protected {
			continue
		}
		ev := []string{fmt.Sprintf("%s %s is exported", comp.Kind, comp.Name)}
		if comp.ExportedAttr == nil {
			ev[0] += " implicitly (it declares an intent-filter)"
		}
		if len(comp.Actions) > 0 {
			ev = append(ev, "actions: "+strings.Join(comp.Actions, ", "))
		}
		if weakPerm != "" {
			ev = append(ev, fmt.Sprintf("guarded only by %s which has protectionLevel=normal", weakPerm))
		}
		f := c.add("APX-M004", model.ConfHigh, ev...)
		f.Component = comp.Name
		t := &model.Target{Kind: comp.Kind, Name: comp.Name}
		if len(comp.Actions) > 0 {
			t.Action = comp.Actions[0]
		}
		f.Target = t
		switch {
		case isThirdParty(comp.Name):
			f.Severity = model.Info
			f.Evidence = append(f.Evidence, "third-party SDK component")
		case comp.Kind == "activity":
			f.Severity = model.Low
		default:
			f.Severity = model.Medium
		}
	}

	c.permissionRules()
	c.deepLinkRules()
}

func (c *ctx) providerFinding(comp apk.Component, weakPerm string) {
	unguarded := comp.Permission == "" && comp.ReadPermission == "" && comp.WritePermission == ""
	partial := comp.Permission == "" && (comp.ReadPermission == "") != (comp.WritePermission == "")
	protected := !unguarded && !partial && weakPerm == ""
	if comp.GrantURIPerms {
		f := c.add("APX-M006", model.ConfHigh, "grantUriPermissions=\"true\" on "+comp.Name)
		f.Component = comp.Name
	}
	if protected {
		return
	}
	ev := []string{"provider " + comp.Name + " is exported"}
	if len(comp.Authorities) > 0 {
		ev = append(ev, "authorities: "+strings.Join(comp.Authorities, ", "))
	}
	switch {
	case partial:
		ev = append(ev, "only one of readPermission/writePermission is set")
	case weakPerm != "":
		ev = append(ev, fmt.Sprintf("guarded only by %s which has protectionLevel=normal", weakPerm))
	}
	f := c.add("APX-M005", model.ConfHigh, ev...)
	f.Component = comp.Name
	t := &model.Target{Kind: "provider", Name: comp.Name}
	if len(comp.Authorities) > 0 {
		t.Authority = comp.Authorities[0]
	}
	f.Target = t
	if isThirdParty(comp.Name) {
		f.Severity = model.Info
		f.Evidence = append(f.Evidence, "third-party SDK component")
	}
}

func (c *ctx) permissionRules() {
	var hits []string
	seen := map[string]bool{}
	for _, p := range c.a.Manifest.Permissions {
		desc, ok := sensitivePerms[p]
		if !ok || desc == "" || seen[p] {
			continue
		}
		seen[p] = true
		hits = append(hits, fmt.Sprintf("%s (%s)", strings.TrimPrefix(p, "android.permission."), desc))
	}
	if len(hits) > 0 {
		sort.Strings(hits)
		c.add("APX-M011", model.ConfHigh, hits...)
	}
}

func (c *ctx) deepLinkRules() {
	var ev []string
	seen := map[string]bool{}
	for _, d := range c.a.Manifest.DeepLinks {
		if d.AutoVerify {
			continue
		}
		key := d.Scheme + "://" + d.Host
		if seen[key] {
			continue
		}
		seen[key] = true
		kind := "custom scheme"
		if d.Scheme == "http" || d.Scheme == "https" {
			if !d.Browsable {
				continue
			}
			kind = "web link without autoVerify"
		}
		ev = append(ev, fmt.Sprintf("%s (%s) handled by %s", key, kind, d.Component))
	}
	if len(ev) > 0 {
		sort.Strings(ev)
		c.add("APX-M010", model.ConfMedium, ev...)
	}
}

func (c *ctx) signingRules() {
	s := c.a.Signing
	m := c.a.Manifest
	if s.Unsigned() {
		c.add("APX-S004", model.ConfHigh, "no META-INF signature files and no APK Signing Block")
		return
	}
	for _, ci := range s.Certs {
		if ci.DebugCert {
			c.add("APX-S001", model.ConfHigh, "certificate subject: "+ci.Subject)
			break
		}
	}
	if s.V1 && !s.V2 && !s.V3 && m.MinSDK < 26 {
		c.add("APX-S002", model.ConfHigh, fmt.Sprintf("v1 only, minSdkVersion=%d", m.MinSDK))
	}
	var ev []string
	weak := false
	for _, ci := range s.Certs {
		sa := strings.ToUpper(ci.SigAlg)
		if strings.Contains(sa, "MD5") || strings.Contains(sa, "SHA1") || strings.Contains(sa, "MD2") {
			ev = append(ev, "weak signature algorithm "+ci.SigAlg)
			weak = true
		}
		if ci.KeyBits > 0 && ci.KeyBits < 2048 {
			ev = append(ev, fmt.Sprintf("RSA key is only %d bits", ci.KeyBits))
			weak = true
		}
		if !ci.NotAfter.IsZero() && ci.NotAfter.Before(c.opts.Now) {
			ev = append(ev, "certificate expired on "+ci.NotAfter.Format("2006-01-02"))
		}
	}
	if len(ev) > 0 {
		f := c.add("APX-S003", model.ConfHigh, ev...)
		if !weak {
			f.Severity = model.Low
		}
	}
}
