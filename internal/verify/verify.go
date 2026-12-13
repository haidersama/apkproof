package verify

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/haidersama/apkproof/internal/adb"
	"github.com/haidersama/apkproof/internal/apk"
	"github.com/haidersama/apkproof/internal/model"
	"github.com/haidersama/apkproof/internal/rules"
)

// Options tune a verification run.
type Options struct {
	// MonkeyEvents is the number of random UI events used to exercise the app
	// before the log and storage checks. Zero means the default (400);
	// a negative value disables the exercise step.
	MonkeyEvents int
	// Keep leaves the app installed afterwards.
	Keep bool
	// SkipInstall assumes the package is already installed.
	SkipInstall bool
	// Logf receives progress messages (may be nil).
	Logf func(format string, args ...any)
}

func (o Options) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// Run installs the app on d, checks every verifiable finding and returns a
// copy of findings with updated Status/Proof plus any dynamic-only findings.
func Run(ctx context.Context, d adb.Device, a *apk.APK, findings []model.Finding, o Options) ([]model.Finding, *model.DynamicInfo) {
	info := &model.DynamicInfo{Serial: d.Serial}
	out := append([]model.Finding(nil), findings...)
	pkg := a.Manifest.Package

	if !validPackage.MatchString(pkg) {
		info.Notes = append(info.Notes, fmt.Sprintf("package name %q contains characters that are unsafe to send to a device shell; dynamic checks skipped", pkg))
		return markAll(out, model.StatusUnverified, "dynamic checks skipped: unsafe package name"), info
	}

	info.SDK = d.Prop(ctx, "ro.build.version.sdk")
	info.ABI = d.Prop(ctx, "ro.product.cpu.abi")
	sdk, _ := strconv.Atoi(info.SDK)

	if !o.SkipInstall {
		o.logf("installing %s on %s", pkg, d.Serial)
		msg, err := d.Install(ctx, a.Path)
		if err != nil {
			info.Notes = append(info.Notes, "install failed: "+truncate(strings.TrimSpace(msg), 300))
			return markAll(out, model.StatusUnverified, "app could not be installed: "+truncate(strings.TrimSpace(msg), 160)), info
		}
		info.Installed = true
		if !o.Keep {
			defer d.Uninstall(context.WithoutCancel(ctx), pkg)
		}
	}

	for i := range out {
		f := &out[i]
		if f.Target == nil || ctx.Err() != nil {
			continue
		}
		m, ok := rules.Lookup(f.RuleID)
		if !ok || !m.Verifiable {
			continue
		}
		o.logf("verifying %s %s", f.RuleID, f.Component)
		v := probe(ctx, d, a, f, sdk)
		f.Status, f.Proof = v.Status, v.Proof
	}
	_, _ = d.Shell(ctx, 15*time.Second, "am force-stop "+quoteOrEmpty(pkg))

	out = append(out, runtimeChecks(ctx, d, a, out, o, info)...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity.Rank() != out[j].Severity.Rank() {
			return out[i].Severity.Rank() > out[j].Severity.Rank()
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out, info
}

func quoteOrEmpty(s string) string {
	q, err := adb.Quote(s)
	if err != nil {
		return "''"
	}
	return q
}

func markAll(fs []model.Finding, st model.Status, why string) []model.Finding {
	for i := range fs {
		if m, ok := rules.Lookup(fs[i].RuleID); ok && m.Verifiable && fs[i].Target != nil {
			fs[i].Status = st
			fs[i].Proof = []string{why}
		}
	}
	return fs
}

// probe runs the dynamic check that matches a finding's rule and target.
func probe(ctx context.Context, d adb.Device, a *apk.APK, f *model.Finding, sdk int) verdict {
	pkg := a.Manifest.Package
	t := f.Target
	unsafe := func(what string) verdict {
		return verdict{model.StatusUnverified, []string{"skipped: " + what + " contains characters that are unsafe to send to a device shell"}}
	}

	switch f.RuleID {
	case "APX-M001":
		out, _ := d.Shell(ctx, 30*time.Second, "run-as "+quoteOrEmpty(pkg)+" id")
		return judgeDebuggable(out)
	case "APX-M002":
		out, _ := d.Shell(ctx, 60*time.Second, "dumpsys package "+quoteOrEmpty(pkg))
		return judgeBackup(out)
	case "APX-M004":
		if !adb.SafeToken(t.Name) {
			return unsafe("component name")
		}
		comp, _ := adb.Quote(pkg + "/" + t.Name)
		switch t.Kind {
		case "activity":
			out, _ := d.Shell(ctx, 60*time.Second, "am start -W -n "+comp)
			return judgeActivity(out)
		case "service":
			out, _ := d.Shell(ctx, 60*time.Second, "am startservice -n "+comp)
			v, bg := judgeService(out)
			if bg && sdk >= 26 {
				out, _ = d.Shell(ctx, 60*time.Second, "am start-foreground-service -n "+comp)
				v, _ = judgeService(out)
			}
			return v
		case "receiver":
			cmd := "am broadcast -n " + comp
			if t.Action != "" && adb.SafeToken(t.Action) {
				cmd += " -a " + quoteOrEmpty(t.Action)
			}
			out, _ := d.Shell(ctx, 60*time.Second, cmd)
			return judgeReceiver(out)
		}
	case "APX-M005":
		return probeProvider(ctx, d, a, t)
	}
	return verdict{model.StatusUnverified, []string{"no dynamic check implemented for this rule"}}
}

// validPackage is the Android package-name grammar. Anything else is never
// sent to a device shell.
var validPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)*$`)

var contentURI = regexp.MustCompile(`^content://[A-Za-z0-9_.;-]+(?:/[A-Za-z0-9_./-]*)?$`)

// providerURIs returns the root URI plus up to three paths hard-coded in the
// app for the same authority.
func providerURIs(a *apk.APK, authority string) []string {
	uris := []string{"content://" + authority + "/"}
	prefix := "content://" + authority + "/"
	seen := map[string]bool{uris[0]: true}
	for _, d := range a.Dex {
		for _, s := range d.Strings {
			if strings.HasPrefix(s, prefix) && contentURI.MatchString(s) && !seen[s] {
				seen[s] = true
				uris = append(uris, s)
			}
		}
	}
	sort.Strings(uris[1:])
	if len(uris) > 4 {
		uris = uris[:4]
	}
	return uris
}

func probeProvider(ctx context.Context, d adb.Device, a *apk.APK, t *model.Target) verdict {
	if t.Authority == "" || !contentURI.MatchString("content://"+t.Authority) {
		return verdict{model.StatusUnverified, []string{"skipped: provider authority is empty or unsafe"}}
	}
	var best verdict
	for _, u := range providerURIs(a, t.Authority) {
		q, err := adb.Quote(u)
		if err != nil {
			continue
		}
		out, _ := d.Shell(ctx, 45*time.Second, "content query --uri "+q)
		v := judgeProvider(out)
		v.Proof = append([]string{"uri: " + u}, v.Proof...)
		if v.Status == model.StatusConfirmed && len(v.Proof) > 3 {
			return v // rows came back: strongest evidence
		}
		if best.Status == "" || rank(v.Status) > rank(best.Status) {
			best = v
		}
	}
	if best.Status == "" {
		return verdict{model.StatusUnverified, []string{"no usable provider URI"}}
	}
	return best
}

func rank(s model.Status) int {
	switch s {
	case model.StatusConfirmed:
		return 3
	case model.StatusNotReproduced:
		return 2
	default:
		return 1
	}
}
