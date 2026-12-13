package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/haidersama/apkproof/internal/model"
)

func paint(on bool, code, s string) string {
	if !on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func sevColor(s model.Severity) string {
	switch s {
	case model.Critical, model.High:
		return "1;31"
	case model.Medium:
		return "33"
	case model.Low:
		return "36"
	}
	return "2"
}

func statusTag(s model.Status) string {
	switch s {
	case model.StatusConfirmed:
		return "CONFIRMED ON DEVICE"
	case model.StatusNotReproduced:
		return "NOT REPRODUCED"
	case model.StatusUnverified:
		return "UNVERIFIED"
	}
	return "static"
}

func clean(s string) string {
	// Evidence comes from an untrusted APK: drop control characters so it cannot
	// inject terminal escape sequences.
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func renderText(w io.Writer, r *model.Report, o Options) error {
	lang := o.Lang
	p := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }

	p("%s %s — %s", r.Tool, r.Version, r.Mode)
	p("%s: %s", tr(lang, "package"), clean(r.App.Package))
	if r.App.VersionName != "" || r.App.VersionCode != "" {
		p("%s: %s (%s)", tr(lang, "version"), clean(r.App.VersionName), clean(r.App.VersionCode))
	}
	p("%s: %d / %d", tr(lang, "sdk"), r.App.MinSDK, r.App.TargetSDK)
	p("%s: %s", tr(lang, "sha"), r.App.SHA256)
	if d := r.Dynamic; d != nil {
		p("%s: %s (Android API %s, %s)", tr(lang, "device"), d.Serial, d.SDK, d.ABI)
	}
	p("")
	sc := countStatus(r)
	line := summaryLine(r, lang)
	if r.Dynamic != nil {
		line += fmt.Sprintf("  [%d %s, %d %s, %d %s]", sc.Confirmed, strings.ToLower(tr(lang, "confirmed")),
			sc.NotReproduced, strings.ToLower(tr(lang, "not_reproduced")), sc.Unverified, strings.ToLower(tr(lang, "unverified")))
	}
	p("%s: %s", tr(lang, "summary"), line)
	p("")

	for _, f := range sortedFindings(r) {
		title, desc, fix := localized(f, lang)
		head := fmt.Sprintf("[%s] %s  %s", strings.ToUpper(string(f.Severity)), f.RuleID, clean(title))
		p("%s", paint(o.Color, sevColor(f.Severity), head))
		meta := fmt.Sprintf("    %s · %s · %s %s", statusTag(f.Status), f.Category, tr(lang, "confidence"), f.Confidence)
		if f.CWE != "" {
			meta += " · " + f.CWE
		}
		if f.Status == model.StatusConfirmed {
			meta = paint(o.Color, "1;32", meta)
		} else if f.Status == model.StatusNotReproduced {
			meta = paint(o.Color, "2", meta)
		}
		p("%s", meta)
		if f.Component != "" {
			p("    -> %s", clean(f.Component))
		}
		for _, e := range f.Evidence {
			p("    • %s", clean(e))
		}
		for _, e := range f.Proof {
			p("    ✔ %s", clean(e))
		}
		if f.Status != model.StatusNotReproduced {
			p("    %s: %s", tr(lang, "why"), desc)
			p("    %s: %s", tr(lang, "fix"), fix)
		}
		p("")
	}
	if len(r.Findings) == 0 {
		p("%s", tr(lang, "none"))
	}
	if r.Dynamic != nil && len(r.Dynamic.Notes) > 0 {
		p("%s:", tr(lang, "notes"))
		for _, n := range r.Dynamic.Notes {
			p("  - %s", clean(n))
		}
	}
	if len(r.Warnings) > 0 {
		p("%s:", tr(lang, "warnings"))
		for _, n := range r.Warnings {
			p("  - %s", clean(n))
		}
	}
	return nil
}
