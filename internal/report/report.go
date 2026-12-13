// Package report renders a model.Report as text, JSON, SARIF or HTML.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/haidersama/apkproof/internal/model"
	"github.com/haidersama/apkproof/internal/rules"
)

// Options control rendering.
type Options struct {
	Lang  string // "en" or "ar"
	Color bool   // ANSI colours in text output
}

// Formats lists the supported output formats.
var Formats = []string{"text", "json", "sarif", "html"}

// Render writes r in the requested format.
func Render(w io.Writer, format string, r *model.Report, o Options) error {
	if o.Lang == "" {
		o.Lang = "en"
	}
	switch format {
	case "text":
		return renderText(w, r, o)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "sarif":
		return renderSARIF(w, r)
	case "html":
		return renderHTML(w, r, o)
	}
	return fmt.Errorf("unknown format %q (use one of %s)", format, strings.Join(Formats, ", "))
}

// localized returns the title, description and remediation of a finding in lang.
func localized(f model.Finding, lang string) (title, desc, fix string) {
	title, desc, fix = f.Title, f.Description, f.Remediation
	if lang != "ar" {
		return
	}
	if m, ok := rules.Lookup(f.RuleID); ok {
		if m.TitleAR != "" {
			title = m.TitleAR
		}
		if m.DescriptionAR != "" {
			desc = m.DescriptionAR
		}
		if m.RemediationAR != "" {
			fix = m.RemediationAR
		}
	}
	return
}

var strs = map[string]map[string]string{
	"en": {
		"title": "Android security report", "package": "Package", "version": "Version", "sdk": "SDK (min / target)",
		"sha": "SHA-256", "mode": "Mode", "summary": "Summary", "evidence": "Evidence", "proof": "Proof from the device",
		"fix": "How to fix", "why": "Why it matters", "device": "Device", "notes": "Notes", "warnings": "Warnings",
		"static": "Static", "confirmed": "Confirmed on device", "not_reproduced": "Not reproduced on device",
		"unverified": "Could not verify", "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
		"none": "No findings.", "generated": "Generated", "confidence": "Confidence", "hidden": "not reproduced (hidden from totals)",
	},
	"ar": {
		"title": "تقرير أمان تطبيق أندرويد", "package": "الحزمة", "version": "الإصدار", "sdk": "SDK (الأدنى / المستهدف)",
		"sha": "SHA-256", "mode": "الوضع", "summary": "الملخص", "evidence": "الأدلة", "proof": "إثبات من الجهاز",
		"fix": "طريقة الإصلاح", "why": "لماذا يهم", "device": "الجهاز", "notes": "ملاحظات", "warnings": "تحذيرات",
		"static": "ثابت (تحليل ساكن)", "confirmed": "مؤكَّد على الجهاز", "not_reproduced": "لم يتكرر على الجهاز",
		"unverified": "تعذّر التحقق", "critical": "حرج", "high": "عالٍ", "medium": "متوسط", "low": "منخفض", "info": "معلومة",
		"none": "لا توجد نتائج.", "generated": "تاريخ الإنشاء", "confidence": "درجة الثقة", "hidden": "لم يتكرر (مستثنى من الإجمالي)",
	},
}

func tr(lang, key string) string {
	if m, ok := strs[lang]; ok {
		if s, ok := m[key]; ok {
			return s
		}
	}
	return strs["en"][key]
}

func statusLabel(lang string, s model.Status) string {
	switch s {
	case model.StatusConfirmed:
		return tr(lang, "confirmed")
	case model.StatusNotReproduced:
		return tr(lang, "not_reproduced")
	case model.StatusUnverified:
		return tr(lang, "unverified")
	}
	return tr(lang, "static")
}

var severityOrder = []model.Severity{model.Critical, model.High, model.Medium, model.Low, model.Info}

// summaryLine returns "2 high, 1 medium" style text.
func summaryLine(r *model.Report, lang string) string {
	c := r.Counts()
	var parts []string
	for _, s := range severityOrder {
		if c[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c[s], tr(lang, string(s))))
		}
	}
	if len(parts) == 0 {
		return tr(lang, "none")
	}
	return strings.Join(parts, ", ")
}

type statusCounts struct{ Confirmed, NotReproduced, Unverified int }

func countStatus(r *model.Report) statusCounts {
	var s statusCounts
	for _, f := range r.Findings {
		switch f.Status {
		case model.StatusConfirmed:
			s.Confirmed++
		case model.StatusNotReproduced:
			s.NotReproduced++
		case model.StatusUnverified:
			s.Unverified++
		}
	}
	return s
}

func sortedFindings(r *model.Report) []model.Finding {
	fs := append([]model.Finding(nil), r.Findings...)
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		ar, br := 0, 0
		if a.Status == model.StatusNotReproduced {
			ar = 1
		}
		if b.Status == model.StatusNotReproduced {
			br = 1
		}
		if ar != br {
			return ar < br
		}
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Component < b.Component
	})
	return fs
}
