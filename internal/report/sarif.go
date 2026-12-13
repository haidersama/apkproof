package report

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/haidersama/apkproof/internal/model"
	"github.com/haidersama/apkproof/internal/rules"
)

type sarifMsg struct {
	Text string `json:"text"`
}

func sarifLevel(s model.Severity) string {
	switch s {
	case model.Critical, model.High:
		return "error"
	case model.Medium:
		return "warning"
	}
	return "note"
}

func securitySeverity(s model.Severity) string {
	switch s {
	case model.Critical:
		return "9.5"
	case model.High:
		return "8.0"
	case model.Medium:
		return "5.5"
	case model.Low:
		return "3.0"
	}
	return "1.0"
}

func renderSARIF(w io.Writer, r *model.Report) error {
	type rule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription sarifMsg       `json:"shortDescription"`
		FullDescription  sarifMsg       `json:"fullDescription"`
		Help             sarifMsg       `json:"help"`
		DefaultConfig    map[string]any `json:"defaultConfiguration"`
		Properties       map[string]any `json:"properties"`
	}
	var rs []rule
	index := map[string]int{}
	for _, m := range rules.All() {
		index[m.ID] = len(rs)
		tags := []string{"security", "android", m.Category}
		if m.CWE != "" {
			tags = append(tags, "external/cwe/"+strings.ToLower(m.CWE))
		}
		rs = append(rs, rule{
			ID: m.ID, Name: strings.ReplaceAll(m.Title, " ", ""),
			ShortDescription: sarifMsg{m.Title},
			FullDescription:  sarifMsg{m.Description},
			Help:             sarifMsg{m.Remediation},
			DefaultConfig:    map[string]any{"level": sarifLevel(m.Severity)},
			Properties:       map[string]any{"tags": tags, "security-severity": securitySeverity(m.Severity)},
		})
	}

	var results []map[string]any
	for _, f := range r.Findings {
		text := f.Title
		if len(f.Evidence) > 0 {
			text += ": " + strings.Join(f.Evidence, "; ")
		}
		if len(text) > 1500 {
			text = text[:1500] + "…"
		}
		loc := map[string]any{
			"physicalLocation": map[string]any{"artifactLocation": map[string]any{"uri": r.App.File}},
		}
		if f.Component != "" {
			loc["logicalLocations"] = []map[string]any{{"name": f.Component, "kind": "member"}}
		}
		res := map[string]any{
			"ruleId":    f.RuleID,
			"ruleIndex": index[f.RuleID],
			"level":     sarifLevel(f.Severity),
			"message":   sarifMsg{text},
			"locations": []any{loc},
			"properties": map[string]any{
				"status": f.Status, "confidence": f.Confidence, "severity": f.Severity, "proof": f.Proof,
			},
			"partialFingerprints": map[string]string{"apkproof/v1": r.App.SHA256 + ":" + f.RuleID + ":" + f.Component},
		}
		if f.Status == model.StatusNotReproduced {
			res["suppressions"] = []map[string]any{{
				"kind": "external", "status": "accepted",
				"justification": "Checked on a device and did not reproduce: " + strings.Join(f.Proof, "; "),
			}}
		}
		results = append(results, res)
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": r.Tool, "version": r.Version,
				"informationUri": "https://github.com/haidersama/apkproof",
				"rules":          rs,
			}},
			"results": results,
			"properties": map[string]any{
				"package": r.App.Package, "sha256": r.App.SHA256, "mode": r.Mode,
			},
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
