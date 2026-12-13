// Package model holds the data types shared by every other apkproof package.
package model

import "time"

// Severity is the impact rating of a finding.
type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

// Rank orders severities: higher means more severe.
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	default:
		return 0
	}
}

// ParseSeverity converts a user supplied string to a Severity.
func ParseSeverity(s string) (Severity, bool) {
	switch Severity(s) {
	case Critical, High, Medium, Low, Info:
		return Severity(s), true
	}
	return "", false
}

// Confidence says how likely a static finding is to be a real issue.
type Confidence string

const (
	ConfHigh   Confidence = "high"
	ConfMedium Confidence = "medium"
	ConfLow    Confidence = "low"
)

// Status is the verification state of a finding.
type Status string

const (
	// StatusStatic means the finding comes from static analysis only.
	StatusStatic Status = "static"
	// StatusConfirmed means a live device proved the issue is exploitable
	// or observable.
	StatusConfirmed Status = "confirmed"
	// StatusNotReproduced means a live device check ran and the issue did
	// not reproduce. The finding is likely a false positive or is blocked
	// by a runtime control.
	StatusNotReproduced Status = "not_reproduced"
	// StatusUnverified means a dynamic check was attempted but could not
	// reach a verdict (for example a background-start restriction).
	StatusUnverified Status = "unverified"
)

// Target describes the thing a dynamic verifier should poke.
type Target struct {
	Kind      string `json:"kind"` // activity, service, receiver, provider, app
	Name      string `json:"name,omitempty"`
	Authority string `json:"authority,omitempty"`
	Action    string `json:"action,omitempty"`
}

// Finding is one security observation.
type Finding struct {
	RuleID      string     `json:"rule_id"`
	Title       string     `json:"title"`
	Severity    Severity   `json:"severity"`
	Confidence  Confidence `json:"confidence"`
	Status      Status     `json:"status"`
	Category    string     `json:"category"`
	CWE         string     `json:"cwe,omitempty"`
	Description string     `json:"description"`
	Remediation string     `json:"remediation"`
	Component   string     `json:"component,omitempty"`
	Evidence    []string   `json:"evidence,omitempty"`
	Proof       []string   `json:"proof,omitempty"`
	Target      *Target    `json:"target,omitempty"`
}

// AppInfo identifies the analysed package.
type AppInfo struct {
	File        string `json:"file"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size_bytes"`
	Package     string `json:"package"`
	VersionName string `json:"version_name,omitempty"`
	VersionCode string `json:"version_code,omitempty"`
	MinSDK      int    `json:"min_sdk,omitempty"`
	TargetSDK   int    `json:"target_sdk,omitempty"`
}

// DynamicInfo records how the live verification ran.
type DynamicInfo struct {
	Serial    string   `json:"serial"`
	SDK       string   `json:"sdk,omitempty"`
	ABI       string   `json:"abi,omitempty"`
	Installed bool     `json:"installed"`
	Rooted    bool     `json:"rooted"`
	Notes     []string `json:"notes,omitempty"`
}

// Report is the full result of a run.
type Report struct {
	Tool        string       `json:"tool"`
	Version     string       `json:"version"`
	GeneratedAt time.Time    `json:"generated_at"`
	Mode        string       `json:"mode"` // scan or verify
	App         AppInfo      `json:"app"`
	Findings    []Finding    `json:"findings"`
	Warnings    []string     `json:"warnings,omitempty"`
	Dynamic     *DynamicInfo `json:"dynamic,omitempty"`
}

// Counts returns the number of findings per severity, ignoring findings that
// a live device showed not to reproduce.
func (r *Report) Counts() map[Severity]int {
	m := map[Severity]int{}
	for _, f := range r.Findings {
		if f.Status == StatusNotReproduced {
			continue
		}
		m[f.Severity]++
	}
	return m
}

// Gate returns the findings at or above min that should fail a CI gate.
// Findings that were checked on a device and did not reproduce are skipped.
func (r *Report) Gate(min Severity) []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.Status == StatusNotReproduced {
			continue
		}
		if f.Severity.Rank() >= min.Rank() {
			out = append(out, f)
		}
	}
	return out
}
