package rules

import (
	"sort"
	"time"

	"github.com/haidersama/apkproof/internal/apk"
	"github.com/haidersama/apkproof/internal/model"
)

// Options tune a run.
type Options struct {
	// Now is the clock used for certificate expiry; zero means time.Now().
	Now time.Time
}

// ctx is the shared lookup state for one APK.
type ctx struct {
	a       *apk.APK
	opts    Options
	methods map[string]struct{}
	fields  map[string]struct{}
	strings map[string]struct{}
	out     []model.Finding
}

func newCtx(a *apk.APK, o Options) *ctx {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	c := &ctx{
		a: a, opts: o,
		methods: map[string]struct{}{},
		fields:  map[string]struct{}{},
		strings: map[string]struct{}{},
	}
	for _, d := range a.Dex {
		for _, m := range d.Methods {
			c.methods[m] = struct{}{}
		}
		for _, f := range d.Fields {
			c.fields[f] = struct{}{}
		}
		for _, s := range d.Strings {
			c.strings[s] = struct{}{}
		}
	}
	return c
}

func (c *ctx) hasMethod(ref string) bool { _, ok := c.methods[ref]; return ok }
func (c *ctx) hasField(ref string) bool  { _, ok := c.fields[ref]; return ok }
func (c *ctx) hasString(s string) bool   { _, ok := c.strings[s]; return ok }

// add appends a finding built from the rule catalogue.
func (c *ctx) add(id string, conf model.Confidence, evidence ...string) *model.Finding {
	m, ok := Lookup(id)
	if !ok {
		panic("unknown rule " + id)
	}
	c.out = append(c.out, model.Finding{
		RuleID: id, Title: m.Title, Severity: m.Severity, Confidence: conf,
		Status: model.StatusStatic, Category: m.Category, CWE: m.CWE,
		Description: m.Description, Remediation: m.Remediation, Evidence: evidence,
	})
	return &c.out[len(c.out)-1]
}

// Run applies every static rule to the package.
func Run(a *apk.APK, o Options) []model.Finding {
	c := newCtx(a, o)
	c.manifestRules()
	c.signingRules()
	c.codeRules()
	c.secretRules()
	c.nativeRules()

	sort.SliceStable(c.out, func(i, j int) bool {
		x, y := c.out[i], c.out[j]
		if x.Severity.Rank() != y.Severity.Rank() {
			return x.Severity.Rank() > y.Severity.Rank()
		}
		if x.RuleID != y.RuleID {
			return x.RuleID < y.RuleID
		}
		return x.Component < y.Component
	})
	return c.out
}

// Make builds a finding for the given rule from the catalogue. The dynamic
// verifier uses it for runtime-only rules.
func Make(id string, conf model.Confidence, status model.Status, evidence ...string) model.Finding {
	m, ok := Lookup(id)
	if !ok {
		panic("unknown rule " + id)
	}
	return model.Finding{
		RuleID: id, Title: m.Title, Severity: m.Severity, Confidence: conf,
		Status: status, Category: m.Category, CWE: m.CWE,
		Description: m.Description, Remediation: m.Remediation, Evidence: evidence,
	}
}
