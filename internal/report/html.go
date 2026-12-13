package report

import (
	"html/template"
	"io"

	"github.com/haidersama/apkproof/internal/model"
)

type htmlFinding struct {
	F           model.Finding
	Title       string
	Desc        string
	Fix         string
	SevLabel    string
	StatusLabel string
	Hidden      bool
}

type htmlView struct {
	R        *model.Report
	Lang     string
	Dir      string
	T        map[string]string
	Summary  string
	Counts   []countCell
	Findings []htmlFinding
	Status   statusCounts
	Dynamic  bool
}

type countCell struct {
	Sev   string
	Label string
	N     int
}

func renderHTML(w io.Writer, r *model.Report, o Options) error {
	lang := o.Lang
	v := htmlView{R: r, Lang: lang, Dir: "ltr", T: strs["en"], Summary: summaryLine(r, lang), Status: countStatus(r), Dynamic: r.Dynamic != nil}
	if lang == "ar" {
		v.Dir = "rtl"
		v.T = strs["ar"]
	}
	c := r.Counts()
	for _, s := range severityOrder {
		v.Counts = append(v.Counts, countCell{Sev: string(s), Label: tr(lang, string(s)), N: c[s]})
	}
	for _, f := range sortedFindings(r) {
		title, desc, fix := localized(f, lang)
		v.Findings = append(v.Findings, htmlFinding{
			F: f, Title: title, Desc: desc, Fix: fix,
			SevLabel: tr(lang, string(f.Severity)), StatusLabel: statusLabel(lang, f.Status),
			Hidden: f.Status == model.StatusNotReproduced,
		})
	}
	return htmlTmpl.Execute(w, v)
}

// All values are escaped by html/template; evidence comes from an untrusted APK.
var htmlTmpl = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{{.T.title}} — {{.R.App.Package}}</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#14181f;--mute:#5b6572;--line:#e1e5ea;--crit:#b3141b;--high:#d1242f;--med:#b7791f;--low:#1d6fb8;--info:#6b7280;--ok:#1a7f4b;--code:#eef1f5}
@media (prefers-color-scheme:dark){:root{--bg:#0e1116;--card:#171b22;--fg:#e6e9ee;--mute:#9aa4b2;--line:#2a313b;--crit:#ff6b6b;--high:#ff7b72;--med:#e3b341;--low:#58a6ff;--info:#8b949e;--ok:#3fb950;--code:#0e1116}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Noto Naskh Arabic",sans-serif}
main{max-width:920px;margin:0 auto;padding:28px 18px 60px}
h1{font-size:22px;margin:0 0 4px}.sub{color:var(--mute);font-size:13px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:18px 0}
.meta div{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 12px;overflow-wrap:anywhere}
.meta b{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--mute);margin-bottom:2px}
.counts{display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 20px}
.pill{border:1px solid var(--line);background:var(--card);border-radius:999px;padding:5px 12px;font-size:13px}
.pill b{margin-inline-end:6px}
.s-critical{color:var(--crit)}.s-high{color:var(--high)}.s-medium{color:var(--med)}.s-low{color:var(--low)}.s-info{color:var(--info)}
article{background:var(--card);border:1px solid var(--line);border-inline-start:4px solid var(--info);border-radius:10px;padding:14px 16px;margin:12px 0}
article.sev-critical{border-inline-start-color:var(--crit)}article.sev-high{border-inline-start-color:var(--high)}article.sev-medium{border-inline-start-color:var(--med)}article.sev-low{border-inline-start-color:var(--low)}
article.hidden{opacity:.55}
.head{display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}
.head h2{font-size:16px;margin:0}
.tag{font-size:11px;border-radius:6px;padding:2px 7px;border:1px solid var(--line);color:var(--mute);white-space:nowrap}
.tag.confirmed{color:var(--ok);border-color:var(--ok);font-weight:600}
.tag.not_reproduced,.tag.unverified{color:var(--mute)}
.id{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;color:var(--mute)}
.comp{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;margin:6px 0;overflow-wrap:anywhere}
ul.ev,ul.proof,.comp,.meta code{direction:ltr;text-align:left;unicode-bidi:isolate}
ul{margin:6px 0 8px;padding-inline-start:20px}li{margin:2px 0;overflow-wrap:anywhere}
code,.ev li{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px}
.proof li::marker{color:var(--ok);content:"✔  "}
.k{font-size:12px;font-weight:600;color:var(--mute);margin-top:8px}
.fix{background:var(--code);border-radius:8px;padding:8px 10px;margin-top:6px}
footer{color:var(--mute);font-size:12px;margin-top:30px}
</style>
</head>
<body><main>
<h1>{{.T.title}}</h1>
<div class="sub">{{.R.Tool}} {{.R.Version}} · {{.R.Mode}} · {{.T.generated}} {{.R.GeneratedAt.Format "2006-01-02 15:04 MST"}}</div>

<div class="meta">
<div><b>{{.T.package}}</b>{{.R.App.Package}}</div>
<div><b>{{.T.version}}</b>{{.R.App.VersionName}} ({{.R.App.VersionCode}})</div>
<div><b>{{.T.sdk}}</b>{{.R.App.MinSDK}} / {{.R.App.TargetSDK}}</div>
<div><b>{{.T.sha}}</b><code>{{.R.App.SHA256}}</code></div>
{{if .Dynamic}}<div><b>{{.T.device}}</b>{{.R.Dynamic.Serial}} · API {{.R.Dynamic.SDK}} · {{.R.Dynamic.ABI}}</div>{{end}}
</div>

<div class="counts">
{{range .Counts}}<span class="pill s-{{.Sev}}"><b>{{.N}}</b>{{.Label}}</span>{{end}}
{{if .Dynamic}}<span class="pill"><b class="s-info">{{.Status.Confirmed}}</b>{{.T.confirmed}}</span><span class="pill"><b>{{.Status.NotReproduced}}</b>{{.T.not_reproduced}}</span><span class="pill"><b>{{.Status.Unverified}}</b>{{.T.unverified}}</span>{{end}}
</div>

{{range .Findings}}
<article class="sev-{{.F.Severity}}{{if .Hidden}} hidden{{end}}">
<div class="head">
<h2>{{.Title}}</h2>
<span class="tag s-{{.F.Severity}}">{{.SevLabel}}</span>
<span class="tag {{.F.Status}}">{{.StatusLabel}}</span>
<span class="id">{{.F.RuleID}}{{if .F.CWE}} · {{.F.CWE}}{{end}} · {{.F.Category}}</span>
</div>
{{if .F.Component}}<div class="comp">{{.F.Component}}</div>{{end}}
{{if .F.Evidence}}<div class="k">{{$.T.evidence}}</div><ul class="ev">{{range .F.Evidence}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .F.Proof}}<div class="k">{{$.T.proof}}</div><ul class="proof">{{range .F.Proof}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if not .Hidden}}<div class="k">{{$.T.why}}</div><div>{{.Desc}}</div>
<div class="fix"><b>{{$.T.fix}}:</b> {{.Fix}}</div>{{end}}
</article>
{{else}}<p>{{.T.none}}</p>{{end}}

{{if .Dynamic}}{{if .R.Dynamic.Notes}}<div class="k">{{.T.notes}}</div><ul>{{range .R.Dynamic.Notes}}<li>{{.}}</li>{{end}}</ul>{{end}}{{end}}
{{if .R.Warnings}}<div class="k">{{.T.warnings}}</div><ul>{{range .R.Warnings}}<li>{{.}}</li>{{end}}</ul>{{end}}
<footer>apkproof · {{.T.summary}}: {{.Summary}}</footer>
</main></body></html>
`))
