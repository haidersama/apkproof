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

const defaultMonkeyEvents = 400

var (
	credentialKV = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?id|token)\b["']?\s*[:=]\s*["']?([^\s"',;&}<]{6,})`)
	bearerToken  = regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{16,})`)
	sensitiveKey = regexp.MustCompile(`(?i)(pass(word|wd)?|pwd|secret|token|api[_-]?key|credential|session|auth|pin)`)
	pathOK       = regexp.MustCompile(`^[A-Za-z0-9_./@+-]+$`)
	prefEntry    = regexp.MustCompile(`<string name="([^"]+)">([^<]*)</string>`)
	printableRun = regexp.MustCompile(`[\x20-\x7e]{12,}`)
)

var placeholder = map[string]bool{
	"null": true, "none": true, "true": true, "false": true, "empty": true, "undefined": true,
	"******": true, "xxxxxx": true, "redacted": true, "[hidden]": true,
}

func looksLikeValue(v string) bool {
	return !placeholder[strings.ToLower(v)] && !strings.HasPrefix(v, "***")
}

type logLine struct {
	N       int
	PID     string
	Tag     string
	Message string
}

var threadtime = regexp.MustCompile(`^\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\s+(\d+)\s+(\d+)\s+[VDIWEFAS]\s+(.+?)\s*: ?(.*)$`)

// parseLogcat parses `logcat -v threadtime` output.
func parseLogcat(out string) []logLine {
	var lines []logLine
	for i, raw := range strings.Split(out, "\n") {
		m := threadtime.FindStringSubmatch(strings.TrimRight(raw, "\r"))
		if m == nil {
			continue
		}
		lines = append(lines, logLine{N: i + 1, PID: m[1], Tag: strings.TrimSpace(m[3]), Message: m[4]})
	}
	return lines
}

type leak struct {
	where string
	what  string
}

// scanText looks for credentials in free text such as a log message.
func scanText(text string) []leak {
	var out []leak
	for _, m := range rules.FindSecrets([]byte(text)) {
		out = append(out, leak{what: fmt.Sprintf("%s %s", m.Type, rules.Redact(m.Value))})
	}
	for _, m := range credentialKV.FindAllStringSubmatch(text, 5) {
		if looksLikeValue(m[2]) {
			out = append(out, leak{what: fmt.Sprintf("%s=%s", strings.ToLower(m[1]), rules.Redact(m[2]))})
		}
	}
	for _, m := range bearerToken.FindAllStringSubmatch(text, 3) {
		out = append(out, leak{what: "bearer token " + rules.Redact(m[1])})
	}
	return out
}

// analyseLog returns D001 evidence for lines that belong to the app.
func analyseLog(lines []logLine, pids map[string]bool, pkg string) (appLines int, evidence []string) {
	seen := map[string]bool{}
	for _, l := range lines {
		if !pids[l.PID] && !strings.Contains(l.Message, pkg) && !strings.Contains(l.Tag, pkg) {
			continue
		}
		appLines++
		for _, lk := range scanText(l.Message) {
			e := fmt.Sprintf("logcat line %d (tag %s): %s", l.N, truncate(l.Tag, 40), lk.what)
			if !seen[e] {
				seen[e] = true
				evidence = append(evidence, e)
			}
		}
	}
	if len(evidence) > 20 {
		evidence = append(evidence[:20], fmt.Sprintf("… and %d more", len(evidence)-20))
	}
	return appLines, evidence
}

func runtimeChecks(ctx context.Context, d adb.Device, a *apk.APK, existing []model.Finding, o Options, info *model.DynamicInfo) []model.Finding {
	pkg := a.Manifest.Package
	q := quoteOrEmpty(pkg)
	var added []model.Finding

	// Exercise the app so it has something to log and store.
	events := o.MonkeyEvents
	if events == 0 {
		events = defaultMonkeyEvents
	}
	if events > 0 && ctx.Err() == nil {
		o.logf("exercising the app with %d random UI events", events)
		_, _ = d.Shell(ctx, 15*time.Second, "logcat -c")
		cmd := fmt.Sprintf("monkey -p %s -s 1337 --throttle 120 --pct-syskeys 0 --ignore-crashes --ignore-timeouts --ignore-security-exceptions %d", q, events)
		if _, err := d.Shell(ctx, time.Duration(events)*400*time.Millisecond+60*time.Second, cmd); err != nil {
			info.Notes = append(info.Notes, "monkey exercise ended with: "+truncate(err.Error(), 120))
		}
	} else if events < 0 {
		info.Notes = append(info.Notes, "UI exercise disabled; log and storage checks only see what the app did on its own")
	}

	// Logcat.
	if ctx.Err() == nil {
		pids := map[string]bool{}
		if out, err := d.Shell(ctx, 15*time.Second, "pidof "+q); err == nil {
			for _, p := range strings.Fields(out) {
				if _, err := strconv.Atoi(p); err == nil {
					pids[p] = true
				}
			}
		}
		logOut, _ := d.Shell(ctx, 90*time.Second, "logcat -d -v threadtime")
		n, ev := analyseLog(parseLogcat(logOut), pids, pkg)
		for i := range existing {
			f := &existing[i]
			if f.RuleID == "APX-C009" && n > 0 {
				f.Status = model.StatusConfirmed
				f.Proof = []string{fmt.Sprintf("the app wrote %d log lines to logcat while it was exercised", n)}
			}
		}
		if len(ev) > 0 {
			f := rules.Make("APX-D001", model.ConfHigh, model.StatusConfirmed, ev...)
			f.Target = &model.Target{Kind: "app", Name: pkg}
			f.Proof = []string{"observed in `adb logcat` while the app was running"}
			added = append(added, f)
		}
	}

	// App storage.
	if ctx.Err() == nil {
		if f := storageCheck(ctx, d, a, info); f != nil {
			added = append(added, *f)
		}
	}
	return added
}

type shellMode int

const (
	modeNone shellMode = iota
	modeRoot
	modeSu
	modeRunAs
)

func (m shellMode) String() string {
	return [...]string{"none", "root shell", "su", "run-as"}[m]
}

func detectMode(ctx context.Context, d adb.Device, a *apk.APK) shellMode {
	if out, _ := d.Shell(ctx, 15*time.Second, "id"); strings.Contains(out, "uid=0(") {
		return modeRoot
	}
	if out, _ := d.Shell(ctx, 15*time.Second, "su 0 id"); strings.Contains(out, "uid=0(") {
		return modeSu
	}
	if a.Manifest.Debuggable {
		if out, _ := d.Shell(ctx, 15*time.Second, "run-as "+quoteOrEmpty(a.Manifest.Package)+" id"); strings.Contains(out, "uid=") {
			return modeRunAs
		}
	}
	return modeNone
}

// appCmd wraps inner (which must not contain single quotes) so that it runs
// inside the app's data directory with the given access mode.
func appCmd(m shellMode, pkg, inner string) string {
	switch m {
	case modeRoot:
		return "sh -c 'cd /data/data/" + pkg + " && " + inner + "'"
	case modeSu:
		return "su 0 sh -c 'cd /data/data/" + pkg + " && " + inner + "'"
	case modeRunAs:
		return "run-as '" + pkg + "' sh -c '" + inner + "'"
	}
	return ""
}

func storageCheck(ctx context.Context, d adb.Device, a *apk.APK, info *model.DynamicInfo) *model.Finding {
	pkg := a.Manifest.Package
	mode := detectMode(ctx, d, a)
	info.Rooted = mode == modeRoot || mode == modeSu
	if mode == modeNone {
		info.Notes = append(info.Notes, "app storage check skipped: it needs a rooted emulator (adb root / su) or a debuggable build")
		return nil
	}
	list, err := d.Shell(ctx, 60*time.Second, appCmd(mode, pkg, "find shared_prefs databases files -type f -size -1024k 2>/dev/null | head -80"))
	if err != nil && strings.TrimSpace(list) == "" {
		info.Notes = append(info.Notes, "app storage check could not list files")
		return nil
	}
	var evidence []string
	files := 0
	for _, p := range strings.Split(list, "\n") {
		p = strings.TrimSpace(p)
		if !pathOK.MatchString(p) {
			continue
		}
		files++
		raw, err := d.ExecOut(ctx, 45*time.Second, appCmd(mode, pkg, `cat "`+p+`"`))
		if err != nil || len(raw) == 0 || len(raw) > 4<<20 {
			continue
		}
		evidence = append(evidence, scanStoredFile(p, raw)...)
	}
	info.Notes = append(info.Notes, fmt.Sprintf("app storage check read %d files using %s", files, mode))
	if len(evidence) == 0 {
		return nil
	}
	sort.Strings(evidence)
	if len(evidence) > 25 {
		evidence = append(evidence[:25], fmt.Sprintf("… and %d more", len(evidence)-25))
	}
	f := rules.Make("APX-D002", model.ConfHigh, model.StatusConfirmed, evidence...)
	f.Target = &model.Target{Kind: "app", Name: pkg}
	f.Proof = []string{"read from the app's private data directory using " + mode.String()}
	return &f
}

// scanStoredFile inspects one app file for plaintext credentials.
func scanStoredFile(path string, raw []byte) []string {
	var ev []string
	if strings.HasPrefix(path, "shared_prefs/") && strings.HasSuffix(path, ".xml") {
		for _, m := range prefEntry.FindAllStringSubmatch(string(raw), 400) {
			key, val := m[1], m[2]
			if strings.HasPrefix(key, "__androidx") || len(val) < 4 || !looksLikeValue(val) {
				continue
			}
			if sensitiveKey.MatchString(key) {
				ev = append(ev, fmt.Sprintf("%s: key %q holds %s", path, key, rules.Redact(val)))
				continue
			}
			for _, s := range rules.FindSecrets([]byte(val)) {
				ev = append(ev, fmt.Sprintf("%s: key %q holds %s %s", path, key, s.Type, rules.Redact(s.Value)))
			}
		}
		return ev
	}
	plainDB := strings.HasPrefix(string(raw), "SQLite format 3")
	seen := map[string]bool{}
	for _, run := range printableRun.FindAll(raw, 5000) {
		for _, s := range rules.FindSecrets(run) {
			e := fmt.Sprintf("%s: %s %s", path, s.Type, rules.Redact(s.Value))
			if plainDB {
				e += " (unencrypted SQLite database)"
			}
			if !seen[e] {
				seen[e] = true
				ev = append(ev, e)
			}
		}
	}
	return ev
}
