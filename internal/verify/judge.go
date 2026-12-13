// Package verify turns static findings into proven (or disproven) ones by
// exercising the app on a real device or emulator through adb.
package verify

import (
	"regexp"
	"strings"

	"github.com/haidersama/apkproof/internal/model"
)

// verdict is the outcome of one dynamic check.
type verdict struct {
	Status model.Status
	Proof  []string
}

func firstLine(s string, contains ...string) string {
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		for _, c := range contains {
			if strings.Contains(l, c) {
				return truncate(l, 200)
			}
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func denied(out string) (string, bool) {
	for _, m := range []string{"Permission Denial", "SecurityException", "Security exception", "not exported"} {
		if strings.Contains(out, m) {
			if l := firstLine(out, m); l != "" {
				return l, true
			}
			return m, true
		}
	}
	return "", false
}

// judgeActivity reads the output of `am start -W -n pkg/Class`.
func judgeActivity(out string) verdict {
	if l, ok := denied(out); ok {
		return verdict{model.StatusNotReproduced, []string{"launch blocked: " + l}}
	}
	if strings.Contains(out, "does not exist") || strings.Contains(out, "Error type 3") {
		return verdict{model.StatusNotReproduced, []string{"activity class not found on the device"}}
	}
	if strings.Contains(out, "Status: ok") || (strings.Contains(out, "Starting: Intent") && !strings.Contains(out, "Error")) {
		return verdict{model.StatusConfirmed, []string{
			"started from the adb shell (uid 2000, no permissions) with: am start -W -n <component>",
			firstLine(out, "Status:", "Activity:"),
		}}
	}
	return verdict{model.StatusUnverified, []string{"unrecognised output: " + truncate(strings.TrimSpace(out), 160)}}
}

// judgeService reads `am startservice` output. background is true when the
// failure was Android's background-start restriction (not a permission check).
func judgeService(out string) (v verdict, background bool) {
	if strings.Contains(out, "in background") || strings.Contains(out, "app is in background") {
		return verdict{model.StatusUnverified, []string{"blocked by the background-start restriction, not by a permission"}}, true
	}
	if l, ok := denied(out); ok {
		return verdict{model.StatusNotReproduced, []string{"start blocked: " + l}}, false
	}
	if strings.Contains(out, "Not found") || strings.Contains(out, "no service started") {
		return verdict{model.StatusNotReproduced, []string{"service not found on the device"}}, false
	}
	if strings.Contains(out, "Starting service") {
		return verdict{model.StatusConfirmed, []string{
			"started from the adb shell (uid 2000, no permissions) with: am startservice -n <component>",
			firstLine(out, "Starting service"),
		}}, false
	}
	return verdict{model.StatusUnverified, []string{"unrecognised output: " + truncate(strings.TrimSpace(out), 160)}}, false
}

// judgeReceiver reads `am broadcast -n` output.
func judgeReceiver(out string) verdict {
	if l, ok := denied(out); ok {
		return verdict{model.StatusNotReproduced, []string{"broadcast blocked: " + l}}
	}
	if strings.Contains(out, "Broadcast completed") {
		return verdict{model.StatusConfirmed, []string{
			"broadcast accepted from the adb shell (uid 2000, no permissions) with: am broadcast -n <component>",
			"delivery to the receiver itself is not observable from adb",
		}}
	}
	return verdict{model.StatusUnverified, []string{"unrecognised output: " + truncate(strings.TrimSpace(out), 160)}}
}

// judgeProvider reads `content query --uri` output.
func judgeProvider(out string) verdict {
	if l, ok := denied(out); ok {
		return verdict{model.StatusNotReproduced, []string{"query blocked: " + l}}
	}
	if strings.Contains(out, "Could not find provider") || strings.Contains(out, "Unable to find provider") ||
		strings.Contains(out, "No content provider") {
		return verdict{model.StatusNotReproduced, []string{"provider not found on the device"}}
	}
	var rows []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "Row:") {
			rows = append(rows, truncate(strings.TrimSpace(l), 160))
		}
	}
	if len(rows) > 0 {
		proof := []string{"queried from the adb shell (uid 2000, no permissions) with: content query --uri <uri>", "sample rows:"}
		if len(rows) > 3 {
			rows = rows[:3]
		}
		return verdict{model.StatusConfirmed, append(proof, rows...)}
	}
	if strings.Contains(out, "No result found") {
		return verdict{model.StatusConfirmed, []string{"provider answered the query from the adb shell without any permission (empty result at this URI)"}}
	}
	if strings.Contains(out, "Unknown URL") || strings.Contains(out, "IllegalArgumentException") ||
		strings.Contains(out, "Error while accessing provider") {
		return verdict{model.StatusConfirmed, []string{
			"request reached the provider's own code without any permission check (it rejected this URI as unknown)",
			firstLine(out, "Unknown URL", "IllegalArgumentException", "Error while accessing"),
		}}
	}
	return verdict{model.StatusUnverified, []string{"unrecognised output: " + truncate(strings.TrimSpace(out), 160)}}
}

// judgeDebuggable reads `run-as <pkg> id`.
func judgeDebuggable(out string) verdict {
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "not debuggable"):
		return verdict{model.StatusNotReproduced, []string{"run-as refused: the installed package is not debuggable"}}
	case strings.Contains(out, "uid="):
		return verdict{model.StatusConfirmed, []string{"run-as succeeded from the adb shell, giving access to the app's private data directory", firstLine(out, "uid=")}}
	case strings.Contains(low, "unknown package"):
		return verdict{model.StatusUnverified, []string{"package is not installed on the device"}}
	}
	return verdict{model.StatusUnverified, []string{"unrecognised output: " + truncate(strings.TrimSpace(out), 160)}}
}

var flagsLine = regexp.MustCompile(`(?m)^\s*(?:pkg)?[fF]lags=\[([^\]]*)\]`)

// judgeBackup reads `dumpsys package <pkg>`.
func judgeBackup(out string) verdict {
	m := flagsLine.FindStringSubmatch(out)
	if m == nil {
		return verdict{model.StatusUnverified, []string{"could not find the package flags in dumpsys output"}}
	}
	if strings.Contains(m[1], "ALLOW_BACKUP") {
		return verdict{model.StatusConfirmed, []string{"the installed package carries the ALLOW_BACKUP flag: flags=[" + strings.TrimSpace(m[1]) + "]"}}
	}
	return verdict{model.StatusNotReproduced, []string{"installed package flags do not include ALLOW_BACKUP: flags=[" + strings.TrimSpace(m[1]) + "]"}}
}
