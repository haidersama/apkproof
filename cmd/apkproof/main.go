// Command apkproof scans an Android APK for security problems and can prove
// the findings on a live emulator or device.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/haidersama/apkproof/internal/adb"
	"github.com/haidersama/apkproof/internal/apk"
	"github.com/haidersama/apkproof/internal/model"
	"github.com/haidersama/apkproof/internal/report"
	"github.com/haidersama/apkproof/internal/rules"
	"github.com/haidersama/apkproof/internal/verify"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = ""

func getVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

const usage = `apkproof - scan an Android APK, then prove the findings on a device.

Usage:
  apkproof scan   [flags] app.apk     static analysis only (no device needed)
  apkproof verify [flags] app.apk     static analysis + live proof through adb
  apkproof rules  [-lang en|ar]       list every rule
  apkproof version

Common flags:
  -format text|json|sarif|html   output format (default text)
  -o FILE                        write the report to FILE instead of stdout
  -lang en|ar                    report language (default en)
  -fail-on LEVEL                 exit 1 if a finding at LEVEL or above remains
                                 (critical|high|medium|low|info|none, default none)

verify flags:
  -serial ID       adb device serial (default: the only attached device)
  -adb PATH        adb binary (default: adb)
  -events N        random UI events used to exercise the app (default 400, 0 = default, -1 = off)
  -keep            leave the app installed afterwards
  -skip-install    the package is already installed on the device

Findings that were checked on a device and did not reproduce are marked
"not reproduced" and do not count towards -fail-on.

Exit codes: 0 ok, 1 gate failed, 2 error.

Only analyse apps you own or are authorised to test.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "scan":
		return cmdScan(args[1:], stdout, stderr, false)
	case "verify":
		return cmdScan(args[1:], stdout, stderr, true)
	case "rules":
		return cmdRules(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, "apkproof", getVersion())
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
	return 2
}

// parseArgs parses flags that may appear before or after positional arguments.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func cmdScan(args []string, stdout, stderr io.Writer, dynamic bool) int {
	name := "scan"
	if dynamic {
		name = "verify"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format")
	outPath := fs.String("o", "", "output file")
	lang := fs.String("lang", "en", "report language")
	failOn := fs.String("fail-on", "none", "severity gate")
	serial := fs.String("serial", "", "adb serial")
	adbBin := fs.String("adb", "adb", "adb binary")
	events := fs.Int("events", 0, "monkey events")
	keep := fs.Bool("keep", false, "keep app installed")
	skipInstall := fs.Bool("skip-install", false, "assume installed")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprintf(stderr, "apkproof %s: expected exactly one APK path\n\n%s", name, usage)
		return 2
	}
	if *lang != "en" && *lang != "ar" {
		fmt.Fprintln(stderr, "apkproof: -lang must be en or ar")
		return 2
	}
	valid := false
	for _, f := range report.Formats {
		valid = valid || f == *format
	}
	if !valid {
		fmt.Fprintf(stderr, "apkproof: unknown format %q (use %s)\n", *format, strings.Join(report.Formats, ", "))
		return 2
	}
	var gate model.Severity
	if *failOn != "none" {
		g, ok := model.ParseSeverity(*failOn)
		if !ok {
			fmt.Fprintf(stderr, "apkproof: unknown -fail-on level %q\n", *failOn)
			return 2
		}
		gate = g
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	a, err := apk.Open(pos[0])
	if err != nil {
		fmt.Fprintf(stderr, "apkproof: %v\n", err)
		return 2
	}
	findings := rules.Run(a, rules.Options{})
	rep := &model.Report{
		Tool: "apkproof", Version: getVersion(), GeneratedAt: time.Now().UTC(), Mode: name,
		App: model.AppInfo{
			File: pos[0], SHA256: a.SHA256, Size: a.Size, Package: a.Manifest.Package,
			VersionName: a.Manifest.VersionName, VersionCode: a.Manifest.VersionCode,
			MinSDK: a.Manifest.MinSDK, TargetSDK: a.Manifest.TargetSDK,
		},
		Findings: findings, Warnings: a.Warnings,
	}

	if dynamic && a.Bundle != nil && !*skipInstall {
		fmt.Fprintf(stderr, "apkproof: %s is a store bundle (%s), which cannot be installed as one file.\n"+
			"Install it yourself with: adb install-multiple %q",
			pos[0], a.Bundle.Format, a.Bundle.Base)
		for _, s := range a.Bundle.Splits {
			fmt.Fprintf(stderr, " %q", s)
		}
		fmt.Fprintf(stderr, "\n(after unzipping the bundle), then run verify again with -skip-install.\n")
		return 2
	}

	if dynamic {
		runner := adb.ExecRunner{Bin: *adbBin}
		dev, err := pickDevice(ctx, runner, *serial)
		if err != nil {
			fmt.Fprintf(stderr, "apkproof: %v\n", err)
			return 2
		}
		fmt.Fprintf(stderr, "apkproof: verifying on %s\n", dev.Serial)
		out, info := verify.Run(ctx, dev, a, findings, verify.Options{
			MonkeyEvents: *events, Keep: *keep, SkipInstall: *skipInstall,
			Logf: func(f string, a ...any) { fmt.Fprintf(stderr, "  "+f+"\n", a...) },
		})
		rep.Findings, rep.Dynamic = out, info
	}

	w := stdout
	color := false
	if *outPath != "" {
		f, err := os.Create(*outPath)
		if err != nil {
			fmt.Fprintf(stderr, "apkproof: %v\n", err)
			return 2
		}
		defer f.Close()
		w = f
	} else if fo, ok := stdout.(*os.File); ok && *format == "text" && os.Getenv("NO_COLOR") == "" {
		if st, err := fo.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			color = true
		}
	}
	if err := report.Render(w, *format, rep, report.Options{Lang: *lang, Color: color}); err != nil {
		fmt.Fprintf(stderr, "apkproof: %v\n", err)
		return 2
	}
	if *outPath != "" {
		fmt.Fprintf(stderr, "apkproof: wrote %s report to %s\n", *format, *outPath)
	}

	if gate != "" {
		if hits := rep.Gate(gate); len(hits) > 0 {
			fmt.Fprintf(stderr, "apkproof: gate failed: %d finding(s) at %s or above\n", len(hits), gate)
			return 1
		}
	}
	return 0
}

func pickDevice(ctx context.Context, r adb.Runner, serial string) (adb.Device, error) {
	list, err := adb.Devices(ctx, r)
	if err != nil {
		return adb.Device{}, fmt.Errorf("%w (is adb installed and on PATH? use -adb to point to it)", err)
	}
	var ready []adb.DeviceInfo
	for _, d := range list {
		if d.State == "device" {
			ready = append(ready, d)
		}
	}
	if serial != "" {
		for _, d := range ready {
			if d.Serial == serial {
				return adb.Device{R: r, Serial: serial}, nil
			}
		}
		return adb.Device{}, fmt.Errorf("device %q is not attached and ready", serial)
	}
	switch len(ready) {
	case 0:
		return adb.Device{}, errors.New("no device or emulator found; start one (for example `emulator -avd <name>`) and check `adb devices`")
	case 1:
		return adb.Device{R: r, Serial: ready[0].Serial}, nil
	}
	var names []string
	for _, d := range ready {
		names = append(names, d.Serial)
	}
	return adb.Device{}, fmt.Errorf("several devices attached (%s); choose one with -serial", strings.Join(names, ", "))
}

func cmdRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lang := fs.String("lang", "en", "language")
	if _, err := parseArgs(fs, args); err != nil {
		return 2
	}
	for _, m := range rules.All() {
		title := m.Title
		if *lang == "ar" {
			title = m.TitleAR
		}
		mark := " "
		if m.Verifiable {
			mark = "*"
		}
		fmt.Fprintf(stdout, "%s%s %-8s %-8s %s\n", mark, m.ID, m.Severity, m.CWE, title)
	}
	fmt.Fprintln(stdout, "\n* can be proven on a device with `apkproof verify`")
	return 0
}
