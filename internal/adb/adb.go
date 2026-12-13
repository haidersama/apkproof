// Package adb is a thin, injectable wrapper around the adb command line tool.
package adb

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Runner executes one adb invocation and returns its combined output.
type Runner interface {
	Run(ctx context.Context, args ...string) ([]byte, error)
}

// ExecRunner runs the real adb binary.
type ExecRunner struct{ Bin string }

// Run implements Runner.
func (r ExecRunner) Run(ctx context.Context, args ...string) ([]byte, error) {
	bin := r.Bin
	if bin == "" {
		bin = "adb"
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	return cmd.CombinedOutput()
}

// DeviceInfo is one line of `adb devices`.
type DeviceInfo struct {
	Serial string
	State  string
}

// Devices lists attached devices.
func Devices(ctx context.Context, r Runner) ([]DeviceInfo, error) {
	out, err := r.Run(ctx, "devices")
	if err != nil {
		return nil, fmt.Errorf("adb devices: %w: %s", err, strings.TrimSpace(string(out)))
	}
	var list []DeviceInfo
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] != "List" && !strings.HasPrefix(f[0], "*") {
			list = append(list, DeviceInfo{Serial: f[0], State: f[1]})
		}
	}
	return list, nil
}

// Device is a handle for one attached device or emulator.
type Device struct {
	R      Runner
	Serial string
}

func (d Device) run(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	full := append([]string{"-s", d.Serial}, args...)
	out, err := d.R.Run(ctx, full...)
	return string(out), err
}

// Shell runs a command string on the device. The string is executed by the
// device's shell, so callers must only build it from validated tokens (see Quote).
func (d Device) Shell(ctx context.Context, timeout time.Duration, cmd string) (string, error) {
	return d.run(ctx, timeout, "shell", cmd)
}

// ExecOut runs a command and returns raw stdout (binary safe on modern adb).
func (d Device) ExecOut(ctx context.Context, timeout time.Duration, cmd string) ([]byte, error) {
	s, err := d.run(ctx, timeout, "exec-out", cmd)
	return []byte(s), err
}

// Prop reads a system property.
func (d Device) Prop(ctx context.Context, name string) string {
	out, err := d.Shell(ctx, 15*time.Second, "getprop "+name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// Install installs an APK, granting runtime permissions.
func (d Device) Install(ctx context.Context, path string) (string, error) {
	out, err := d.run(ctx, 5*time.Minute, "install", "-r", "-t", "-g", path)
	if err != nil {
		return out, err
	}
	if !strings.Contains(out, "Success") {
		return out, errors.New("install did not report Success")
	}
	return out, nil
}

// Uninstall removes a package.
func (d Device) Uninstall(ctx context.Context, pkg string) {
	if SafeToken(pkg) {
		_, _ = d.run(ctx, time.Minute, "uninstall", pkg)
	}
}

var safeToken = regexp.MustCompile(`^[A-Za-z0-9_.$/:@-]{1,300}$`)

// SafeToken reports whether s is safe to place inside a single-quoted shell
// argument: package names, class names and authorities from a hostile
// manifest are validated with it before they reach the device shell.
func SafeToken(s string) bool { return safeToken.MatchString(s) }

// Quote single-quotes a validated token, or returns an error for anything
// that could break out of the quotes.
func Quote(s string) (string, error) {
	if !SafeToken(s) {
		return "", fmt.Errorf("refusing to send unsafe value to the device shell: %q", s)
	}
	return "'" + s + "'", nil
}
