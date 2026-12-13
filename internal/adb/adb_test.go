package adb

import (
	"context"
	"testing"
)

type scripted struct{ out string }

func (s scripted) Run(_ context.Context, _ ...string) ([]byte, error) { return []byte(s.out), nil }

func TestDevicesParsing(t *testing.T) {
	out := "* daemon not running; starting now at tcp:5037\n* daemon started successfully\nList of devices attached\nemulator-5554\tdevice\nR58M123ABC\tunauthorized\n\n"
	list, err := Devices(context.Background(), scripted{out})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Serial != "emulator-5554" || list[0].State != "device" || list[1].State != "unauthorized" {
		t.Fatalf("parsed %+v", list)
	}
}

func TestQuote(t *testing.T) {
	if q, err := Quote("com.example/Foo$Bar"); err != nil || q != "'com.example/Foo$Bar'" {
		t.Fatalf("got %q %v", q, err)
	}
	for _, bad := range []string{"x'; reboot; '", "a b", "$(id)", "`id`", "a\nb", ""} {
		if _, err := Quote(bad); err == nil {
			t.Errorf("Quote(%q) should fail", bad)
		}
	}
}
