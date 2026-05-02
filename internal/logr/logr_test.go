package logr

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestNew_FilteringRespectsLevel(t *testing.T) {
	var buf bytes.Buffer
	log := NewWithWriter(&buf, slog.LevelWarn)
	log.Info("info-line")
	log.Warn("warn-line")
	out := buf.String()
	if strings.Contains(out, "info-line") {
		t.Fatalf("expected info to be filtered out, got %q", out)
	}
	if !strings.Contains(out, "warn-line") {
		t.Fatalf("expected warn to be present, got %q", out)
	}
}

func TestWithStep_AddsStepAttribute(t *testing.T) {
	var buf bytes.Buffer
	log := NewWithWriter(&buf, slog.LevelInfo)
	WithStep(log, "kernel-install").Info("hello")
	if !strings.Contains(buf.String(), `step=kernel-install`) {
		t.Fatalf("expected step attribute in %q", buf.String())
	}
}

func TestParseLevel(t *testing.T) {
	cases := map[string]slog.Level{
		"":      slog.LevelInfo,
		"info":  slog.LevelInfo,
		"debug": slog.LevelDebug,
		"warn":  slog.LevelWarn,
		"error": slog.LevelError,
	}
	for in, want := range cases {
		got, err := ParseLevel(in)
		if err != nil {
			t.Fatalf("ParseLevel(%q) error: %v", in, err)
		}
		if got != want {
			t.Fatalf("ParseLevel(%q) = %v, want %v", in, got, want)
		}
	}
	if _, err := ParseLevel("loud"); err == nil {
		t.Fatal("expected error for unknown level")
	} else {
		var u *UnknownLevelError
		if !errors.As(err, &u) {
			t.Fatalf("expected *UnknownLevelError, got %T", err)
		}
	}
}
