package progress

import (
	"context"
	"log/slog"
)

// NewLogHandler returns an slog.Handler that routes records into the UI:
// LevelWarn and above call UI.Warn, everything else calls UI.Info. It is
// the slog counterpart of NewLineForwarder and exists so the engine and
// modules can keep using `*slog.Logger` while their output still flows
// through the same pipeline as command output (spinner updates under the
// Pretty UI, structured records under Plain).
//
// Records below `level` are dropped before any UI call, matching the
// behaviour of slog.NewTextHandler with the same Level option.
func NewLogHandler(ui UI, level slog.Level) slog.Handler {
	return &logHandler{ui: ui, level: level}
}

type logHandler struct {
	ui    UI
	level slog.Level
	attrs []slog.Attr
	group string
}

func (h *logHandler) Enabled(_ context.Context, lvl slog.Level) bool {
	return lvl >= h.level
}

func (h *logHandler) Handle(_ context.Context, r slog.Record) error {
	args := make([]any, 0, (len(h.attrs)+r.NumAttrs())*2)
	for _, a := range h.attrs {
		args = appendAttr(args, h.group, a)
	}
	r.Attrs(func(a slog.Attr) bool {
		args = appendAttr(args, h.group, a)
		return true
	})
	if r.Level >= slog.LevelWarn {
		h.ui.Warn(r.Message, args...)
	} else {
		h.ui.Info(r.Message, args...)
	}
	return nil
}

func (h *logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	nh := *h
	nh.attrs = append(nh.attrs[:len(nh.attrs):len(nh.attrs)], attrs...)
	return &nh
}

func (h *logHandler) WithGroup(name string) slog.Handler {
	nh := *h
	if nh.group == "" {
		nh.group = name
	} else {
		nh.group = nh.group + "." + name
	}
	return &nh
}

func appendAttr(dst []any, group string, a slog.Attr) []any {
	key := a.Key
	if group != "" {
		key = group + "." + key
	}
	return append(dst, key, a.Value.Any())
}
