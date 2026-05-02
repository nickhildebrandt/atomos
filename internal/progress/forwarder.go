package progress

import (
	"bytes"
	"io"
	"log/slog"
	"strings"
	"sync"
)

// NewLineForwarder returns an io.Writer that splits writes into lines and
// forwards each line to ui.CommandOutput, tagged with the given step id
// and slog level. It is the bridge from the Executor's command output
// (`apt-get install ...`) to whatever rendering the UI implementation
// chooses (spinner update, scrolling log, drop on the floor, …).
func NewLineForwarder(ui UI, stepID string, level slog.Level) io.Writer {
	return &lineForwarder{ui: ui, stepID: stepID, level: level}
}

type lineForwarder struct {
	mu     sync.Mutex
	ui     UI
	stepID string
	level  slog.Level
	buf    bytes.Buffer
}

func (l *lineForwarder) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n, _ := l.buf.Write(p)
	for {
		idx := bytes.IndexByte(l.buf.Bytes(), '\n')
		if idx < 0 {
			break
		}
		line := strings.TrimRight(string(l.buf.Next(idx+1)), "\r\n")
		level := l.level
		switch {
		case strings.HasPrefix(line, "E:"), strings.HasPrefix(line, "Err:"):
			level = slog.LevelError
		case strings.HasPrefix(line, "W:"):
			level = slog.LevelWarn
		}
		l.ui.CommandOutput(l.stepID, line, level)
	}
	return n, nil
}
