package progress

import "sync"

// outputBuffer keeps the last `cap` lines per step or phase id so the UI
// can dump the trail of output that led up to a failure when StepError
// or PhaseError fires. The buffer is bounded — long-running apt steps
// would otherwise grow it without limit.
type outputBuffer struct {
	mu    sync.Mutex
	cap   int
	lines map[string][]string
}

func newOutputBuffer(cap int) *outputBuffer {
	return &outputBuffer{cap: cap, lines: map[string][]string{}}
}

// Append records a line under id. When the buffer for id exceeds cap,
// the oldest line is dropped.
func (b *outputBuffer) Append(id, line string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.lines[id]
	s = append(s, line)
	if len(s) > b.cap {
		s = s[len(s)-b.cap:]
	}
	b.lines[id] = s
}

// Drain returns and removes the buffered lines for id.
func (b *outputBuffer) Drain(id string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.lines[id]
	delete(b.lines, id)
	return s
}

// Clear forgets any buffered lines for id without returning them.
func (b *outputBuffer) Clear(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.lines, id)
}
