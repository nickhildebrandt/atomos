package testharness

import (
	"time"

	"atomos/internal/progress"
)

// testUI wraps the underlying production UI for `--test` mode runs:
//
//   - Header is forwarded with kind=HeaderTest so the renderer paints
//     the bold-red TEST IMAGE indicator inside the title.
//   - Outputs is dropped: the test image is ephemeral; printing the
//     UKI path and digest is noise.
//   - Summary is captured (not forwarded) so the testharness can
//     merge build counters into the single final TestSummary call
//     after the test runner finishes.
//
// Every other method is forwarded verbatim. testUI also satisfies
// testrunner.Reporter via the underlying UI's Test* methods.
type testUI struct {
	progress.UI
	// captured Summary args, populated when engine.BuildAll calls
	// Summary on the wrapper.
	BuildTotal time.Duration
	Hits       int
	Misses     int
	gotSummary bool
}

func newTestUI(under progress.UI) *testUI { return &testUI{UI: under} }

func (t *testUI) Header(name, image, backend string, _ progress.HeaderKind) {
	t.UI.Header(name, image, backend, progress.HeaderTest)
}

func (t *testUI) Outputs(string, string) {
	// Silently dropped — test artifacts live in a temp dir that the
	// harness cleans up. Showing them would distract from the test
	// results.
}

func (t *testUI) Summary(total time.Duration, hits, misses int) {
	t.BuildTotal = total
	t.Hits = hits
	t.Misses = misses
	t.gotSummary = true
	// Note: NOT forwarded. The harness emits the unified summary
	// after the test runner via UI.TestSummary.
}
