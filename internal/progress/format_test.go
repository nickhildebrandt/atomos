package progress

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestFormatDuration(t *testing.T) {
	cases := map[time.Duration]string{
		200 * time.Millisecond: "200ms",
		5 * time.Second:        "5.0s",
		90 * time.Second:       "1m30s",
		2 * time.Minute:        "2m00s",
	}
	for in, want := range cases {
		require.Equal(t, want, formatDuration(in), "in=%v", in)
	}
}

func TestFormatKV(t *testing.T) {
	require.Equal(t, "msg", formatKV("msg", nil))
	out := formatKV("hello", []any{"k1", "v1", "k2", 42})
	require.Contains(t, out, "hello")
	require.Contains(t, out, "v1")
	require.Contains(t, out, "42")
}

func TestDiscardUI_ImplementsInterface(t *testing.T) {
	// Just verify the interface compiles by calling a few methods.
	var ui UI = Discard
	ui.Header("a", "b", "c")
	ui.Defaults([]string{"x"})
	ui.StepStart("s", "m")
	ui.StepDone("s", "m", time.Second)
	ui.StepHit("s", "m", time.Second)
	ui.StepError("s", "m", time.Second, nil)
	ui.CommandOutput("s", "line", 0)
	ui.Outputs("p", "d")
	ui.Summary(time.Second, 1, 2)
	ui.Info("hi")
	ui.Warn("oops")
	require.NotNil(t, ui.Stderr())
}
