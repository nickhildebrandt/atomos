package progress

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOutputBuffer_AppendAndDrain(t *testing.T) {
	b := newOutputBuffer(4)
	b.Append("a", "1")
	b.Append("a", "2")
	b.Append("b", "x")

	require.Equal(t, []string{"1", "2"}, b.Drain("a"))
	require.Equal(t, []string{"x"}, b.Drain("b"))
	// Drained ids are forgotten.
	require.Empty(t, b.Drain("a"))
}

func TestOutputBuffer_RingDropsOldest(t *testing.T) {
	b := newOutputBuffer(2)
	b.Append("a", "1")
	b.Append("a", "2")
	b.Append("a", "3")
	require.Equal(t, []string{"2", "3"}, b.Drain("a"))
}

func TestOutputBuffer_ClearWithoutReturn(t *testing.T) {
	b := newOutputBuffer(4)
	b.Append("a", "1")
	b.Clear("a")
	require.Empty(t, b.Drain("a"))
}
