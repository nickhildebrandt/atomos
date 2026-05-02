package cache

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDigest_StringAndHex(t *testing.T) {
	d := New([]byte("hello"))
	s := d.String()
	require.True(t, strings.HasPrefix(s, "sha256:"))
	require.Equal(t, 64, len(d.Hex()))
}

func TestDigest_ParseRoundTrip(t *testing.T) {
	d := New([]byte("abc"))
	got, err := Parse(d.String())
	require.NoError(t, err)
	require.Equal(t, d, got)
}

func TestDigest_ParseRejectsBadPrefix(t *testing.T) {
	_, err := Parse("md5:" + strings.Repeat("0", 32))
	require.Error(t, err)
	_, err = Parse(strings.Repeat("0", 64))
	require.Error(t, err)
}

func TestDigest_ParseRejectsBadLength(t *testing.T) {
	_, err := Parse("sha256:abcd")
	require.Error(t, err)
}

func TestDigest_IsZero(t *testing.T) {
	var z Digest
	require.True(t, z.IsZero())
	d := New([]byte("x"))
	require.False(t, d.IsZero())
}

func TestDigest_Stable(t *testing.T) {
	a := New([]byte("hello world"))
	b := New([]byte("hello world"))
	require.Equal(t, a, b)
	c := New([]byte("hello worle"))
	require.NotEqual(t, a, c)
}
