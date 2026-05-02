package hostname

import (
	"strings"
	"testing"

	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestValidate_Valid(t *testing.T) {
	require.NoError(t, (&Config{Hostname: "minimal"}).Validate())
	require.NoError(t, (&Config{Hostname: "a-b-c"}).Validate())
	require.NoError(t, (&Config{Hostname: "h1"}).Validate())
	require.NoError(t, (&Config{Hostname: strings.Repeat("a", 63)}).Validate())
}

func TestValidate_Invalid(t *testing.T) {
	bad := []string{
		"",
		"-leading",
		"trailing-",
		"WithCaps",
		"with.dot",
		"with_underscore",
		strings.Repeat("a", 64),
	}
	for _, h := range bad {
		require.Error(t, (&Config{Hostname: h}).Validate(), "h=%q", h)
	}
}

func TestRun_WritesEtcHostname(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{Hostname: "alpha"}))
	body, err := c.Rfs.ReadFile("etc/hostname")
	require.NoError(t, err)
	require.Equal(t, "alpha\n", string(body))
}

func TestRun_AppendsHostsEntries(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{Hostname: "alpha"}))
	body, err := c.Rfs.ReadFile("etc/hosts")
	require.NoError(t, err)
	require.Contains(t, string(body), "127.0.0.1\tlocalhost")
	require.Contains(t, string(body), "127.0.1.1\talpha")
}

func TestRun_Idempotent(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{Hostname: "alpha"}))
	require.NoError(t, Module{}.Run(c, &Config{Hostname: "alpha"}))
	body, err := c.Rfs.ReadFile("etc/hosts")
	require.NoError(t, err)
	// Each line appears exactly once.
	require.Equal(t, 1, strings.Count(string(body), "127.0.0.1\tlocalhost"))
	require.Equal(t, 1, strings.Count(string(body), "127.0.1.1\talpha"))
}

func TestModule_ID(t *testing.T) {
	require.Equal(t, "hostname", Module{}.ID())
}
