package aptinstall

import (
	"testing"

	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestValidate_RejectsEmpty(t *testing.T) {
	require.Error(t, (&Config{}).Validate())
}

func TestValidate_OK(t *testing.T) {
	require.NoError(t, (&Config{Packages: []string{"vim"}}).Validate())
}

func TestRun_NoRecommendsByDefault(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{Packages: []string{"vim", "htop"}}))
	call, ok := c.Exe.Find("apt-get", "install", "-y", "--no-install-recommends")
	require.True(t, ok, "executor calls:\n%s", c.Exe.String())
	require.Equal(t, []string{"apt-get", "install", "-y", "--no-install-recommends", "--", "vim", "htop"}, call.Argv)
}

func TestRun_RecommendsTrue(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{Packages: []string{"vim"}, Recommends: true}))
	call, ok := c.Exe.Find("apt-get", "install", "-y", "--")
	require.True(t, ok)
	require.Equal(t, []string{"apt-get", "install", "-y", "--", "vim"}, call.Argv)
}

func TestRun_RunsAptUpdate(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{Packages: []string{"vim"}}))
	_, ok := c.Exe.Find("apt-get", "update")
	require.True(t, ok)
}

func TestModule_ID(t *testing.T) {
	require.Equal(t, "apt-install", Module{}.ID())
}
