package helpers

import (
	"errors"
	"testing"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestAptUpdate_RunsExpectedCommand(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, AptUpdate(c))
	call, ok := c.Exe.Find("apt-get", "update")
	require.True(t, ok)
	require.True(t, call.Fakeroot)
	require.Equal(t, "noninteractive", call.Opts.Env["DEBIAN_FRONTEND"])
}

func TestAptInstall_NoRecommends(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, AptInstall(c, []string{"vim", "htop"}, false))
	call, ok := c.Exe.Find("apt-get", "install", "-y", "--no-install-recommends")
	require.True(t, ok, "calls: %s", c.Exe.String())
	require.Equal(t, []string{"apt-get", "install", "-y", "--no-install-recommends", "--", "vim", "htop"}, call.Argv)
}

func TestAptInstall_Recommends(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, AptInstall(c, []string{"vim"}, true))
	call, ok := c.Exe.Find("apt-get", "install", "-y", "--")
	require.True(t, ok, "calls: %s", c.Exe.String())
	require.Equal(t, []string{"apt-get", "install", "-y", "--", "vim"}, call.Argv)
}

func TestAptInstall_RejectsEmpty(t *testing.T) {
	c := mockctx.New(t)
	err := AptInstall(c, nil, false)
	require.Error(t, err)
}

func TestAptEnsureInstalled_SkipsAllPresent(t *testing.T) {
	c := mockctx.New(t)
	c.Exe.On("dpkg-query", func(_ []string, _ modulekit.RunOptions) error { return nil })
	require.NoError(t, AptEnsureInstalled(c, "vim"))
	_, installed := c.Exe.Find("apt-get", "install")
	require.False(t, installed)
}

func TestAptEnsureInstalled_InstallsMissing(t *testing.T) {
	c := mockctx.New(t)
	c.Exe.On("dpkg-query", func(argv []string, _ modulekit.RunOptions) error {
		if argv[len(argv)-1] == "vim" {
			return errors.New("not installed")
		}
		return nil
	})
	require.NoError(t, AptEnsureInstalled(c, "vim", "htop"))
	call, ok := c.Exe.Find("apt-get", "install")
	require.True(t, ok, "calls: %s", c.Exe.String())
	require.Equal(t, []string{"apt-get", "install", "-y", "--no-install-recommends", "--", "vim"}, call.Argv)
}
