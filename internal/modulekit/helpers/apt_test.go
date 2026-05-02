package helpers

import (
	"testing"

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

func TestAptEnsureInstalled_RunsUpdateThenInstall(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, AptEnsureInstalled(c, "vim", "htop"))

	updateCall, updateOK := c.Exe.Find("apt-get", "update")
	require.True(t, updateOK)
	installCall, installOK := c.Exe.Find("apt-get", "install")
	require.True(t, installOK)

	require.Equal(t, []string{"apt-get", "install", "-y", "--no-install-recommends", "--", "vim", "htop"}, installCall.Argv)
	// Order: update should come before install.
	calls := c.Exe.Calls()
	var updateIdx, installIdx int
	for i, call := range calls {
		switch {
		case call.Argv[0] == "apt-get" && len(call.Argv) > 1 && call.Argv[1] == "update":
			updateIdx = i
		case call.Argv[0] == "apt-get" && len(call.Argv) > 1 && call.Argv[1] == "install":
			installIdx = i
		}
	}
	require.Less(t, updateIdx, installIdx)
	_ = updateCall
}

func TestAptEnsureInstalled_NoOpOnEmpty(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, AptEnsureInstalled(c))
	require.Empty(t, c.Exe.Calls())
}
