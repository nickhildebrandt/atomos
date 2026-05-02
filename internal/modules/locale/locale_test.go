package locale

import (
	"testing"

	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	require.Error(t, (&Config{}).Validate())
	require.Error(t, (&Config{Generate: []string{"en_US.UTF-8 UTF-8"}}).Validate())
	require.NoError(t, (&Config{Generate: []string{"en_US.UTF-8 UTF-8"}, Default: "en_US.UTF-8"}).Validate())
}

func TestRun_WritesFilesAndRunsLocaleGen(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{
		Generate: []string{"en_US.UTF-8 UTF-8", "de_DE.UTF-8 UTF-8"},
		Default:  "en_US.UTF-8",
	}))
	gen, _ := c.Rfs.ReadFile("etc/locale.gen")
	require.Contains(t, string(gen), "en_US.UTF-8 UTF-8")
	require.Contains(t, string(gen), "de_DE.UTF-8 UTF-8")
	def, _ := c.Rfs.ReadFile("etc/default/locale")
	require.Equal(t, "LANG=en_US.UTF-8\n", string(def))
	_, ok := c.Exe.Find("locale-gen")
	require.True(t, ok)
}
