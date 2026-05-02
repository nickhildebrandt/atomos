package timezone

import (
	"testing"

	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	require.Error(t, (&Config{}).Validate())
	require.Error(t, (&Config{Timezone: "/etc/passwd"}).Validate())
	require.Error(t, (&Config{Timezone: "../../etc"}).Validate())
	require.NoError(t, (&Config{Timezone: "Europe/Berlin"}).Validate())
}

func TestRun_WritesCanonicalFiles(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{Timezone: "Europe/Berlin"}))

	body, err := c.Rfs.ReadFile("etc/timezone")
	require.NoError(t, err)
	require.Equal(t, "Europe/Berlin\n", string(body))

	st, err := c.Rfs.Stat("etc/localtime")
	require.NoError(t, err)
	require.NotZero(t, st.Mode()&0x08000000) // os.ModeSymlink

	_, ok := c.Exe.Find("dpkg-reconfigure", "-f", "noninteractive", "tzdata")
	require.True(t, ok)
}
