package keyboard

import (
	"testing"

	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	require.Error(t, (&Config{}).Validate())
	require.NoError(t, (&Config{Layout: "de"}).Validate())
}

func TestRun_WritesDefaultKeyboard(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{
		Layout: "de", Variant: "nodeadkeys", Options: []string{"ctrl:nocaps"},
	}))
	body, err := c.Rfs.ReadFile("etc/default/keyboard")
	require.NoError(t, err)
	s := string(body)
	require.Contains(t, s, `XKBLAYOUT="de"`)
	require.Contains(t, s, `XKBVARIANT="nodeadkeys"`)
	require.Contains(t, s, `XKBOPTIONS="ctrl:nocaps"`)
	require.Contains(t, s, `XKBMODEL="pc105"`)
}

func TestRun_DefaultModel(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{Layout: "us"}))
	body, _ := c.Rfs.ReadFile("etc/default/keyboard")
	require.Contains(t, string(body), `XKBMODEL="pc105"`)
}
