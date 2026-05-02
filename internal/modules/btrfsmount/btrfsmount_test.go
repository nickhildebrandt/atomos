package btrfsmount

import (
	"strings"
	"testing"

	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	require.Error(t, (&Config{}).Validate())
	require.Error(t, (&Config{Label: "X"}).Validate())
	require.NoError(t, (&Config{Label: "X", Mountpoint: "/m"}).Validate())
}

func TestRun_AppendsFstabLines(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{
		Label:      "TSSH_ROOTFS",
		Mountpoint: "/tsroot",
		Subvolumes: []Subvol{
			{Subvol: "@home", Target: "/home"},
			{Subvol: "@data", Target: "/data"},
		},
	}))
	body, err := c.Rfs.ReadFile("etc/fstab")
	require.NoError(t, err)
	s := string(body)
	require.Contains(t, s, "LABEL=TSSH_ROOTFS")
	require.Contains(t, s, "/tsroot")
	require.Contains(t, s, "btrfs")
	require.Contains(t, s, "x-systemd.automount")
	require.Contains(t, s, "/tsroot/@home\t/home\tnone")
	require.Contains(t, s, "/tsroot/@data\t/data\tnone")
}

func TestRun_DefaultOptionsApplied(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{Label: "L", Mountpoint: "/x"}))
	body, _ := c.Rfs.ReadFile("etc/fstab")
	require.Contains(t, string(body), "x-systemd.automount")
	require.Contains(t, string(body), "x-systemd.device-timeout=30s")
}

func TestRun_Idempotent(t *testing.T) {
	c := mockctx.New(t)
	cfg := &Config{Label: "L", Mountpoint: "/x"}
	require.NoError(t, Module{}.Run(c, cfg))
	require.NoError(t, Module{}.Run(c, cfg))
	body, _ := c.Rfs.ReadFile("etc/fstab")
	require.Equal(t, 1, strings.Count(string(body), "LABEL=L"))
}
