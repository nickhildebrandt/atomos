package systemdunits

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestValidate_RejectsEmpty(t *testing.T) {
	require.Error(t, (&Config{}).Validate())
}

func TestValidate_RejectsUnitWithoutName(t *testing.T) {
	c := &Config{Units: []Unit{{Src: "/tmp/x"}}}
	require.Error(t, c.Validate())
}

func TestValidate_RejectsUnitWithoutSrc(t *testing.T) {
	c := &Config{Units: []Unit{{Name: "x.service"}}}
	require.Error(t, c.Validate())
}

func TestValidate_RejectsUnitWithSlashInName(t *testing.T) {
	c := &Config{Units: []Unit{{Name: "etc/x.service", Src: "/tmp/x"}}}
	require.Error(t, c.Validate())
}

func TestValidate_RejectsDuplicateUnitNames(t *testing.T) {
	c := &Config{Units: []Unit{
		{Name: "x.service", Src: "/tmp/a"},
		{Name: "x.service", Src: "/tmp/b"},
	}}
	require.Error(t, c.Validate())
}

func TestValidate_AcceptsEnableOnly(t *testing.T) {
	require.NoError(t, (&Config{Enable: []string{"systemd-networkd"}}).Validate())
}

func TestValidate_RejectsEmptyName(t *testing.T) {
	require.Error(t, (&Config{Enable: []string{""}}).Validate())
	require.Error(t, (&Config{Disable: []string{""}}).Validate())
	require.Error(t, (&Config{Mask: []string{""}}).Validate())
}

func TestRun_InstallsRenderedUnit(t *testing.T) {
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "atomos-testd.service")
	require.NoError(t, os.WriteFile(srcPath, []byte(`[Unit]
Description=atomos test daemon

[Service]
ExecStart=/usr/local/bin/atomos-testd
`), 0o644))

	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{
		Units: []Unit{{Name: "atomos-testd.service", Src: srcPath}},
	}))

	body, err := c.Rfs.ReadFile("etc/systemd/system/atomos-testd.service")
	require.NoError(t, err)
	require.Contains(t, string(body), "Description=atomos test daemon")
	require.Contains(t, string(body), "ExecStart=/usr/local/bin/atomos-testd")
}

func TestRun_RendersTemplating(t *testing.T) {
	srcPath := filepath.Join(t.TempDir(), "u.service")
	require.NoError(t, os.WriteFile(srcPath,
		[]byte("Description={{ .Name }}\n"), 0o644))

	c := mockctx.New(t)
	c.Vmap = map[string]string{"Name": "rendered-name"}

	require.NoError(t, Module{}.Run(c, &Config{
		Units: []Unit{{Name: "u.service", Src: srcPath}},
	}))
	body, err := c.Rfs.ReadFile("etc/systemd/system/u.service")
	require.NoError(t, err)
	require.Equal(t, "Description=rendered-name\n", string(body))
}

func TestRun_EnablesUnitWhenAsked(t *testing.T) {
	srcPath := filepath.Join(t.TempDir(), "x.service")
	require.NoError(t, os.WriteFile(srcPath, []byte("[Unit]\n"), 0o644))

	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{
		Units: []Unit{{Name: "x.service", Src: srcPath, Enable: true}},
	}))

	call, ok := c.Exe.Find("systemctl", "enable", "x.service")
	require.True(t, ok, "systemctl enable not invoked: %s", c.Exe)
	require.True(t, call.Fakeroot, "systemctl must run under fakeroot")
}

func TestRun_DoesNotEnableByDefault(t *testing.T) {
	srcPath := filepath.Join(t.TempDir(), "x.service")
	require.NoError(t, os.WriteFile(srcPath, []byte("[Unit]\n"), 0o644))

	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{
		Units: []Unit{{Name: "x.service", Src: srcPath}},
	}))
	_, ok := c.Exe.Find("systemctl", "enable")
	require.False(t, ok, "systemctl enable must not be invoked when Enable=false")
}

func TestRun_AppliesEnableDisableMaskInOrder(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{
		Enable:  []string{"systemd-networkd"},
		Disable: []string{"apt-daily.timer"},
		Mask:    []string{"serial-getty@ttyS0.service"},
	}))
	calls := c.Exe.Calls()
	require.Equal(t, []string{"systemctl", "enable", "systemd-networkd"}, calls[0].Argv)
	require.Equal(t, []string{"systemctl", "disable", "apt-daily.timer"}, calls[1].Argv)
	require.Equal(t, []string{"systemctl", "mask", "serial-getty@ttyS0.service"}, calls[2].Argv)
}

func TestRun_PropagatesSystemctlError(t *testing.T) {
	c := mockctx.New(t)
	c.Exe.On("systemctl", func(argv []string, _ modulekit.RunOptions) error {
		return errBoom
	})
	err := Module{}.Run(c, &Config{Mask: []string{"x.service"}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "mask x.service")
}

func TestRun_PropagatesTemplatingError(t *testing.T) {
	srcPath := filepath.Join(t.TempDir(), "u.service")
	require.NoError(t, os.WriteFile(srcPath,
		[]byte("Description={{ .Missing }}\n"), 0o644))

	c := mockctx.New(t)
	err := Module{}.Run(c, &Config{
		Units: []Unit{{Name: "u.service", Src: srcPath}},
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "u.service")
	require.Contains(t, err.Error(), "Missing")
}

func TestRun_InstallsInlineContents(t *testing.T) {
	c := mockctx.New(t)
	body := "[Unit]\nDescription=inline\n"
	require.NoError(t, Module{}.Run(c, &Config{
		Units: []Unit{{Name: "inline.service", Contents: body, Enable: true}},
	}))
	got, err := c.Rfs.ReadFile("etc/systemd/system/inline.service")
	require.NoError(t, err)
	require.Equal(t, body, string(got))
}

func TestValidate_RejectsBothSrcAndContents(t *testing.T) {
	c := &Config{Units: []Unit{{
		Name:     "u.service",
		Src:      "/tmp/x",
		Contents: "[Unit]",
	}}}
	err := c.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "mutually exclusive")
}

func TestAuxInputs_HashesInlineContents(t *testing.T) {
	digests, err := Module{}.AuxInputs(&Config{
		Units: []Unit{
			{Name: "a.service", Contents: "VERSION1"},
			{Name: "b.service", Contents: "VERSION2"},
		},
	})
	require.NoError(t, err)
	require.Len(t, digests, 2)
	require.NotEqual(t, digests[0].Digest, digests[1].Digest,
		"different inline contents must produce different digests")
}

func TestAuxInputs_HashesEverySrc(t *testing.T) {
	srcA := filepath.Join(t.TempDir(), "a.service")
	srcB := filepath.Join(t.TempDir(), "b.service")
	require.NoError(t, os.WriteFile(srcA, []byte("AAA"), 0o644))
	require.NoError(t, os.WriteFile(srcB, []byte("BBB"), 0o644))

	digests, err := Module{}.AuxInputs(&Config{
		Units: []Unit{
			{Name: "a.service", Src: srcA},
			{Name: "b.service", Src: srcB},
		},
	})
	require.NoError(t, err)
	require.Len(t, digests, 2)
	require.True(t, strings.HasPrefix(digests[0].Digest, "sha256:"))
	require.NotEqual(t, digests[0].Digest, digests[1].Digest)
}

func TestAuxInputs_FailsOnMissingSrc(t *testing.T) {
	_, err := Module{}.AuxInputs(&Config{
		Units: []Unit{{Name: "x.service", Src: filepath.Join(t.TempDir(), "missing")}},
	})
	require.Error(t, err)
}

func TestModule_Identity(t *testing.T) {
	require.Equal(t, "systemd-units", Module{}.ID())
	require.IsType(t, &Config{}, Module{}.NewConfig())
}

// errBoom is a sentinel error reused across handler stubs.
var errBoom = errBoomSentinel("boom")

type errBoomSentinel string

func (e errBoomSentinel) Error() string { return string(e) }
