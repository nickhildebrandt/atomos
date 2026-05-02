package filecopy

import (
	"os"
	"path/filepath"
	"testing"

	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestValidate_RejectsEmpty(t *testing.T) {
	require.Error(t, (&Config{}).Validate())
}

func TestValidate_RequiresSrcDst(t *testing.T) {
	require.Error(t, (&Config{Entries: []Entry{{Src: "x"}}}).Validate())
	require.Error(t, (&Config{Entries: []Entry{{Dst: "/x"}}}).Validate())
}

func TestRun_CopiesAndChmods(t *testing.T) {
	host := t.TempDir()
	src := filepath.Join(host, "hostname")
	require.NoError(t, os.WriteFile(src, []byte("alpha\n"), 0o644))

	c := mockctx.New(t)
	require.NoError(t, Module{}.Run(c, &Config{
		Entries: []Entry{{Src: src, Dst: "/etc/hostname", Mode: 0o600}},
	}))

	body, err := c.Rfs.ReadFile("etc/hostname")
	require.NoError(t, err)
	require.Equal(t, "alpha\n", string(body))

	st, err := c.Rfs.Stat("etc/hostname")
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())
}

func TestAuxInputs_HashesContent(t *testing.T) {
	host := t.TempDir()
	src := filepath.Join(host, "f")
	require.NoError(t, os.WriteFile(src, []byte("one"), 0o644))
	d1, err := Module{}.AuxInputs(&Config{Entries: []Entry{{Src: src, Dst: "/x"}}})
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(src, []byte("two"), 0o644))
	d2, err := Module{}.AuxInputs(&Config{Entries: []Entry{{Src: src, Dst: "/x"}}})
	require.NoError(t, err)

	require.NotEqual(t, d1[0].Digest, d2[0].Digest, "digest must change when content changes")
}
