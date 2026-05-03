package helpers

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRenderTemplate_PassThroughWhenNoActions(t *testing.T) {
	src := filepath.Join(t.TempDir(), "u.unit")
	body := "[Unit]\nDescription=plain\n"
	require.NoError(t, os.WriteFile(src, []byte(body), 0o644))

	got, err := RenderTemplate(src, nil)
	require.NoError(t, err)
	require.Equal(t, body, string(got))
}

func TestRenderTemplate_RendersVariables(t *testing.T) {
	src := filepath.Join(t.TempDir(), "u.unit")
	body := "Description={{ .Name }}\n"
	require.NoError(t, os.WriteFile(src, []byte(body), 0o644))

	got, err := RenderTemplate(src, map[string]any{"Name": "atomos-testd"})
	require.NoError(t, err)
	require.Equal(t, "Description=atomos-testd\n", string(got))
}

func TestRenderTemplate_MissingKeyIsAnError(t *testing.T) {
	src := filepath.Join(t.TempDir(), "u.unit")
	body := "Description={{ .Missing }}\n"
	require.NoError(t, os.WriteFile(src, []byte(body), 0o644))

	_, err := RenderTemplate(src, map[string]any{"Other": "x"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "Missing")
}

func TestRenderTemplate_ParseError(t *testing.T) {
	src := filepath.Join(t.TempDir(), "u.unit")
	body := "{{ this is not valid }}"
	require.NoError(t, os.WriteFile(src, []byte(body), 0o644))

	_, err := RenderTemplate(src, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "template parse")
}

func TestRenderTemplate_FileNotFound(t *testing.T) {
	_, err := RenderTemplate(filepath.Join(t.TempDir(), "nope"), nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "template read")
}

func TestFileDigest_StableForSameContent(t *testing.T) {
	a := filepath.Join(t.TempDir(), "a")
	b := filepath.Join(t.TempDir(), "b")
	require.NoError(t, os.WriteFile(a, []byte("hello"), 0o644))
	require.NoError(t, os.WriteFile(b, []byte("hello"), 0o644))

	da, err := FileDigest(a)
	require.NoError(t, err)
	db, err := FileDigest(b)
	require.NoError(t, err)
	require.Equal(t, da, db)
	require.True(t, len(da) > len("sha256:"))
}

func TestFileDigest_ChangesWithContent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(p, []byte("v1"), 0o644))
	d1, err := FileDigest(p)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(p, []byte("v2"), 0o644))
	d2, err := FileDigest(p)
	require.NoError(t, err)

	require.NotEqual(t, d1, d2)
}

func TestFileDigest_MissingFile(t *testing.T) {
	_, err := FileDigest(filepath.Join(t.TempDir(), "missing"))
	require.Error(t, err)
}
