package kernelinstall

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAddComponentsDeb822_AppendsMissing(t *testing.T) {
	in := `Types: deb
URIs: http://deb.debian.org/debian
Suites: stable stable-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
`
	out := string(addComponentsDeb822([]byte(in), []string{"contrib", "non-free-firmware"}))
	require.Contains(t, out, "Components: main contrib non-free-firmware")
}

func TestAddComponentsDeb822_NoDuplicates(t *testing.T) {
	in := `Components: main contrib
`
	out := string(addComponentsDeb822([]byte(in), []string{"contrib", "non-free-firmware"}))
	require.Equal(t, 1, strings.Count(out, "contrib"))
	require.Equal(t, 1, strings.Count(out, "non-free-firmware"))
}

func TestAddComponentsDeb822_PreservesIndentation(t *testing.T) {
	in := "  Components: main\n"
	out := string(addComponentsDeb822([]byte(in), []string{"non-free-firmware"}))
	require.True(t, strings.HasPrefix(out, "  Components:"))
}

func TestAddComponentsLegacy_AppendsMissing(t *testing.T) {
	in := `# leading comment
deb http://deb.debian.org/debian stable main
deb http://deb.debian.org/debian-security stable-security main
`
	out := string(addComponentsLegacy([]byte(in), []string{"contrib", "non-free-firmware"}))
	require.Contains(t, out, "deb http://deb.debian.org/debian stable main contrib non-free-firmware")
	require.Contains(t, out, "deb http://deb.debian.org/debian-security stable-security main contrib non-free-firmware")
	require.Contains(t, out, "# leading comment")
}

func TestAddComponentsLegacy_HandlesOptions(t *testing.T) {
	in := "deb [signed-by=/foo] http://deb.debian.org/debian stable main\n"
	out := string(addComponentsLegacy([]byte(in), []string{"non-free-firmware"}))
	require.Contains(t, out, "main non-free-firmware")
}

func TestAddComponentsLegacy_SkipsCommentsAndBlanks(t *testing.T) {
	in := "\n# comment\n\n"
	out := string(addComponentsLegacy([]byte(in), []string{"non-free-firmware"}))
	require.Equal(t, in, out)
}

func TestEnableNonFree_DefaultTrue(t *testing.T) {
	c := &Config{}
	require.True(t, c.EnableNonFree())
	f := false
	c.EnableNonFreeFirmware = &f
	require.False(t, c.EnableNonFree())
}
