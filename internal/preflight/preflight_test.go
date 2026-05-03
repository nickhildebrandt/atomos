package preflight

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheck_AllPresent(t *testing.T) {
	// Tool names that are universally available on a POSIX host.
	require.NoError(t, Check([]Tool{{Name: "sh", Why: "shell"}}))
}

func TestCheck_OneMissing(t *testing.T) {
	err := Check([]Tool{
		{Name: "sh", Why: "shell"},
		{Name: "atomos-definitely-not-installed-xyz", Why: "ghost",
			DebianPackage: "ghost-pkg"},
	})
	require.Error(t, err)
	var me *MissingError
	require.True(t, errors.As(err, &me))
	require.Len(t, me.Missing, 1)
	require.Equal(t, "atomos-definitely-not-installed-xyz", me.Missing[0].Name)
}

func TestMissingError_Format_ListsToolAndPackage(t *testing.T) {
	me := &MissingError{
		Missing: []Tool{
			{Name: "ghost-a", Why: "first reason", DebianPackage: "pkg-b"},
			{Name: "ghost-b", Why: "second reason", DebianPackage: "pkg-a"},
		},
	}
	got := me.Error()
	require.Contains(t, got, "ghost-a")
	require.Contains(t, got, "first reason")
	require.Contains(t, got, "ghost-b")
	require.Contains(t, got, "second reason")
	// Both packages appear in alphabetical order.
	idxA := strings.Index(got, "pkg-a")
	idxB := strings.Index(got, "pkg-b")
	require.True(t, idxA > 0 && idxB > 0 && idxA < idxB,
		"packages must be listed in alphabetical order; got: %s", got)
}

func TestMissingError_DeduplicatesPackages(t *testing.T) {
	me := &MissingError{
		Missing: []Tool{
			{Name: "ghost-a", DebianPackage: "shared-pkg"},
			{Name: "ghost-b", DebianPackage: "shared-pkg"},
		},
	}
	got := me.Error()
	require.Equal(t, 1, strings.Count(got, "shared-pkg"),
		"a single apt package should appear once even when it provides two missing tools")
}

func TestBuildTools_NotEmpty(t *testing.T) {
	// Fence the catalogue so a future edit cannot accidentally
	// empty it (which would silently disable the preflight).
	require.NotEmpty(t, BuildTools)
	for _, tt := range BuildTools {
		require.NotEmpty(t, tt.Name, "tool entry must have a name")
		require.NotEmpty(t, tt.Why, "tool entry must have a reason")
		require.NotEmpty(t, tt.DebianPackage, "tool entry must have a Debian package")
	}
}
