package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// parseCmdlineToken is the testable half of cmdlineToken (which
// reads /proc/cmdline directly and is therefore not unit-testable
// outside the boot environment).

func TestParseCmdlineToken_Found(t *testing.T) {
	got := parseCmdlineToken("rw quiet atomos.upper_size=4G console=ttyS0",
		"atomos.upper_size=", "default")
	require.Equal(t, "4G", got)
}

func TestParseCmdlineToken_Default(t *testing.T) {
	got := parseCmdlineToken("rw quiet console=ttyS0",
		"atomos.upper_size=", "80%")
	require.Equal(t, "80%", got)
}

func TestParseCmdlineToken_FirstMatchWins(t *testing.T) {
	// systemd / the kernel use last-match-wins for some keys, but
	// atomos' single-token parser is a deliberately simple "first
	// match wins" — document the property with a test.
	got := parseCmdlineToken("foo=1 foo=2 foo=3", "foo=", "default")
	require.Equal(t, "1", got)
}

func TestParseCmdlineToken_PrefixOnlyTreatedAsValue(t *testing.T) {
	// The key includes the "=", so "atomos.panic" alone would not
	// match "atomos.panic=" — verify.
	require.Equal(t, "default", parseCmdlineToken("atomos.panic", "atomos.panic=", "default"))
	require.Equal(t, "1", parseCmdlineToken("atomos.panic=1", "atomos.panic=", "default"))
}

func TestParseCmdlineToken_EmptyValue(t *testing.T) {
	// `key=` with no value yields "" (not the default).
	require.Equal(t, "", parseCmdlineToken("foo=", "foo=", "default"))
}

func TestEnvOr(t *testing.T) {
	t.Setenv("ATOMOS_TEST_PRESENT", "from-env")
	require.Equal(t, "from-env", envOr("ATOMOS_TEST_PRESENT", "fallback"))
	require.Equal(t, "fallback", envOr("ATOMOS_TEST_DEFINITELY_NOT_SET", "fallback"))
}

// findModule walks a kernel modules directory looking for a
// .ko / .ko.zst / .ko.xz / .ko.gz match. The function works against
// any directory layout, so we can fully exercise it under t.TempDir.

func TestFindModule_FindsKoZst(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "squashfs.ko.zst")
	require.NoError(t, os.WriteFile(target, []byte("fake"), 0o644))

	got, err := findModule(dir, "squashfs")
	require.NoError(t, err)
	require.Equal(t, target, got)
}

func TestFindModule_PrefersUncompressed(t *testing.T) {
	// findModule iterates [.ko, .ko.zst, .ko.xz, .ko.gz] in order,
	// so an uncompressed .ko present alongside a .ko.zst should be
	// returned first.
	dir := t.TempDir()
	plain := filepath.Join(dir, "x.ko")
	zst := filepath.Join(dir, "x.ko.zst")
	require.NoError(t, os.WriteFile(plain, []byte("k"), 0o644))
	require.NoError(t, os.WriteFile(zst, []byte("k"), 0o644))

	got, err := findModule(dir, "x")
	require.NoError(t, err)
	require.Equal(t, plain, got)
}

func TestFindModule_MissingReturnsError(t *testing.T) {
	got, err := findModule(t.TempDir(), "ghost")
	require.Error(t, err)
	require.Empty(t, got)
}

// emptyRamfs deletes every entry on the same device as the source,
// excluding a single keep-path. We exercise the per-entry helper
// (deleteOnDev) because emptyRamfs needs the real /tmp's stat info
// and unmounts / remounts the world.

func TestDeleteOnDev_SkipsKeep(t *testing.T) {
	dir := t.TempDir()
	keepPath := filepath.Join(dir, "keep")
	delPath := filepath.Join(dir, "delete-me")
	require.NoError(t, os.WriteFile(keepPath, []byte("k"), 0o644))
	require.NoError(t, os.WriteFile(delPath, []byte("d"), 0o644))

	st, err := os.Stat(dir)
	require.NoError(t, err)
	rootDev := devOf(st)

	// keep argument is a full path comparison.
	deleteOnDev(keepPath, rootDev, keepPath)
	deleteOnDev(delPath, rootDev, keepPath)

	_, err = os.Stat(keepPath)
	require.NoError(t, err, "keep file must remain")
	_, err = os.Stat(delPath)
	require.True(t, errors.Is(err, os.ErrNotExist),
		"non-keep file must be removed; err=%v", err)
}

func TestDeleteOnDev_SkipsForeignDevice(t *testing.T) {
	// We synthesise a path on /proc — guaranteed to be a different
	// device from /tmp — and verify deleteOnDev does NOT try to
	// remove anything there. The check is "did /proc/version still
	// exist afterwards", which it must.
	rootDev := uint64(0xdead) // synthetic — won't match anything
	deleteOnDev("/proc/version", rootDev, "")
	_, err := os.Stat("/proc/version")
	require.NoError(t, err, "/proc/version must survive a deleteOnDev call with non-matching device")
}

// devOf is a small test helper that pulls the device id off an
// os.FileInfo without dragging in the production dependency on a
// raw stat_t.
func devOf(fi os.FileInfo) uint64 {
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(sys.Dev)
	}
	return 0
}
