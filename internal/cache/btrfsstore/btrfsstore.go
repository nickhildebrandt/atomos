// Package btrfsstore implements cache.LayerStore by using btrfs subvolume
// snapshots as layers. Each layer is a read-only subvolume whose name is the
// hex form of the layer digest. Snapshots are copy-on-write so committing
// and restoring are constant-time regardless of rootfs size, which is the
// reason this backend exists.
//
// btrfsstore shells out to the `btrfs` userspace binary instead of issuing
// ioctls directly. That keeps the atomos binary cgo-free; the cost is one
// optional host dependency (`btrfs-progs`) that the backend detects at
// startup. Hosts without btrfs-progs simply use the tar backend.
package btrfsstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"atomos/internal/cache"
)

// btrfsSuperMagic is the value reported by statfs for a btrfs filesystem.
const btrfsSuperMagic = 0x9123683E

// Store is the on-disk btrfs-backed layer store.
type Store struct {
	root string
}

// ErrNotBtrfs is returned by New when the root path is not on a btrfs
// filesystem. The cache selector treats this as a clean signal to fall back
// to tarstore; callers should not log it as an error.
var ErrNotBtrfs = errors.New("btrfsstore: not on btrfs")

// ErrNoBtrfsBinary is returned by New when the root is on btrfs but the
// userspace `btrfs` command is not on PATH.
var ErrNoBtrfsBinary = errors.New("btrfsstore: btrfs binary not found on PATH")

// New verifies that root is on btrfs and that the userspace binary is
// available, then prepares the store layout.
func New(root string) (*Store, error) {
	if err := requireBtrfs(root); err != nil {
		return nil, err
	}
	if _, err := exec.LookPath("btrfs"); err != nil {
		return nil, ErrNoBtrfsBinary
	}
	for _, sub := range []string{"subvols", "manifests"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			return nil, fmt.Errorf("btrfsstore: mkdir %s: %w", sub, err)
		}
	}
	return &Store{root: root}, nil
}

// Backend implements cache.LayerStore.
func (s *Store) Backend() string { return "btrfs" }

// NewWorkdir creates a fresh btrfs subvolume under parent. The path is
// generated from a millisecond timestamp + a small counter; collisions are
// resolved by retrying.
func (s *Store) NewWorkdir(parent string) (string, error) {
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", err
	}
	for i := 0; i < 16; i++ {
		name := fmt.Sprintf("work-%d-%d", time.Now().UnixNano(), i)
		path := filepath.Join(parent, name)
		if _, err := os.Stat(path); err == nil {
			continue
		}
		if err := runBtrfs("subvolume", "create", path); err != nil {
			return "", err
		}
		return path, nil
	}
	return "", fmt.Errorf("btrfsstore: could not allocate workdir under %s", parent)
}

// RemoveWorkdir deletes a subvolume created by NewWorkdir.
func (s *Store) RemoveWorkdir(path string) error {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	// Some module steps may have created their own nested subvolumes (none
	// today, but be defensive). `btrfs subvolume delete -R` recursively
	// deletes nested subvolumes too.
	return runBtrfs("subvolume", "delete", "-R", path)
}

func (s *Store) subvolPath(d cache.Digest) string {
	return filepath.Join(s.root, "subvols", d.Hex())
}

func (s *Store) manifestPath(d cache.Digest) string {
	return filepath.Join(s.root, "manifests", d.Hex()+".json")
}

// Has reports whether the layer is fully present. Both the subvolume and
// the JSON manifest must exist; orphan subvols (left behind by interrupted
// commits or out-of-band cleanup that removed the manifest) are treated
// as misses so the runner re-creates a clean layer.
func (s *Store) Has(key cache.Digest) (bool, error) {
	if _, err := os.Stat(s.subvolPath(key)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if _, err := os.Stat(s.manifestPath(key)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Commit takes a read-only snapshot of workdir under the layer's subvolume
// path, then writes a JSON manifest noting the parent pointer.
//
// If a previous orphan subvolume (subvolume present, manifest missing —
// usually from a run that was killed between snapshot and manifest write)
// exists at the target path, Commit moves it aside as <path>.orphan-<nanos>
// and proceeds. We mirror Restore's rename-fallback rather than failing
// loudly because the orphan blocks every future commit at this key and
// the user cannot delete it without root when the btrfs mount lacks
// user_subvol_rm_allowed. Cleanup of `.orphan-*` directories is left to
// `atomos cache prune` or a privileged `btrfs subvolume delete -R`.
//
// If a manifest *also* exists at the key, the layer is considered
// already present and Commit returns an error — the engine should have
// short-circuited via Has() before calling Commit, so reaching this
// branch is a programmer error worth surfacing.
func (s *Store) Commit(parent, key cache.Digest, workdir string, meta cache.LayerMeta) error {
	meta.Parent = parent
	dst := s.subvolPath(key)
	if _, err := os.Stat(dst); err == nil {
		if _, err := os.Stat(s.manifestPath(key)); err == nil {
			return fmt.Errorf("btrfsstore: layer %s already exists", key)
		}
		// Orphan: move aside so the snapshot can land at dst.
		if delErr := runBtrfs("subvolume", "delete", "-R", dst); delErr != nil {
			orphan := fmt.Sprintf("%s.orphan-%d", dst, time.Now().UnixNano())
			if rnErr := os.Rename(dst, orphan); rnErr != nil {
				return fmt.Errorf("btrfsstore: free orphan %s: %v / %v", dst, delErr, rnErr)
			}
		}
	}
	if err := runBtrfs("subvolume", "snapshot", "-r", workdir, dst); err != nil {
		return err
	}
	mf, err := os.Create(s.manifestPath(key))
	if err != nil {
		return err
	}
	defer mf.Close()
	enc := json.NewEncoder(mf)
	enc.SetIndent("", "  ")
	return enc.Encode(meta)
}

// Restore creates a writable snapshot of the cached subvolume at dst.
// If dst already exists (as a subvolume or directory) it is removed first
// so the snapshot can recreate it. We try `btrfs subvolume delete -R`
// first; if the kernel refuses (typical when the mount lacks
// user_subvol_rm_allowed), we rename the existing subvol out of the
// way as `<dst>.orphan-<nanos>` and let it be reaped by the next
// `atomos cache prune` (or a privileged `btrfs subvolume delete`).
//
// Renaming is necessary because plain os.RemoveAll cannot delete
// files owned by sub-uids when atomos runs as the host user; the
// rename frees the path so the snapshot can land where Restore
// promised.
func (s *Store) Restore(key cache.Digest, dst string) error {
	if exists, err := s.Has(key); err != nil {
		return err
	} else if !exists {
		return cache.ErrNotFound
	}
	if _, err := os.Stat(dst); err == nil {
		if delErr := runBtrfs("subvolume", "delete", "-R", dst); delErr != nil {
			orphan := fmt.Sprintf("%s.orphan-%d", dst, time.Now().UnixNano())
			if rnErr := os.Rename(dst, orphan); rnErr != nil {
				return fmt.Errorf("btrfsstore: free %s: %v / %v", dst, delErr, rnErr)
			}
		}
	}
	return runBtrfs("subvolume", "snapshot", s.subvolPath(key), dst)
}

// LoadMeta reads a layer's manifest.
func (s *Store) LoadMeta(key cache.Digest) (cache.LayerMeta, error) {
	var m cache.LayerMeta
	f, err := os.Open(s.manifestPath(key))
	if err != nil {
		return m, err
	}
	defer f.Close()
	if err := json.NewDecoder(f).Decode(&m); err != nil {
		return m, err
	}
	return m, nil
}

// GarbageCollect removes any subvolume not reachable from keepRefs.
func (s *Store) GarbageCollect(keepRefs []cache.Digest) error {
	reachable := make(map[cache.Digest]bool)
	for _, k := range keepRefs {
		if err := s.walkParents(k, reachable); err != nil {
			return err
		}
	}
	dir := filepath.Join(s.root, "subvols")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		d, err := cache.Parse("sha256:" + e.Name())
		if err != nil {
			continue
		}
		if reachable[d] {
			continue
		}
		_ = runBtrfs("subvolume", "delete", s.subvolPath(d))
		_ = os.Remove(s.manifestPath(d))
	}
	return nil
}

func (s *Store) walkParents(d cache.Digest, into map[cache.Digest]bool) error {
	if d.IsZero() || into[d] {
		return nil
	}
	into[d] = true
	meta, err := s.LoadMeta(d)
	if err != nil {
		return nil
	}
	return s.walkParents(meta.Parent, into)
}

// Delete unconditionally removes the layer's subvolume and manifest. Used
// by tests to clean up after themselves.
func (s *Store) Delete(key cache.Digest) error {
	if err := runBtrfs("subvolume", "delete", s.subvolPath(key)); err != nil {
		return err
	}
	_ = os.Remove(s.manifestPath(key))
	return nil
}

// Invalidate frees up the subvolume path so a subsequent Commit at the
// same key can recreate it. It first tries `btrfs subvolume delete`; if
// the kernel refuses (the typical reason is that the btrfs mount lacks
// the `user_subvol_rm_allowed` option, so unprivileged users cannot
// delete subvolumes even ones they own), it renames the existing subvol
// out of the way as `<digest>.orphan-<nanos>`. The orphan still occupies
// space but no longer blocks the commit, and a privileged `btrfs
// subvolume delete` (or running atomos under sudo once) can sweep it
// later. Missing entries are silently ignored.
func (s *Store) Invalidate(key cache.Digest) error {
	subvol := s.subvolPath(key)
	if _, err := os.Stat(subvol); err == nil {
		if delErr := runBtrfs("subvolume", "delete", "-R", subvol); delErr != nil {
			orphan := fmt.Sprintf("%s.orphan-%d", subvol, time.Now().UnixNano())
			if rnErr := os.Rename(subvol, orphan); rnErr != nil {
				return fmt.Errorf("btrfsstore: invalidate subvol %s: %v / %v", key, delErr, rnErr)
			}
		}
	}
	if err := os.Remove(s.manifestPath(key)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("btrfsstore: invalidate manifest %s: %w", key, err)
	}
	return nil
}

// runBtrfs invokes the userspace btrfs binary. stderr is captured into the
// returned error so misuse failures produce useful messages.
func runBtrfs(args ...string) error {
	cmd := exec.Command("btrfs", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("btrfsstore: btrfs %s: %s", strings.Join(args, " "), msg)
	}
	return nil
}

// requireBtrfs returns nil if path lives on btrfs, ErrNotBtrfs otherwise.
func requireBtrfs(path string) error {
	// Make sure the path exists; statfs needs a real filename.
	if err := os.MkdirAll(path, 0o755); err != nil {
		return err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return err
	}
	if int64(st.Type) != int64(btrfsSuperMagic) {
		return ErrNotBtrfs
	}
	return nil
}

// Compile-time interface check.
var _ cache.LayerStore = (*Store)(nil)
