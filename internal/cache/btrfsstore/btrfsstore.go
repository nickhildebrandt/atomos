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
//
// The on-disk layout is:
//
//	<root>/subvols/<digest>      — committed read-only layer subvolume
//	<root>/manifests/<digest>.json — sidecar parent + metadata
//	<root>/orphans/<digest>-<nanos> — moved-aside subvolumes that
//	                                   could not be deleted at the
//	                                   moment they got in the way
//	                                   (typical when the btrfs mount
//	                                   lacks user_subvol_rm_allowed).
//	                                   `atomos cache prune` reaps them.
func New(root string) (*Store, error) {
	if err := requireBtrfs(root); err != nil {
		return nil, err
	}
	if _, err := exec.LookPath("btrfs"); err != nil {
		return nil, ErrNoBtrfsBinary
	}
	for _, sub := range []string{"subvols", "manifests", "orphans"} {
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

func (s *Store) orphansDir() string {
	return filepath.Join(s.root, "orphans")
}

// freeSubvolPath makes path available so a subsequent snapshot can
// land there. Strategy:
//
//  1. Try `btrfs subvolume delete -R path`. Works on most mounts.
//  2. On EPERM (typical: mount lacks user_subvol_rm_allowed), move
//     the subvol into <root>/orphans/<basename>-<nanos> so it is no
//     longer in the way. Read-only snapshots cannot be renamed
//     across directories on btrfs, so we flip the `ro` property to
//     false first; the orphan is going to be deleted anyway, so
//     making it writable is harmless.
//
// Missing path is a silent no-op so callers can call this
// unconditionally before a snapshot. The orphan still occupies disk
// space until `atomos cache prune` (or a privileged hand) reaps it
// via PruneOrphans.
func (s *Store) freeSubvolPath(path string) error {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := runBtrfs("subvolume", "delete", "-R", path); err == nil {
		return nil
	}
	// Make the subvol writable so the kernel allows a cross-dir
	// rename. Errors here are non-fatal: an already-writable subvol
	// (work-* dirs) returns no-op success, and a kernel that refuses
	// the property change still lets us try the rename below.
	_ = runBtrfs("property", "set", path, "ro", "false")

	if err := os.MkdirAll(s.orphansDir(), 0o755); err != nil {
		return fmt.Errorf("btrfsstore: prepare orphans dir: %w", err)
	}
	orphan := filepath.Join(s.orphansDir(),
		fmt.Sprintf("%s-%d", filepath.Base(path), time.Now().UnixNano()))
	if err := os.Rename(path, orphan); err != nil {
		return fmt.Errorf("btrfsstore: free %s (rename to orphan): %w", path, err)
	}
	return nil
}

// CountOrphans returns the number of pending orphans currently
// staged under <root>/orphans/. A missing directory is reported as
// zero. Implements the cache.Orphaner interface so `atomos cache
// info` can surface the count.
func (s *Store) CountOrphans() (int, error) {
	entries, err := os.ReadDir(s.orphansDir())
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	return len(entries), nil
}

// PruneOrphans tries to delete every entry in <root>/orphans/. Each
// deletion that fails is left in place; the function does not stop
// at the first error. Returns the number of orphans successfully
// reaped.
//
// Called by GarbageCollect (and therefore by `atomos cache prune`)
// so a single command sweeps both unreachable layers and orphan
// subvolumes. Running atomos under sudo, or remounting btrfs with
// user_subvol_rm_allowed, lets this actually delete entries that
// would otherwise need a privileged hand.
func (s *Store) PruneOrphans() (int, error) {
	dir := s.orphansDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	reaped := 0
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if err := runBtrfs("subvolume", "delete", "-R", path); err != nil {
			continue
		}
		reaped++
	}
	return reaped, nil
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

// Commit takes a read-only snapshot of workdir under the layer's
// subvolume path, then writes a JSON manifest noting the parent
// pointer. An orphan at the target path (subvolume present, manifest
// missing — typically from a run killed between snapshot and
// manifest write) is moved aside via freeSubvolPath. If a manifest
// exists too the engine should have short-circuited via Has(); the
// returned error surfaces that programming mistake.
func (s *Store) Commit(parent, key cache.Digest, workdir string, meta cache.LayerMeta) error {
	meta.Parent = parent
	dst := s.subvolPath(key)
	if _, err := os.Stat(dst); err == nil {
		if _, err := os.Stat(s.manifestPath(key)); err == nil {
			return fmt.Errorf("btrfsstore: layer %s already exists", key)
		}
		if err := s.freeSubvolPath(dst); err != nil {
			return err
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

// Restore creates a writable snapshot of the cached subvolume at
// dst. Any existing subvol at dst is moved aside via freeSubvolPath
// before the snapshot.
func (s *Store) Restore(key cache.Digest, dst string) error {
	if exists, err := s.Has(key); err != nil {
		return err
	} else if !exists {
		return cache.ErrNotFound
	}
	if err := s.freeSubvolPath(dst); err != nil {
		return err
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
// Orphan reaping is the caller's responsibility (PruneOrphans);
// keeping the two operations separate lets `atomos cache prune`
// report the orphan count distinctly from the GC count.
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
		// Best-effort: a subvol that cannot be deleted (typically
		// the user_subvol_rm_allowed case) becomes an orphan that
		// the next prune will retry.
		if err := s.freeSubvolPath(s.subvolPath(d)); err != nil {
			return fmt.Errorf("btrfsstore: gc subvol %s: %w", d, err)
		}
		if err := os.Remove(s.manifestPath(d)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("btrfsstore: gc manifest %s: %w", d, err)
		}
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

// Invalidate frees the subvolume path so a subsequent Commit at the
// same key can recreate it, and removes the sidecar manifest.
// Missing entries are silently ignored. Orphan subvolumes that
// could not be deleted at this point land in the orphans dir and
// are reaped by `atomos cache prune`.
func (s *Store) Invalidate(key cache.Digest) error {
	if err := s.freeSubvolPath(s.subvolPath(key)); err != nil {
		return fmt.Errorf("btrfsstore: invalidate subvol %s: %w", key, err)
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
