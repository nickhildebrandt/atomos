// Package cache defines the layer-store interface used by the build engine
// to remember the rootfs state after each pipeline step. Two drivers are
// shipped under cache/tarstore and cache/btrfsstore; consumers obtain one
// via cache.Open which auto-selects the fastest backend that works on the
// host.
package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Digest is a 32-byte SHA-256 layer key. Using a fixed-size array keeps zero
// values explicit and removes a class of nil-vs-empty-slice bugs.
type Digest [32]byte

// String formats the digest as "sha256:<lowercase hex>".
func (d Digest) String() string {
	return "sha256:" + hex.EncodeToString(d[:])
}

// Hex returns the bare hex without prefix; useful for filesystem paths.
func (d Digest) Hex() string {
	return hex.EncodeToString(d[:])
}

// IsZero reports whether the digest is the zero value (used as the parent
// digest for layer 0).
func (d Digest) IsZero() bool {
	var z Digest
	return d == z
}

// New computes a SHA-256 over data and returns it as a Digest.
func New(data []byte) Digest {
	return Digest(sha256.Sum256(data))
}

// Parse parses a "sha256:<64-hex>" string. Other algorithms are not
// supported in v1.
func Parse(s string) (Digest, error) {
	if !strings.HasPrefix(s, "sha256:") {
		return Digest{}, fmt.Errorf("cache: unsupported digest %q", s)
	}
	h := strings.TrimPrefix(s, "sha256:")
	if len(h) != 64 {
		return Digest{}, fmt.Errorf("cache: digest hex length %d (want 64)", len(h))
	}
	raw, err := hex.DecodeString(h)
	if err != nil {
		return Digest{}, fmt.Errorf("cache: digest hex: %w", err)
	}
	var d Digest
	copy(d[:], raw)
	return d, nil
}

// LayerStore is the abstraction every cache backend implements.
type LayerStore interface {
	// Has reports whether the layer with the given key already exists.
	Has(key Digest) (bool, error)
	// Restore populates dst with the rootfs of the layer at key. dst must
	// be a directory that NewWorkdir produced (or an empty directory for
	// the tar backend). Each backend interprets "restore" differently:
	// tarstore extracts a tarball, btrfsstore takes a CoW snapshot.
	Restore(key Digest, dst string) error
	// Commit captures the contents of workdir as the layer at key.
	Commit(parent, key Digest, workdir string, meta LayerMeta) error
	// Invalidate removes a single layer (blob/subvol + manifest) so a
	// subsequent Commit at the same key produces a fresh entry. It is a
	// no-op when the layer is already absent. Used by `--no-cache`
	// rebuilds; backends are expected to be tolerant of partial state.
	Invalidate(key Digest) error
	// GarbageCollect removes layers not reachable from any key in
	// keepRefs. Reachability follows parent pointers.
	GarbageCollect(keepRefs []Digest) error
	// Backend returns a short string identifier ("tar" or "btrfs") used for
	// `atomos cache info` output.
	Backend() string
	// NewWorkdir creates a fresh scratch directory suitable as the target
	// of Restore and Commit for this backend. The tar backend just makes a
	// regular directory; the btrfs backend creates a fresh subvolume so it
	// can later be snapshot-committed. The caller is responsible for
	// removing the workdir via RemoveWorkdir when done.
	NewWorkdir(parent string) (string, error)
	// RemoveWorkdir cleans up a workdir created by NewWorkdir. Backends
	// that allocate special objects (subvolumes) override the default
	// recursive RemoveAll behaviour here.
	RemoveWorkdir(path string) error
}

// Orphaner is an optional capability for backends whose Invalidate /
// GarbageCollect path can leave moved-aside artefacts behind that
// could not be deleted in-process. The btrfs backend implements it
// (a btrfs subvolume can be undeletable when the mount lacks
// `user_subvol_rm_allowed`); the tar backend does not — tarballs
// delete cleanly.
//
// `atomos cache info` and `atomos cache prune` use this interface
// via type assertion to surface orphan accounting to the operator.
// Backends that do not implement Orphaner are reported as having no
// orphans, which matches reality for tarstore.
type Orphaner interface {
	// CountOrphans returns the number of pending orphans.
	CountOrphans() (int, error)
	// PruneOrphans tries to delete every pending orphan and returns
	// the count successfully reaped. Failures are silent (the
	// orphan stays put and the next prune retries).
	PruneOrphans() (int, error)
}

// LayerMeta is the per-layer metadata stored alongside the blob/subvol so a
// later GarbageCollect call can walk parent chains, and so `cache info` can
// surface human-readable details.
type LayerMeta struct {
	Parent    Digest    `json:"parent"`
	StepID    string    `json:"stepID"`
	ModuleID  string    `json:"moduleID"`
	CreatedAt time.Time `json:"createdAt"`
}

// ErrNotFound is returned by Restore when key does not exist in the store.
var ErrNotFound = errors.New("cache: layer not found")
