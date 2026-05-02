package cache

import (
	"errors"
	"fmt"
	"path/filepath"
)

// OpenFn opens a backend at root. It is a function variable so tests can
// stub out cache.Open without touching the real filesystem. Production code
// should call Open.
type OpenFn func(root string) (LayerStore, error)

// OpenTar opens a tar-backed store. Set in tarstore's init() via dependency
// injection so this package does not import tarstore (avoiding cycles).
var OpenTar OpenFn

// OpenBtrfs opens a btrfs-backed store. Set in btrfsstore's init().
var OpenBtrfs OpenFn

// Backend names accepted by Open.
const (
	BackendAuto  = "auto"
	BackendTar   = "tar"
	BackendBtrfs = "btrfs"
)

// Open returns the requested backend, applying the auto policy when
// necessary: prefer btrfs if we can; fall back to tar otherwise.
//
// root is the cache directory; "~" prefixes are expanded by the caller.
func Open(root, backend string) (LayerStore, error) {
	if root == "" {
		return nil, errors.New("cache: root empty")
	}
	root = filepath.Clean(root)
	switch backend {
	case "", BackendAuto:
		if OpenBtrfs != nil {
			s, err := OpenBtrfs(root)
			if err == nil {
				return s, nil
			}
			// Soft-fail signals fall back to tar.
		}
		if OpenTar == nil {
			return nil, errors.New("cache: no tar driver registered")
		}
		return OpenTar(root)
	case BackendTar:
		if OpenTar == nil {
			return nil, errors.New("cache: tar driver not registered")
		}
		return OpenTar(root)
	case BackendBtrfs:
		if OpenBtrfs == nil {
			return nil, errors.New("cache: btrfs driver not registered")
		}
		return OpenBtrfs(root)
	default:
		return nil, fmt.Errorf("cache: unknown backend %q", backend)
	}
}
