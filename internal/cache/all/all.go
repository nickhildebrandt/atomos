// Package all wires the cache backend drivers (tarstore and btrfsstore)
// into the cache.Open selector. Importing this package for side effects is
// the only thing the engine does to make both backends available.
package all

import (
	"atomos/internal/cache"
	"atomos/internal/cache/btrfsstore"
	"atomos/internal/cache/tarstore"
)

func init() {
	cache.OpenTar = func(root string) (cache.LayerStore, error) {
		return tarstore.New(root)
	}
	cache.OpenBtrfs = func(root string) (cache.LayerStore, error) {
		return btrfsstore.New(root)
	}
}
