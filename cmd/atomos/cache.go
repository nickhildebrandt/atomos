package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"atomos/internal/cache"
	_ "atomos/internal/cache/all"
	"atomos/internal/manifest"

	"github.com/spf13/cobra"
)

func newCacheCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cache",
		Short: "Manage the layer cache",
	}
	cmd.AddCommand(newCacheInfoCmd(), newCachePruneCmd())
	return cmd
}

func newCacheInfoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "info",
		Short: "Print cache directory, backend, size, and layer count",
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := resolveCacheDir()
			store, err := cache.Open(dir, "auto")
			if err != nil {
				return err
			}
			size, count, err := scanCache(dir)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(),
				"directory: %s\nbackend: %s\nlayers: %d\nsize: %d bytes\n",
				dir, store.Backend(), count, size)
			return nil
		},
	}
}

func newCachePruneCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "prune",
		Short: "Remove layers not referenced by any recent build manifest",
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := resolveCacheDir()
			store, err := cache.Open(dir, "auto")
			if err != nil {
				return err
			}
			keep, err := collectReachable(dir)
			if err != nil {
				return err
			}
			if err := store.GarbageCollect(keep); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "pruned (kept %d roots)\n", len(keep))
			return nil
		},
	}
}

func resolveCacheDir() string {
	if flagCacheDir != "" {
		return flagCacheDir
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, ".cache", "atomos")
	}
	return ".atomos-cache"
}

func scanCache(dir string) (size int64, count int, err error) {
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(p, ".tar.zst") {
			count++
			info, e := d.Info()
			if e != nil {
				return e
			}
			size += info.Size()
		}
		return nil
	})
	return
}

func collectReachable(dir string) ([]cache.Digest, error) {
	// Walk the cache for any build.manifest.json files we have generated
	// next to artifacts in known output directories. The simpler approach
	// for v1: read every manifest.json next to the cache subvols/blobs and
	// treat the most recent N keys as reachable.
	var keep []cache.Digest
	manifestsDir := filepath.Join(dir, "manifests")
	entries, err := os.ReadDir(manifestsDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		hex := strings.TrimSuffix(e.Name(), ".json")
		d, err := cache.Parse("sha256:" + hex)
		if err != nil {
			continue
		}
		keep = append(keep, d)
	}

	// Also include any keys named in build manifests under the user's CWD
	// (best effort; users with stable artifact dirs benefit from this).
	_ = filepath.WalkDir(".", func(p string, _ fs.DirEntry, err error) error {
		if err != nil || filepath.Base(p) != "build.manifest.json" {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		var m manifest.BuildManifest
		if err := json.NewDecoder(f).Decode(&m); err == nil {
			for _, s := range m.Steps {
				if d, err := cache.Parse(s.Key); err == nil {
					keep = append(keep, d)
				}
			}
		}
		return nil
	})
	return keep, nil
}
