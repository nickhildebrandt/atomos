// Package squashfs builds a read-only Squashfs image of a rootfs
// directory by shelling out to the mksquashfs(1) binary.
//
// Why an external binary: there is no mature pure-Go writer for the
// Squashfs container format. mksquashfs is small (~200 KB), ubiquitous
// (`squashfs-tools` package on every distro), and produces consistent
// output across versions. The cost is one host dependency.
//
// The package always invokes mksquashfs inside a user namespace where
// the build user's /etc/subuid range is mapped onto inner uids. That
// lets it read files owned by sub-uids (apt's _apt user, daemon
// service accounts) without atomos having to chown the rootfs to root
// first — which would clobber the package-defined ownership of dirs
// like /var/log/apache2 (www-data:adm).
package squashfs

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"atomos/internal/executor"
)

// Compression names accepted by mksquashfs >= 4.4.
const (
	CompZstd = "zstd"
	CompXZ   = "xz"
	CompLZ4  = "lz4"
	CompLZO  = "lzo"
	CompGzip = "gzip"
)

// DefaultCompression is the compression algorithm used when the YAML
// did not pin a value. zstd at level 15 is the chosen default: it
// matches gzip's compression ratio while decompressing roughly 3× as
// fast, and it has been in mainline Linux since 4.18 — which means
// every kernel atomos can produce can mount it.
const DefaultCompression = CompZstd

// DefaultLevel is mksquashfs' zstd level when not overridden. Levels
// 1–22 are accepted; 15 is mksquashfs' own default and our chosen
// balance between image size, build wall-time, and runtime decompress
// cost.
const DefaultLevel = 15

// DefaultBlockSize is the squashfs block size in bytes. Bigger blocks
// compress better but cost more RAM at decompress time. 256 KiB is a
// good middle ground for our workload (lots of small text + a handful
// of large ELF binaries).
const DefaultBlockSize = 256 * 1024

// Options collects every knob mksquashfs exposes that we care about.
// Empty fields fall through to the package defaults above.
type Options struct {
	// Compression algorithm name. Must be one of CompZstd / CompXZ /
	// CompLZ4 / CompLZO / CompGzip. Empty means CompZstd.
	Compression string
	// Level is the compression level. Range depends on algorithm; for
	// zstd 1–22, for xz 1–9. Zero falls through to DefaultLevel.
	Level int
	// BlockSize controls the squashfs block size in bytes. Zero falls
	// through to DefaultBlockSize. Must be a power of two between 4096
	// and 1048576.
	BlockSize int
	// Excludes is the list of paths inside the source tree that should
	// be omitted from the image (e.g. /var/cache/apt/archives).
	Excludes []string
}

// normaliseOptions fills in the package-level defaults for any zero
// fields in opts. Exposed package-private so the unit tests can verify
// the defaulting logic without spawning mksquashfs.
func normaliseOptions(opts Options) Options {
	if opts.Compression == "" {
		opts.Compression = DefaultCompression
	}
	if opts.Level == 0 {
		opts.Level = DefaultLevel
	}
	if opts.BlockSize == 0 {
		opts.BlockSize = DefaultBlockSize
	}
	return opts
}

// Build runs mksquashfs against srcRoot and writes the resulting image
// to dst. The call happens inside a user namespace so files owned by
// sub-uids in the build user's /etc/subuid range are readable.
//
// `progress` is the writer for mksquashfs' own stdout/stderr — pass
// nil to discard, or a UI-bound forwarder for verbose output.
func Build(ctx context.Context, srcRoot, dst string, opts Options, progress io.Writer) error {
	opts = normaliseOptions(opts)
	if _, err := exec.LookPath("mksquashfs"); err != nil {
		return fmt.Errorf("squashfs: mksquashfs not on PATH (install squashfs-tools): %w", err)
	}

	// mksquashfs refuses if the destination already exists (it has a
	// `-noappend` flag but is otherwise stubborn). Remove first.
	if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("squashfs: remove old %s: %w", dst, err)
	}

	args := []string{
		"mksquashfs", srcRoot, dst,
		"-comp", opts.Compression,
		"-b", strconv.Itoa(opts.BlockSize),
		"-no-progress",
		"-noappend",
		// Keep file mtimes; reproducible builds care, so do users
		// expecting consistent layer hashes when nothing changed.
		"-mkfs-time", "0",
		"-all-time", "0",
	}
	if opts.Compression == CompZstd || opts.Compression == CompXZ {
		args = append(args, "-Xcompression-level", strconv.Itoa(opts.Level))
	}
	for _, ex := range opts.Excludes {
		args = append(args, "-e", strings.TrimPrefix(ex, "/"))
	}

	out := progress
	if out == nil {
		out = io.Discard
	}
	return executor.RunInUserNS(ctx, out, out, args)
}

// SizeBytes returns the size of dst on disk, useful for the progress
// UI's per-phase summary line.
func SizeBytes(dst string) (int64, error) {
	st, err := os.Stat(dst)
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}
