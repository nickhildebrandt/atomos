package engine

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"atomos/internal/cache"
	"atomos/internal/executor"
	"atomos/internal/logr"
	"atomos/internal/modulekit"
)

// RunCounters records what the runner actually did. Tests assert on these
// to verify cache hits.
type RunCounters struct {
	Hits     int
	Misses   int
	Restored int
}

// stepContext is the modulekit.Context the runner hands to each module.
type stepContext struct {
	ctx context.Context
	log *slog.Logger
	rfs modulekit.Rootfs
	exe modulekit.Executor
}

func (c *stepContext) Ctx() context.Context     { return c.ctx }
func (c *stepContext) Log() *slog.Logger         { return c.log }
func (c *stepContext) Rootfs() modulekit.Rootfs  { return c.rfs }
func (c *stepContext) Exec() modulekit.Executor  { return c.exe }
func (c *stepContext) Vars() map[string]string   { return nil }

// Run walks the plan, restoring cached layers when possible and executing
// modules when not. After each step the resulting rootfs is committed to
// the cache and the parent pointer for the next step is updated.
//
// On success, workdir contains the final rootfs and counters report the
// number of cache hits / misses.
func Run(ctx context.Context, plan []PlannedStep, store cache.LayerStore,
	bootstrapDir, workdir string, log *slog.Logger) (*RunCounters, error) {

	counters := &RunCounters{}

	// Restore the OCI base into workdir to start.
	if err := os.MkdirAll(workdir, 0o755); err != nil {
		return counters, err
	}
	if err := copyOrLink(bootstrapDir, workdir); err != nil {
		return counters, fmt.Errorf("engine: seed workdir from bootstrap: %w", err)
	}

	// Walk the plan.
	for _, step := range plan {
		stepLog := logr.WithStep(log, step.StepID)

		if has, err := store.Has(step.Key); err != nil {
			return counters, err
		} else if has {
			stepLog.Info("cache hit", "module", step.ModuleID, "key", step.Key.String())
			counters.Hits++
			counters.Restored++
			if err := store.Restore(step.Key, workdir); err != nil {
				return counters, fmt.Errorf("engine: restore %s: %w", step.StepID, err)
			}
			continue
		}

		counters.Misses++
		stepLog.Info("cache miss; running module", "module", step.ModuleID, "key", step.Key.String())

		exe := executor.New(workdir, stepLog)
		modCtx := &stepContext{
			ctx: ctx,
			log: stepLog,
			rfs: modulekit.NewRootfs(workdir),
			exe: exe,
		}
		if err := step.Module.Run(modCtx, step.Config); err != nil {
			// Preserve scratch by leaving workdir intact for inspection.
			return counters, fmt.Errorf("engine: step %s failed: %w", step.StepID, err)
		}

		// Post-step cleanup: drop apt's caches and lists, normalise
		// ownership inside the chroot. Without this we accumulate hundreds
		// of MB of downloaded .debs in every layer, and dpkg leaves files
		// owned by uids that the host user cannot subsequently read while
		// packing the initramfs.
		if err := postStepCleanup(modCtx); err != nil {
			stepLog.Warn("post-step cleanup failed", "err", err)
		}

		meta := cache.LayerMeta{
			Parent:    step.Parent,
			StepID:    step.StepID,
			ModuleID:  step.ModuleID,
			CreatedAt: time.Now(),
		}
		if err := store.Commit(step.Parent, step.Key, workdir, meta); err != nil {
			return counters, fmt.Errorf("engine: commit %s: %w", step.StepID, err)
		}
	}
	return counters, nil
}

// postStepCleanup runs inside the same namespace as the module (via the
// Executor) and: (a) cleans apt caches and partial state, (b) chowns
// everything in the rootfs back to root so the host user can later walk
// the tree without permission errors. Both passes are idempotent.
func postStepCleanup(ctx modulekit.Context) error {
	// Skip if apt is not in the rootfs (very early bootstrap, very unusual).
	if _, err := ctx.Rootfs().Stat("usr/bin/apt-get"); err != nil {
		return nil
	}
	// 1. apt clean (removes /var/cache/apt/archives contents but keeps the
	// directory). Errors are non-fatal so the log entry is enough.
	_ = ctx.Exec().Run([]string{"apt-get", "clean"}, modulekit.RunOptions{
		Env: map[string]string{"DEBIAN_FRONTEND": "noninteractive", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
	})
	// 2. wipe partial / lists / log dirs owned by _apt that the host user
	// cannot remove from outside the namespace.
	_ = ctx.Exec().Run([]string{"rm", "-rf",
		"/var/cache/apt/archives/partial",
		"/var/lib/apt/lists",
		"/var/log/apt",
	}, modulekit.RunOptions{Env: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}})
	// 3. chown everything to root so non-root subuids do not survive into
	// the layer; this is what makes the host-side tarball/initramfs walk
	// trustworthy. We use `find … -xdev` so we never cross into /proc,
	// /sys, or /dev — those are bind-mounted in from the host and are not
	// chown-able from our user namespace.
	_ = ctx.Exec().Run([]string{
		"find", "/", "-xdev", "-exec", "chown", "0:0", "--", "{}", "+",
	}, modulekit.RunOptions{
		Env: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
	})
	return nil
}

// copyOrLink populates dst from src. On btrfs hosts a snapshot would be
// faster, but at this point in the build the cache backend already has the
// OCI base as a fully separate copy on its own subvolume; this seeding
// path is only used when we are building from a fresh extract. We use a
// simple recursive copy because correctness beats speed for layer 0.
func copyOrLink(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			info, err := d.Info()
			if err != nil {
				return err
			}
			return os.MkdirAll(target, info.Mode().Perm())
		case d.Type()&os.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			_ = os.Remove(target)
			return os.Symlink(link, target)
		default:
			info, err := d.Info()
			if err != nil {
				return err
			}
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			return copyFileMode(p, target, info.Mode().Perm())
		}
	})
}

func copyFileMode(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = copyAll(out, in)
	return err
}

func copyAll(dst interface{ Write([]byte) (int, error) }, src interface{ Read([]byte) (int, error) }) (int, error) {
	buf := make([]byte, 32*1024)
	total := 0
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total + n, werr
			}
			total += n
		}
		if err != nil {
			if err.Error() == "EOF" {
				return total, nil
			}
			return total, err
		}
	}
}
