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
	"atomos/internal/progress"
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
// noCache forces every step to re-execute its module: existing cache
// entries are invalidated up-front so the new commit can replace them.
//
// On success, workdir contains the final rootfs and counters report the
// number of cache hits / misses.
func Run(ctx context.Context, plan []PlannedStep, store cache.LayerStore,
	bootstrapDir, workdir string, log *slog.Logger, ui progress.UI, noCache bool) (*RunCounters, error) {

	if ui == nil {
		ui = progress.Discard
	}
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
		stepStart := time.Now()
		ui.StepStart(step.StepID, step.ModuleID)

		if noCache {
			// Drop any existing layer at this key so the upcoming commit
			// produces a fresh one. Errors are non-fatal because the
			// commit will surface a clearer error if the cache is in a
			// state that prevents replacement.
			if err := store.Invalidate(step.Key); err != nil {
				stepLog.Warn("invalidate failed", "err", err)
			}
		} else if has, err := store.Has(step.Key); err != nil {
			ui.StepError(step.StepID, step.ModuleID, time.Since(stepStart), err)
			return counters, err
		} else if has {
			counters.Hits++
			counters.Restored++
			if err := store.Restore(step.Key, workdir); err != nil {
				ui.StepError(step.StepID, step.ModuleID, time.Since(stepStart), err)
				return counters, fmt.Errorf("engine: restore %s: %w", step.StepID, err)
			}
			ui.StepHit(step.StepID, step.ModuleID, time.Since(stepStart))
			continue
		}

		counters.Misses++

		exe := executor.New(workdir, stepLog)
		exe.SetIO(progress.NewLineForwarder(ui, step.StepID, slog.LevelInfo),
			progress.NewLineForwarder(ui, step.StepID, slog.LevelWarn))
		modCtx := &stepContext{
			ctx: ctx,
			log: stepLog,
			rfs: modulekit.NewRootfs(workdir),
			exe: exe,
		}
		if err := step.Module.Run(modCtx, step.Config); err != nil {
			ui.StepError(step.StepID, step.ModuleID, time.Since(stepStart), err)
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
			ui.StepError(step.StepID, step.ModuleID, time.Since(stepStart), err)
			return counters, fmt.Errorf("engine: commit %s: %w", step.StepID, err)
		}
		ui.StepDone(step.StepID, step.ModuleID, time.Since(stepStart))
	}
	return counters, nil
}

// postStepCleanup runs inside the same namespace as the module (via the
// Executor) and tidies up apt's transient state without disturbing the
// ownership of files that daemons rely on (e.g. /var/log/apache2 owned
// by www-data, /var/spool/mail owned by mail).
//
// We:
//
//  1. run `apt-get clean` to remove downloaded .debs from
//     /var/cache/apt/archives,
//  2. delete /var/cache/apt/archives/partial and /var/log/apt — both
//     created by apt with `_apt` ownership; the host user cannot read
//     them when packing the initramfs, so we drop them rather than
//     touching the rest of the rootfs,
//  3. normalise ownership of the apt directories themselves to root so
//     a subsequent apt operation does not encounter mismatched perms.
//
// /var/lib/apt/lists is intentionally NOT removed: subsequent steps still
// need a populated index to call apt-get install. The output stage strips
// it again right before packing the initramfs.
//
// We deliberately do NOT chown -R the entire rootfs to root: that would
// erase the package-defined ownership of daemon directories like
// /var/log/apache2 (www-data:adm) or /var/spool/mail (mail:mail), which
// then fail to start at runtime. Files left with sub-uid ownership after
// this step are read by the initramfs builder via a user namespace where
// our /etc/subuid range is mapped, so no host-side chown is required.
func postStepCleanup(ctx modulekit.Context) error {
	// Skip if apt is not in the rootfs (very early bootstrap, very unusual).
	if _, err := ctx.Rootfs().Stat("usr/bin/apt-get"); err != nil {
		return nil
	}
	cleanEnv := modulekit.RunOptions{
		Env: map[string]string{
			"DEBIAN_FRONTEND": "noninteractive",
			"PATH":            "/usr/sbin:/usr/bin:/sbin:/bin",
		},
	}
	_ = ctx.Exec().Run([]string{"apt-get", "clean"}, cleanEnv)
	_ = ctx.Exec().Run([]string{"rm", "-rf",
		"/var/cache/apt/archives/partial",
		"/var/lib/apt/lists/partial",
		"/var/log/apt",
	}, cleanEnv)
	// Restrict chown to /var/cache/apt — /var/log/apt is sometimes
	// missing (apt has not used it yet) and we do not want the missing-
	// directory warning in normal output. The remaining apt directory
	// is the only one that may have been created with non-root
	// ownership during the step's apt invocation.
	if _, err := ctx.Rootfs().Stat("var/cache/apt"); err == nil {
		_ = ctx.Exec().Run([]string{"chown", "-R", "0:0", "/var/cache/apt"}, cleanEnv)
	}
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
