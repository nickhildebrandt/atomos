package engine

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"atomos/internal/bootstrap"
	"atomos/internal/cache"
	_ "atomos/internal/cache/all"
	"atomos/internal/config"
	"atomos/internal/manifest"
	"atomos/internal/modulekit"
	"atomos/internal/progress"
)

// Opts collects the build's command-line knobs.
type Opts struct {
	ConfigPath    string
	Refresh       bool   // re-resolve OCI tag instead of consulting lockfile
	NoCache       bool   // ignore cache hits and re-execute every step
	AtomosVersion string
	CacheDir      string // overrides cfg.Cache.Dir if non-empty
	Log           *slog.Logger
	UI            progress.UI // optional; defaults to progress.Discard
}

// BuildAll is the top-level entry point used by `atomos build`. It runs
// the full pipeline and writes the artifact + manifest. Returns the
// produced manifest and a counters summary.
func BuildAll(ctx context.Context, opts Opts) (*manifest.BuildManifest, *RunCounters, error) {
	start := time.Now()
	if opts.UI == nil {
		opts.UI = progress.Discard
	}
	if opts.Log == nil {
		// No logger supplied: route records through the UI so callers
		// that pass a UI but forget the logger still see structured
		// records. If neither is set, both fall back to discard.
		opts.Log = slog.New(progress.NewLogHandler(opts.UI, slog.LevelInfo))
	}

	cfg, err := config.LoadFile(opts.ConfigPath)
	if err != nil {
		return nil, nil, err
	}
	if err := cfg.Validate(modulekit.RegisteredSet()); err != nil {
		return nil, nil, err
	}

	// Resolve OCI image (consult lockfile unless --refresh).
	lockPath := lockfilePath(opts.ConfigPath)
	pinned, err := resolvePinned(ctx, cfg, lockPath, opts.Refresh, opts.Log)
	if err != nil {
		return nil, nil, err
	}

	// Open cache.
	cacheDir := opts.CacheDir
	if cacheDir == "" {
		cacheDir = cfg.Cache.Dir
	}
	cacheDir = expandTilde(cacheDir)
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, nil, err
	}
	store, err := cache.Open(cacheDir, cfg.Cache.Backend)
	if err != nil {
		return nil, nil, err
	}

	opts.UI.Header(cfg.Name, pinned, store.Backend(), progress.HeaderBuild)
	opts.UI.Defaults(cfg.AppliedDefaults())

	// Bootstrap layer 0.
	bootRoot := filepath.Join(cacheDir, "bootstrap")
	if err := os.MkdirAll(bootRoot, 0o755); err != nil {
		return nil, nil, err
	}
	bootDir := filepath.Join(bootRoot, strings.ReplaceAll(pinned, ":", "_"))
	if _, err := os.Stat(bootDir); err != nil {
		opts.UI.Info("Pulling bootstrap image", "image", pinned)
		tmp, err := os.MkdirTemp(bootRoot, "tmp-*")
		if err != nil {
			return nil, nil, err
		}
		if err := bootstrap.Fetch(ctx, bootstrap.Resolved{Image: imageBaseFromPinned(pinned), Digest: digestFromPinned(pinned)}, tmp); err != nil {
			return nil, nil, fmt.Errorf("engine: bootstrap fetch: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(bootDir), 0o755); err != nil {
			return nil, nil, err
		}
		if err := os.Rename(tmp, bootDir); err != nil {
			return nil, nil, err
		}
	}

	// Plan.
	plan, err := Plan(opts.AtomosVersion, pinned, cfg)
	if err != nil {
		return nil, nil, err
	}

	// Run.
	workParent := filepath.Join(cacheDir, "scratch")
	if err := os.MkdirAll(workParent, 0o755); err != nil {
		return nil, nil, err
	}
	workdir, err := store.NewWorkdir(workParent)
	if err != nil {
		return nil, nil, err
	}
	counters, runErr := Run(ctx, plan, store, bootDir, workdir, opts.Log, opts.UI, opts.NoCache)
	if runErr != nil {
		return nil, counters, runErr
	}

	// Output stage.
	out, err := BuildOutputs(ctx, workdir, cfg, opts.UI)
	if err != nil {
		return nil, counters, err
	}
	opts.UI.Outputs(out.UKIPath, out.UKIDigest)

	// Build manifest.
	mfst := &manifest.BuildManifest{
		Schema:        manifest.SchemaVersion,
		Name:          cfg.Name,
		AtomosVersion: opts.AtomosVersion,
		Bootstrap:     manifest.BootstrapRecord{Image: pinned},
		Steps:         make([]manifest.StepRecord, 0, len(plan)),
		Outputs: manifest.OutputsRecord{
			Initramfs: manifest.ArtifactRecord{Path: filepath.Base(out.InitramfsPath), Digest: out.InitramfsDigest},
			UKI:       manifest.ArtifactRecord{Path: filepath.Base(out.UKIPath), Digest: out.UKIDigest},
		},
		BuiltAt: time.Now(),
	}
	for _, p := range plan {
		mfst.Steps = append(mfst.Steps, manifest.StepRecord{
			ID: p.StepID, Module: p.ModuleID, Key: p.Key.String(),
		})
	}
	mfPath := filepath.Join(cfg.Output.Dir, "build.manifest.json")
	mf, err := os.Create(mfPath)
	if err != nil {
		return nil, counters, err
	}
	if err := mfst.Save(mf); err != nil {
		_ = mf.Close()
		return nil, counters, err
	}
	if err := mf.Close(); err != nil {
		return nil, counters, err
	}

	// Lockfile.
	lf := &config.Lockfile{
		Schema: config.LockfileSchemaVersion,
		Bootstrap: config.ResolvedBootstrap{
			ResolvedImage: pinned,
			ResolvedAt:    time.Now(),
		},
		Atomos: config.ResolvedAtomosBuild{Version: opts.AtomosVersion},
	}
	if err := lf.Save(lockPath); err != nil {
		opts.Log.Warn("could not write lockfile", "err", err)
	}

	// Best-effort cleanup of the working directory; layers are in the
	// cache, the EFI is in artifacts, scratch is no longer needed.
	_ = store.RemoveWorkdir(workdir)

	opts.UI.Summary(time.Since(start), counters.Hits, counters.Misses)
	return mfst, counters, nil
}

func lockfilePath(configPath string) string {
	dir := filepath.Dir(configPath)
	return filepath.Join(dir, "atomos.lock")
}

func resolvePinned(ctx context.Context, cfg *config.Config, lockPath string, refresh bool, log *slog.Logger) (string, error) {
	if !refresh {
		lf, err := config.LoadLockfile(lockPath)
		if err == nil && lf != nil && lf.Bootstrap.ResolvedImage != "" {
			log.Debug("using pinned image from lockfile", "image", lf.Bootstrap.ResolvedImage)
			return lf.Bootstrap.ResolvedImage, nil
		}
	}
	r, err := bootstrap.Resolve(ctx, cfg.Bootstrap)
	if err != nil {
		return "", err
	}
	return r.PinnedReference(), nil
}

func imageBaseFromPinned(pinned string) string {
	if i := strings.Index(pinned, "@"); i >= 0 {
		return pinned[:i]
	}
	return pinned
}

func digestFromPinned(pinned string) string {
	if i := strings.Index(pinned, "@"); i >= 0 {
		return pinned[i+1:]
	}
	return ""
}

// PlanForTest re-derives the build plan for a config that has already
// been built (i.e. atomos.lock exists). The test runner uses this to
// walk the same modules that produced the live image and ask each one
// for its TestProducer.Tests output. PlanForTest does not hit the
// network: it reads the lockfile-pinned image rather than re-resolving
// the YAML's `bootstrap.image` tag.
func PlanForTest(configPath, atomosVersion string) ([]PlannedStep, *config.Config, error) {
	cfg, err := config.LoadFile(configPath)
	if err != nil {
		return nil, nil, err
	}
	if err := cfg.Validate(modulekit.RegisteredSet()); err != nil {
		return nil, nil, err
	}
	lockPath := lockfilePath(configPath)
	lf, err := config.LoadLockfile(lockPath)
	if err != nil {
		return nil, nil, fmt.Errorf("plan-for-test: load lockfile: %w", err)
	}
	if lf == nil || lf.Bootstrap.ResolvedImage == "" {
		return nil, nil, fmt.Errorf("plan-for-test: no lockfile at %s — run a build first", lockPath)
	}
	plan, err := Plan(atomosVersion, lf.Bootstrap.ResolvedImage, cfg)
	if err != nil {
		return nil, nil, err
	}
	return plan, cfg, nil
}

func expandTilde(p string) string {
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}
