# atomos Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the atomos v1 foundation — a single Go binary that turns a YAML config into a bootable EFI Unified Kernel Image, with full unit tests, integration tests, and a QEMU boot smoke test.

**Architecture:** Pure-Go pipeline. Pulls Debian rootfs from OCI, runs ordered modules inside a rootless user-namespace chroot, packs cpio.zst initramfs, assembles UKI by appending PE sections to systemd's `linuxx64.efi.stub`. Content-addressed layer cache (tar default, btrfs auto-detected).

**Tech Stack:** Go 1.24, `go-containerregistry`, `cobra`, `sigs.k8s.io/yaml`, `slog`, `cavaliergopher/cpio`, `klauspost/compress/zstd`, `containerd/btrfs/v2`, `diskfs/go-diskfs`, stdlib `debug/pe`, `golang.org/x/sys/unix`.

**Commit policy:** After each meaningful step, run `git commit -m "<short English message>"` with no Co-Authored-By or AI-attribution trailers.

---

## Phase 0 — Project skeleton & tooling

### Task 0.1: Add Go module dependencies

**Files:**
- Modify: `go.mod`
- Create: `tools/tools.go` (build-tag-gated tools imports)

- [ ] **Step 1:** Add deps via `go get`:
```
go get github.com/spf13/cobra@latest
go get sigs.k8s.io/yaml@latest
go get github.com/google/go-containerregistry@latest
go get github.com/cavaliergopher/cpio@latest
go get github.com/klauspost/compress@latest
go get github.com/containerd/btrfs/v2@latest
go get github.com/diskfs/go-diskfs@latest
go get golang.org/x/sys@latest
go get github.com/stretchr/testify@latest
go mod tidy
```

- [ ] **Step 2:** Commit: `git commit -am "Add core dependencies"`

### Task 0.2: Makefile

**Files:** Create `Makefile`

- [ ] **Step 1:** Write Makefile with targets `build`, `test`, `test-all`, `lint`, `example`, `clean`. Ensure `test` runs short tests; `test-all` runs everything; `lint` runs `go vet` and `golangci-lint run`.
- [ ] **Step 2:** Run `make build` (will fail until cmd/atomos exists — ok at this stage).
- [ ] **Step 3:** Commit: `git commit -am "Add Makefile"`

### Task 0.3: golangci configuration

**Files:** Create `.golangci.yml`

- [ ] **Step 1:** Configure linters (errcheck, govet, ineffassign, staticcheck, unused, gofmt, goimports, gosec). Set timeout 5m.
- [ ] **Step 2:** Commit: `git commit -am "Configure golangci-lint"`

### Task 0.4: Logging package

**Files:** Create `internal/logr/logr.go`, `internal/logr/logr_test.go`

- [ ] **Step 1 — failing test:** `TestNewProducesScopedLogger` checks that `New(level)` returns a `*slog.Logger`, that level filtering works, and that `WithStep(logger, stepID)` adds a `step` attribute.
- [ ] **Step 2:** Run test, expect FAIL.
- [ ] **Step 3 — implement:** `New(level slog.Level) *slog.Logger` returns a `slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))`. `WithStep(*slog.Logger, string) *slog.Logger` returns `l.With("step", id)`.
- [ ] **Step 4:** Run test, expect PASS.
- [ ] **Step 5:** Commit: `git commit -am "Add logr package"`

### Task 0.5: CLI scaffold

**Files:** Create `cmd/atomos/main.go`, `cmd/atomos/version.go`, `cmd/atomos/root.go`

- [ ] **Step 1:** Wire cobra root command `atomos` with global flags (`--log-level`, `--cache-dir`, `--no-color`).
- [ ] **Step 2:** Add `version` subcommand printing `atomos <version> go<goversion>`.
- [ ] **Step 3:** Run `go build ./cmd/atomos && ./atomos version` — expect output.
- [ ] **Step 4:** Commit: `git commit -am "Scaffold CLI with version command"`

---

## Phase 1 — Manifest, lockfile, config

### Task 1.1: Manifest types

**Files:** Create `internal/manifest/manifest.go`, `internal/manifest/manifest_test.go`

- [ ] **Step 1 — failing test:** `TestManifestRoundTrip` writes a `BuildManifest` to JSON, reads it back, asserts deep-equal.
- [ ] **Step 2:** Implement `BuildManifest`, `StepRecord`, `OutputRecord`, `BootstrapRecord` types per spec §9.3. Use `time.Time` for timestamps, JSON tags.
- [ ] **Step 3:** Add `Save(w io.Writer)` and `Load(r io.Reader)` methods, both pretty-printed JSON.
- [ ] **Step 4:** Run test, expect PASS.
- [ ] **Step 5:** Commit: `git commit -am "Add build manifest types"`

### Task 1.2: Config types and YAML parsing

**Files:** Create `internal/config/config.go`, `internal/config/config_test.go`

- [ ] **Step 1 — failing test:** `TestLoadMinimal` loads the minimal YAML from spec §10.1 (as a string fixture) into `Config`, asserts fields.
- [ ] **Step 2:** Define `Config`, `Bootstrap`, `Cache`, `Output`, `Initramfs`, `UKI`, `Step` structs with `yaml:` and `json:` tags. `Step.With` is `json.RawMessage` (so module-typed unmarshal happens later).
- [ ] **Step 3:** `Load(r io.Reader) (*Config, error)` uses `sigs.k8s.io/yaml.Unmarshal` (which converts YAML to JSON under the hood; matches our `json:` tags).
- [ ] **Step 4:** Run test, expect PASS.
- [ ] **Step 5:** Commit: `git commit -am "Add config types and YAML loader"`

### Task 1.3: Config validation

**Files:** Create `internal/config/validate.go`, `internal/config/validate_test.go`, `internal/config/errors.go`

- [ ] **Step 1 — failing tests:** `TestValidate_SchemaVersion`, `TestValidate_StepIDFormat`, `TestValidate_DuplicateStepID`, `TestValidate_BootstrapSource`, `TestValidate_CacheBackend`, `TestValidate_NameRequired`.
- [ ] **Step 2:** Implement `(c *Config) Validate(registered map[string]bool) error`. Required: `schema==1`, `name` non-empty, `bootstrap.source=="oci"`, `bootstrap.image` non-empty, `bootstrap.arch in {"amd64",""}` (default amd64), `cache.backend in {"","auto","tar","btrfs"}`, every `step.id` matches `^[a-z][a-z0-9-]*$` and is unique, every `step.module in registered`.
- [ ] **Step 3:** Define `MissingRequiredModulesError` (with `Error()` per spec §7.1) — but in this task only the type, the check itself is the next task.
- [ ] **Step 4:** Run tests, expect PASS.
- [ ] **Step 5:** Commit: `git commit -am "Add config validation"`

### Task 1.4: Required-modules enforcement

**Files:** Modify `internal/config/validate.go`, `internal/config/validate_test.go`

- [ ] **Step 1 — failing tests:** Six tests from spec §7.1: `TestRequiredModules_AllMissing`, `_OneMissing_Kernel`, `_OneMissing_Hostname`, `_BothPresent`, `_DuplicateAllowed`, `_RunsBeforeOtherChecks`.
- [ ] **Step 2:** Add `requiredModules = []string{"kernel-install", "hostname"}` and `(c *Config) checkRequiredModules() error` per spec.
- [ ] **Step 3:** Wire `checkRequiredModules` into `Validate` *before* per-step module-typed validation, but after schema/name checks so users see the missing-module error even with a bad schema.
- [ ] **Step 4:** Run tests, expect PASS.
- [ ] **Step 5:** Commit: `git commit -am "Enforce required modules in validation"`

### Task 1.5: Lockfile

**Files:** Create `internal/config/lockfile.go`, `internal/config/lockfile_test.go`

- [ ] **Step 1 — failing test:** `TestLockfileRoundTrip` writes and reads `Lockfile{Schema:1, Bootstrap: ResolvedBootstrap{ResolvedImage: "...", ResolvedAt: time.Time}}`.
- [ ] **Step 2:** Define `Lockfile` struct, `LoadLockfile(path) (*Lockfile, error)` (returns nil-no-error if file missing), `(l *Lockfile) Save(path)`.
- [ ] **Step 3:** Run test, expect PASS.
- [ ] **Step 4:** Commit: `git commit -am "Add lockfile read/write"`

---

## Phase 2 — OCI bootstrap

### Task 2.1: OCI client wrapper

**Files:** Create `internal/oci/oci.go`, `internal/oci/oci_test.go`

- [ ] **Step 1 — failing test:** `TestResolveAgainstHTTPTest` spins up `httptest.NewServer` mocking the registry v2 manifest endpoints, calls `Resolve("debian:stable")`, asserts digest comes back.
- [ ] **Step 2:** `Resolve(ctx, ref string) (Resolved, error)` uses `crane.Digest(ref)` from go-containerregistry. `Resolved{Image string; Digest v1.Hash}`.
- [ ] **Step 3:** `Pull(ctx, ref string, dst string) error` uses `crane.Pull` then `crane.Export` to write a single tarball, then we extract it using `archive/tar` into `dst`.
- [ ] **Step 4:** Run tests, expect PASS.
- [ ] **Step 5:** Commit: `git commit -am "Add OCI client wrapper"`

### Task 2.2: Bootstrap functions

**Files:** Create `internal/bootstrap/bootstrap.go`, `internal/bootstrap/bootstrap_test.go`

- [ ] **Step 1 — failing test:** `TestFetchExtractsExpectedFiles` puts a tiny tar fixture into a fake registry, calls `Fetch`, asserts files appear under `dst`.
- [ ] **Step 2:** `Resolve(ctx, src config.Bootstrap) (Resolved, error)` and `Fetch(ctx, r Resolved, dst string) error` thinly delegate to `internal/oci`.
- [ ] **Step 3:** Run tests, expect PASS.
- [ ] **Step 4:** Commit: `git commit -am "Add bootstrap functions"`

### Task 2.3: Network-gated integration test

**Files:** Create `test/integration/bootstrap_test.go`

- [ ] **Step 1:** Test pulls `debian:stable` into a tmp dir; asserts presence of `/etc/os-release` mentioning Debian. Skipped under `-test.short` and if no internet.
- [ ] **Step 2:** `go test -tags integration ./test/integration -run TestBootstrap` (allow up to 5 min on first run).
- [ ] **Step 3:** Commit: `git commit -am "Add bootstrap integration test"`

---

## Phase 3 — Cache

### Task 3.1: Cache types

**Files:** Create `internal/cache/cache.go`, `internal/cache/cache_test.go`

- [ ] **Step 1 — failing test:** `TestDigestStringFormat` asserts `Digest.String()` returns `sha256:<hex>`. `TestDigestNew` from bytes.
- [ ] **Step 2:** Define `Digest [32]byte`, `String()`, `New(b []byte) Digest`, `Parse(s string) (Digest, error)`. Also `LayerStore` interface (Has/Restore/Commit/GarbageCollect) and `LayerManifest` struct (`{Parent Digest; Step string; Module string; CreatedAt time.Time}`).
- [ ] **Step 3:** Run tests, expect PASS.
- [ ] **Step 4:** Commit: `git commit -am "Define cache types and LayerStore interface"`

### Task 3.2: Tar store basics

**Files:** Create `internal/cache/tarstore/tarstore.go`, `internal/cache/tarstore/tarstore_test.go`

- [ ] **Step 1 — failing test:** `TestNew_CreatesDirs` verifies that `New(dir)` creates `<dir>/blobs/sha256/`. `TestHas_FalseForUnknown`, `TestHas_TrueAfterCommit`.
- [ ] **Step 2:** Implement `Store{root string}` and `New(root string) (*Store, error)`. `Has(d cache.Digest) (bool, error)` checks blob existence.
- [ ] **Step 3:** Run tests, expect PASS.
- [ ] **Step 4:** Commit: `git commit -am "Add tar store skeleton"`

### Task 3.3: Tar store diff and commit

**Files:** Modify `internal/cache/tarstore/tarstore.go`, add `internal/cache/tarstore/diff.go`, `internal/cache/tarstore/diff_test.go`

- [ ] **Step 1 — failing test:** `TestDiff_AdditionsChangesDeletions` builds two trees on disk (parent and child), runs `diffTrees(parentDir, childDir)`, asserts a tar stream containing additions, modifications (different mtime/content), and `.wh.<name>` whiteouts for deletions.
- [ ] **Step 2:** Implement `diffTrees(parent, child string) (io.ReadCloser, error)`. Walk both trees in lockstep using sorted relative paths; for each path: present in both & content differs → emit current; present only in child → emit; present only in parent → emit `.wh.<basename>` to child's parent dir.
- [ ] **Step 3:** Implement `Commit(parent, key cache.Digest, workdir string) error`: open `<root>/blobs/sha256/<digest>.tar.zst`; tar+zstd-stream the diff; also write `<root>/manifests/<digest>.json` with `LayerManifest{Parent: parent, ...}`.
- [ ] **Step 4:** Run tests, expect PASS.
- [ ] **Step 5:** Commit: `git commit -am "Implement tar store diff and commit"`

### Task 3.4: Tar store restore

**Files:** Modify `internal/cache/tarstore/tarstore.go`, add `internal/cache/tarstore/restore.go`, `internal/cache/tarstore/restore_test.go`

- [ ] **Step 1 — failing test:** `TestRestore_ParentChain` builds layer 0 → layer 1 → layer 2, restores layer 2, asserts working dir reflects everything (whiteouts respected).
- [ ] **Step 2:** Implement `Restore(key, dst string) error`: walk the parent chain via manifests, oldest first; for each layer extract its tar.zst into `dst`, processing whiteouts (`.wh.<name>` → delete `<name>`).
- [ ] **Step 3:** Run tests, expect PASS.
- [ ] **Step 4:** Commit: `git commit -am "Implement tar store restore"`

### Task 3.5: Tar store garbage collection

**Files:** Modify `internal/cache/tarstore/tarstore.go`, add tests

- [ ] **Step 1 — failing test:** `TestGC_KeepsReachable_RemovesUnreferenced` creates 3 layers, calls `GarbageCollect(keepRefs={layer 2})`, asserts layer 0 + 1 stay (reachable as parents) and layer 3 (unreachable) is gone.
- [ ] **Step 2:** Implement `GarbageCollect(keepRefs []cache.Digest) error`: compute reachable set by walking parent chains from each keep ref; delete blobs+manifests not in reachable set.
- [ ] **Step 3:** Run tests, expect PASS.
- [ ] **Step 4:** Commit: `git commit -am "Implement tar store garbage collection"`

### Task 3.6: Btrfs store

**Files:** Create `internal/cache/btrfsstore/btrfsstore.go`, `internal/cache/btrfsstore/btrfsstore_test.go`

- [ ] **Step 1 — failing test (skippable):** `TestBtrfsStore_Roundtrip` skips with `t.Skip` if `New(tmpDir)` returns `ErrNotBtrfs`. Otherwise creates a layer, restores it, asserts the snapshot.
- [ ] **Step 2:** `New(root string) (*Store, error)` opens `containerd/btrfs/v2` driver; returns `ErrNotBtrfs` if root is not on btrfs.
- [ ] **Step 3:** `Has` checks subvolume existence; `Commit` runs `btrfs subvolume snapshot -r workdir <root>/subvols/<digest>`; `Restore` snapshots the cached subvol into dst.
- [ ] **Step 4:** Run tests, expect PASS or SKIP.
- [ ] **Step 5:** Commit: `git commit -am "Implement btrfs store"`

### Task 3.7: Cache backend selector

**Files:** Create `internal/cache/select.go`, `internal/cache/select_test.go`

- [ ] **Step 1 — failing test:** `TestOpen_AutoFallsBackToTar` (auto, tmpDir on tmpfs) returns a tar store. Test that explicit `tar` always works.
- [ ] **Step 2:** `Open(cfg config.Cache) (LayerStore, error)`: if `auto`, try btrfs (suppress `ErrNotBtrfs`), fall back to tar; if explicit, return that or error.
- [ ] **Step 3:** Run tests, expect PASS.
- [ ] **Step 4:** Commit: `git commit -am "Add cache backend selector"`

---

## Phase 4 — Modulekit

### Task 4.1: Module interface and registry

**Files:** Create `internal/modulekit/module.go`, `internal/modulekit/module_test.go`, `internal/modulekit/registry.go`, `internal/modulekit/registry_test.go`

- [ ] **Step 1 — failing test:** `TestRegistry_RegisterAndGet`, `TestRegistry_DuplicatePanics`, `TestRegistry_NewConfigForType`.
- [ ] **Step 2:** Define `Module`, `Config`, `AuxInputter`, `Context`, `Executor`, `Rootfs`, `RunOptions`, `InputDigest` per spec §7.2. Implement registry with `Register`, `Get`, `IDs`, thread-safe.
- [ ] **Step 3:** Run tests, expect PASS.
- [ ] **Step 4:** Commit: `git commit -am "Add module interface and registry"`

### Task 4.2: Path-traversal-safe Rootfs

**Files:** Create `internal/modulekit/rootfs.go`, `internal/modulekit/rootfs_test.go`

- [ ] **Step 1 — failing tests:** `TestRootfs_WriteAndRead`, `TestRootfs_RejectsTraversal` (`../escape`), `TestRootfs_RejectsAbsoluteSymlinkEscape`, `TestRootfs_MkdirAll`, `TestRootfs_Chmod`.
- [ ] **Step 2:** Implement `RootfsImpl{root *os.Root}` (Go 1.24 anti-traversal API). Methods: `WriteFile(path, data, perm)`, `ReadFile`, `MkdirAll`, `Symlink(oldname, newname)`, `Chmod`, `Stat`, `Remove`. All operations refuse paths containing `..` or rooted at `/`.
- [ ] **Step 3:** Run tests, expect PASS.
- [ ] **Step 4:** Commit: `git commit -am "Add path-safe Rootfs implementation"`

### Task 4.3: Modulekit helpers

**Files:** Create `internal/modulekit/helpers/files.go`, `helpers/apt.go`, `helpers/dpkg.go`, plus tests

- [ ] **Step 1 — failing tests:** `TestFiles_WriteIfChanged_NoOpOnUnchanged`, `TestApt_Install_BuildsCorrectArgv` (mock executor, assert argv), `TestDpkg_Reconfigure_BuildsCorrectArgv`.
- [ ] **Step 2:** Implement helpers using only the `Rootfs`/`Executor` interfaces, no direct os/exec. `Apt.Install(pkgs)` calls `apt-get update && apt-get install -y --no-install-recommends -- pkgs...`. `Apt.Update`. `Dpkg.Reconfigure(pkg)` calls `dpkg-reconfigure -f noninteractive pkg`. `Files.WriteIfChanged(rootfs, path, data, mode)` reads first, no-ops if equal.
- [ ] **Step 3:** Run tests, expect PASS.
- [ ] **Step 4:** Commit: `git commit -am "Add modulekit helpers (Files, Apt, Dpkg)"`

### Task 4.4: Mock context for module tests

**Files:** Create `internal/modulekit/mockctx/mockctx.go`

- [ ] **Step 1:** Provide `New(t *testing.T) (*MockContext, *MockExecutor, *MemRootfs)`. `MockExecutor` records every `Run`/`RunFakeroot` call into a slice; tests assert `len(mock.Calls) == n` and inspect argv. `MemRootfs` is in-memory, implements the same interface (using `fstest.MapFS` plus a write log).
- [ ] **Step 2:** Commit: `git commit -am "Add mock context for module tests"`

---

## Phase 5 — Executor (user-namespace runner)

### Task 5.1: Executor type and config

**Files:** Create `internal/executor/executor.go`, `internal/executor/executor_test.go`

- [ ] **Step 1 — failing test:** `TestNew_StoresOptions`. Trivial constructor test.
- [ ] **Step 2:** Define `Executor{rootfs string; log *slog.Logger}`, `New(rootfs string, log *slog.Logger) *Executor`. It implements `modulekit.Executor`.
- [ ] **Step 3:** Run, PASS.
- [ ] **Step 4:** Commit: `git commit -am "Add executor type"`

### Task 5.2: Namespace clone runner

**Files:** Create `internal/executor/run_linux.go`, `internal/executor/run_test.go`

- [ ] **Step 1 — failing integration test (gated by `if os.Getenv("ATOMOS_NS_TEST") != "" || canUserNS()`):** `TestRun_HelloFromChroot` builds a minimal rootfs containing just `/bin/sh` (statically linked busybox copied from a fixture if available, else the test skips), runs `["/bin/sh", "-c", "echo hello"]`, asserts stdout contains `hello`.
- [ ] **Step 2:** Implement `Run(argv, opts)`:
  1. `cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)`
  2. `cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: CLONE_NEWUSER|NEWNS|NEWPID|NEWUTS|NEWIPC, UidMappings: [{0, hostuid, 1}], GidMappings: [{0, hostgid, 1}], GidMappingsEnableSetgroups: false, Chroot: e.rootfs}`
  3. Stream stdout/stderr to slog.
  4. Return error with exit code on non-zero.
  - Also implement bind-mount setup: just before `Chroot` we need /proc /sys /dev. The cleanest approach is a tiny setup binary or use a helper goroutine. For v1 we'll use the **re-exec trick**: the executor re-execs itself with a sentinel env var; child runs `prepareNamespace()` then `syscall.Exec` of the user's argv.
- [ ] **Step 3:** Implement `prepareNamespace(rootfs string)`: re-mount root private; bind-mount rootfs onto itself; mkdirs for `/proc /sys /dev /dev/pts`; mount `proc`, `sysfs`, `tmpfs` (for /dev), bind-mount `/dev/pts`; copy `/etc/resolv.conf`; pivot_root or chroot.
- [ ] **Step 4:** Run integration test (skip if no userns).
- [ ] **Step 5:** Commit: `git commit -am "Implement user-namespace executor"`

### Task 5.3: Fakeroot wrapper

**Files:** Modify `internal/executor/run_linux.go`, add `internal/executor/fakeroot_test.go`

- [ ] **Step 1 — failing test:** `TestRunFakeroot_PrependsFakeroot` (mock-style: just check argv assembly).
- [ ] **Step 2:** `RunFakeroot(argv, opts)` calls `Run(append([]string{"fakeroot", "--"}, argv...), opts)`.
- [ ] **Step 3:** Run, PASS.
- [ ] **Step 4:** Commit: `git commit -am "Add RunFakeroot"`

---

## Phase 6 — Built-in modules

### Task 6.1: hostname module

**Files:** Create `internal/modules/hostname/hostname.go`, `internal/modules/hostname/hostname_test.go`

- [ ] **Step 1 — failing tests:** `TestHostname_Validate_Valid` and `_TooLong`, `_BadChars`, `_StartsWithHyphen`, `_Empty`. `TestHostname_Run_WritesEtcHostname`, `_AppendsToEtcHosts`.
- [ ] **Step 2:** `Module{}`, `Config{Hostname string}`. `Validate()` checks RFC 1123 regex. `Run` writes `/etc/hostname` (with trailing newline) and ensures `/etc/hosts` contains both `127.0.0.1 localhost` and `127.0.1.1 <hostname>`. Idempotent.
- [ ] **Step 3:** Run tests, PASS.
- [ ] **Step 4:** Commit: `git commit -am "Add hostname module"`

### Task 6.2: kernel-install module

**Files:** Create `internal/modules/kernelinstall/kernelinstall.go`, `internal/modules/kernelinstall/kernelinstall_test.go`

- [ ] **Step 1 — failing tests:** `TestKernelInstall_DefaultPackages_PresentInArgv`, `TestKernelInstall_AssertsKernelExists` (rootfs without `/boot/vmlinuz-*` → error), `TestKernelInstall_AssertsStubExists`, `TestKernelInstall_UsesFakeroot`.
- [ ] **Step 2:** `Config{Packages []string}`. Defaults if empty: `[linux-image-amd64, systemd, systemd-sysv, systemd-boot-efi, fakeroot]`. `Run` calls `helpers.Apt.InstallFakeroot(packages)`, then asserts presence of `/boot/vmlinuz-*` and `/usr/lib/systemd/boot/efi/linuxx64.efi.stub` via `Rootfs.Stat`.
- [ ] **Step 3:** Run, PASS.
- [ ] **Step 4:** Commit: `git commit -am "Add kernel-install module"`

### Task 6.3: apt-install module

**Files:** Create `internal/modules/aptinstall/aptinstall.go`, plus tests

- [ ] **Step 1 — failing tests:** `TestAptInstall_PassesPackages`, `TestAptInstall_NoRecommendsByDefault`, `TestAptInstall_RecommendsTrueOmitsFlag`.
- [ ] **Step 2:** `Config{Packages []string; Recommends bool}`. `Run` calls `Apt.Install` with no-recommends or with recommends per config.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add apt-install module"`

### Task 6.4: file-copy module with AuxInputs

**Files:** Create `internal/modules/filecopy/filecopy.go`, plus tests

- [ ] **Step 1 — failing tests:** `TestFileCopy_CopiesAndChmods`, `TestFileCopy_RejectsAbsoluteSymlinkInSrc`, `TestFileCopy_AuxInputs_HashesContent`.
- [ ] **Step 2:** `Config{Entries []Entry}`, `Entry{Src, Dst string; Mode uint32; Owner, Group string}`. `Run` reads each `Src` from host fs (NOT through the chroot) and writes to `Rootfs` at `Dst` with `Mode`. Implements `AuxInputs` returning sha256 of each `Src` file.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add file-copy module"`

### Task 6.5: btrfs-mount module

**Files:** Create `internal/modules/btrfsmount/btrfsmount.go`, plus tests

- [ ] **Step 1 — failing tests:** `TestBtrfsMount_AppendsLabelLine`, `TestBtrfsMount_AppendsSubvolBinds`, `TestBtrfsMount_MkdirsMountpoint`, `TestBtrfsMount_DefaultOptions`.
- [ ] **Step 2:** `Config{Label, Mountpoint string; MountOptions []string; Subvolumes []Subvol}`. Defaults `MountOptions = ["x-systemd.automount", "x-systemd.device-timeout=30s"]`. `Run` `MkdirAll(mountpoint)` and any subvol targets, appends fstab lines.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add btrfs-mount module"`

### Task 6.6: timezone module

**Files:** Create `internal/modules/timezone/timezone.go`, plus tests

- [ ] **Step 1 — failing tests:** `TestTimezone_Validate_RejectsAbsolutePath`, `TestTimezone_WritesEtcTimezone`, `TestTimezone_RecreatesLocaltimeSymlink`, `TestTimezone_RunsDpkgReconfigure`.
- [ ] **Step 2:** `Config{Timezone string}`. `Run` ensures `tzdata` installed (via `Apt.EnsureInstalled`); writes `/etc/timezone`; replaces `/etc/localtime` symlink → `/usr/share/zoneinfo/<tz>`; `Dpkg.Reconfigure("tzdata")`.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add timezone module"`

### Task 6.7: keyboard module

**Files:** Create `internal/modules/keyboard/keyboard.go`, plus tests

- [ ] **Step 1 — failing tests:** `TestKeyboard_WritesDefaultKeyboard`, `TestKeyboard_OptionalFields`.
- [ ] **Step 2:** `Config{Layout, Variant, Model string; Options []string}`. Defaults `Model="pc105"`. `Run` writes `/etc/default/keyboard` with `XKBLAYOUT=...` etc.; `Apt.EnsureInstalled("keyboard-configuration", "console-setup", "xkb-data")`; `Dpkg.Reconfigure("keyboard-configuration")`.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add keyboard module"`

### Task 6.8: locale module

**Files:** Create `internal/modules/locale/locale.go`, plus tests

- [ ] **Step 1 — failing tests:** `TestLocale_WritesLocaleGen`, `TestLocale_WritesEtcDefaultLocale`, `TestLocale_RunsLocaleGen`.
- [ ] **Step 2:** `Config{Generate []string; Default string}`. `Run` ensures `locales` installed; writes `/etc/locale.gen` (uncommented entries); writes `/etc/default/locale`; runs `locale-gen` inside chroot.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add locale module"`

### Task 6.9: modules/all bundle

**Files:** Create `internal/modules/all/all.go`

- [ ] **Step 1:** `package all` blank-imports each module package so `init()` registration runs.
- [ ] **Step 2:** Modify `cmd/atomos/main.go` to blank-import `internal/modules/all`.
- [ ] **Step 3:** Run `go build ./...` — must succeed.
- [ ] **Step 4:** Commit: `git commit -am "Wire module registration"`

---

## Phase 7 — Initramfs builder

### Task 7.1: cpio writer

**Files:** Create `internal/initramfs/cpio.go`, `internal/initramfs/cpio_test.go`

- [ ] **Step 1 — failing test:** `TestCpio_RoundTrip` builds a tiny tree (one file, one symlink, one dir), writes to a buffer with our writer, reads back via `cavaliergopher/cpio` reader, asserts everything matches including modes and link targets.
- [ ] **Step 2:** `WriteCPIO(rootfs string, w io.Writer) error` walks `rootfs` with `filepath.WalkDir`, emitting newc cpio records.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add cpio writer"`

### Task 7.2: init discovery and symlink

**Files:** Create `internal/initramfs/init.go`, plus tests

- [ ] **Step 1 — failing tests:** `TestEnsureInit_PrefersSbinInit`, `TestEnsureInit_FallsBackToSystemd`, `TestEnsureInit_ErrorIfNeither`, `TestEnsureInit_Idempotent`.
- [ ] **Step 2:** `EnsureInitSymlink(rootfs string) error` checks for `/sbin/init`, `/lib/systemd/systemd`, errors if neither; writes a relative symlink at `<rootfs>/init`. Does nothing if symlink already correct.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add init symlink discovery"`

### Task 7.3: zstd compression and full pipeline

**Files:** Create `internal/initramfs/build.go`, plus tests

- [ ] **Step 1 — failing test:** `TestBuild_E2E` builds a tiny rootfs, calls `Build(rootfs, dst, level)`, asserts `dst` exists, decompresses with zstd, parses as cpio, has `init` entry pointing to systemd.
- [ ] **Step 2:** `Build(rootfs, dst string, level int) error` chains `EnsureInitSymlink → WriteCPIO → klauspost/compress/zstd Encoder`.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add initramfs builder"`

---

## Phase 8 — UKI builder

### Task 8.1: PE reader for stub

**Files:** Create `internal/uki/pe.go`, `internal/uki/pe_test.go`, fixture: `internal/uki/testdata/tiny-stub.efi` (a minimal valid PE32+ binary built once and committed)

- [ ] **Step 1:** Generate a tiny PE32+ fixture (small Go program that emits a valid PE for testing). Commit fixture.
- [ ] **Step 2 — failing test:** `TestParsePE_ReadsHeaders` opens fixture, asserts parsed `NumberOfSections`, `SizeOfImage`, `FileAlignment`, `SectionAlignment`.
- [ ] **Step 3:** Implement `parsePE(path string) (*PEFile, error)` using stdlib `debug/pe` plus raw byte reads for fields not exposed (e.g., `SizeOfHeaders` from optional header).
- [ ] **Step 4:** Run, PASS. Commit: `git commit -am "Add PE reader for UKI stub"`

### Task 8.2: PE section appender

**Files:** Create `internal/uki/append.go`, plus tests

- [ ] **Step 1 — failing test:** `TestAppendSections_RoundTrip` appends two synthetic sections to the fixture, re-parses output, asserts new sections present at the right offsets, `NumberOfSections` updated, `SizeOfImage` recomputed correctly.
- [ ] **Step 2:** Implement `AppendSections(stub []byte, sections []Section) ([]byte, error)`. For each section: align RawData ptr to FileAlignment, align VA to SectionAlignment, build IMAGE_SECTION_HEADER, append data. Update NumberOfSections in COFF header. Recompute SizeOfImage. Verify section table fits in SizeOfHeaders; error if not.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add PE section appender"`

### Task 8.3: UKI builder

**Files:** Create `internal/uki/build.go`, plus tests

- [ ] **Step 1 — failing tests:** `TestBuildUKI_AssemblesAllFiveSections`, `TestBuildUKI_ErrorIfStubMissing`, `TestBuildUKI_ErrorIfKernelMissing`, `TestBuildUKI_DiscoversKernelVersion`.
- [ ] **Step 2:** `Build(opts BuildOpts) error`. `BuildOpts{RootfsDir, InitramfsPath, OutputPath, Cmdline []string}`. Discovers `linuxx64.efi.stub`, kernel under `/boot/vmlinuz-*` or `/boot/vmlinuz`, kernel version under `/lib/modules/`; reads `/etc/os-release`. Builds sections and writes via `AppendSections`.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add UKI builder"`

---

## Phase 9 — Engine

### Task 9.1: Cache key derivation

**Files:** Create `internal/engine/keys.go`, `internal/engine/keys_test.go`

- [ ] **Step 1 — failing tests:** `TestDeriveKey_StableForSameInputs`, `_ChangesOnParentChange`, `_ChangesOnModuleChange`, `_ChangesOnWithChange`, `_ChangesOnAuxChange`, `_DeterministicCanonicalYAML`.
- [ ] **Step 2:** `DeriveKey(parent cache.Digest, atomosVersion, moduleID string, with json.RawMessage, aux []modulekit.InputDigest) (cache.Digest, error)`. Canonicalises `with` (sorts keys recursively, strips whitespace). Hashes `parent || version || moduleID || canonical || sorted(aux)`.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add cache key derivation"`

### Task 9.2: Planner

**Files:** Create `internal/engine/plan.go`, plus tests

- [ ] **Step 1 — failing test:** `TestPlan_BuildsOrderedStepsWithKeys` from a `Config` and a stubbed bootstrap digest, builds `[]PlannedStep` with chained keys.
- [ ] **Step 2:** `Plan(cfg, bootstrapDigest, registry) ([]PlannedStep, error)`. Each step: instantiate `Config` from `step.With`, `Validate`, optionally call `AuxInputs`, derive key.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add engine planner"`

### Task 9.3: Runner

**Files:** Create `internal/engine/run.go`, plus tests

- [ ] **Step 1 — failing test:** `TestRun_HitsCacheRestore`, `TestRun_RunsModuleOnMiss`, `TestRun_PreservesScratchOnFailure`.
- [ ] **Step 2:** `Run(plan, store, executor, log)` walks plan; for each step Has(key)? restore + continue : restore parent, run module, commit. Use stubs for store/executor in tests.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add engine runner"`

### Task 9.4: Output stage wiring

**Files:** Create `internal/engine/output.go`, plus tests

- [ ] **Step 1 — failing test:** `TestOutputStage_BuildsInitramfsAndUKI` against a fixture rootfs.
- [ ] **Step 2:** `BuildOutputs(rootfsDir string, cfg config.Output, name string) (OutputResult, error)` chains `initramfs.Build → uki.Build`. Writes `<output.dir>/<name>.efi.sha256`.
- [ ] **Step 3:** Run, PASS. Commit: `git commit -am "Add output stage"`

### Task 9.5: Engine top-level

**Files:** Create `internal/engine/engine.go`

- [ ] **Step 1:** `BuildAll(ctx, configPath string, opts Opts) (*manifest.BuildManifest, error)` orchestrates everything: load config, load lockfile, resolve OCI (with --refresh handling), open cache, plan, run, output stage, write manifest, write lockfile.
- [ ] **Step 2:** Smoke-test compile: `go build ./...`.
- [ ] **Step 3:** Commit: `git commit -am "Wire engine top-level"`

---

## Phase 10 — CLI commands

### Task 10.1: build command

**Files:** Create `cmd/atomos/build.go`, plus tests

- [ ] **Step 1:** `atomos build <config.yaml> [--refresh]` calls `engine.BuildAll`. Prints concise progress lines.
- [ ] **Step 2:** Run `./atomos build examples/minimal.atomos.yaml` (only after Phase 11/12 — for now just `--help` smoke test).
- [ ] **Step 3:** Commit: `git commit -am "Add build subcommand"`

### Task 10.2: validate command

**Files:** Create `cmd/atomos/validate.go`

- [ ] **Step 1:** `atomos validate <config.yaml>` loads + validates only, no build, no network.
- [ ] **Step 2:** Commit: `git commit -am "Add validate subcommand"`

### Task 10.3: cache prune/info

**Files:** Create `cmd/atomos/cache.go`

- [ ] **Step 1:** `atomos cache info` prints backend, dir, size, layer count. `atomos cache prune` walks recent build manifests, calls `LayerStore.GarbageCollect`.
- [ ] **Step 2:** Commit: `git commit -am "Add cache subcommands"`

---

## Phase 11 — Examples

### Task 11.1: examples files

**Files:** Create `examples/minimal.atomos.yaml`, `examples/full.atomos.yaml`

- [ ] **Step 1:** Copy verbatim from spec §10.1 / §10.2.
- [ ] **Step 2:** `./atomos validate examples/minimal.atomos.yaml` — must succeed.
- [ ] **Step 3:** Commit: `git commit -am "Add example configs"`

---

## Phase 12 — Integration tests (no QEMU)

### Task 12.1: TestBuildMinimal

**Files:** Create `test/integration/build_minimal_test.go`

- [ ] **Step 1:** Test runs the full pipeline against `examples/minimal.atomos.yaml`, asserts EFI exists, parses as PE32+, has all five sections (`.osrel`, `.cmdline`, `.uname`, `.linux`, `.initrd`), embedded initramfs (the `.initrd` section content) decompresses + extracts via cpio reader. Uses `t.Skip` for short.
- [ ] **Step 2:** Run with `go test -tags integration ./test/integration -run TestBuildMinimal -timeout 10m`.
- [ ] **Step 3:** Commit: `git commit -am "Add minimal-build integration test"`

### Task 12.2: TestCacheHit

**Files:** Create `test/integration/cache_hit_test.go`

- [ ] **Step 1:** Build twice in a tmp cache dir. Assert second run's wall-time < 5s and that it executes 0 module steps (track via a counter exposed for tests).
- [ ] **Step 2:** Commit: `git commit -am "Add cache-hit integration test"`

### Task 12.3: TestPartialFailure

**Files:** Create `test/integration/partial_failure_test.go`

- [ ] **Step 1:** Inject a "fail-module" via a test-only registration. Build halts at that step; scratch dir preserved. Re-run with the failing step removed: earlier steps are cache hits.
- [ ] **Step 2:** Commit: `git commit -am "Add partial-failure integration test"`

---

## Phase 13 — QEMU smoke test

### Task 13.1: ESP image creation

**Files:** Create `test/qemu/esp.go`, `test/qemu/esp_test.go`

- [ ] **Step 1 — failing test:** `TestMakeESP_PlacesUKIAtBootEFI` builds an ESP image with `go-diskfs`, asserts `/EFI/BOOT/BOOTX64.EFI` exists when read back.
- [ ] **Step 2:** `MakeESP(ukiPath, espPath string, sizeMiB int) error` creates a FAT32 disk image with `EFI/BOOT/BOOTX64.EFI` = the UKI bytes.
- [ ] **Step 3:** Commit: `git commit -am "Add ESP image builder for QEMU"`

### Task 13.2: QEMU boot smoke

**Files:** Create `test/qemu/boot_test.go`

- [ ] **Step 1:** Test (gated by presence of `qemu-system-x86_64` and OVMF firmware paths):
  1. Build minimal example.
  2. `MakeESP`.
  3. Build a *separate* UKI with cmdline appended `console=ttyS0 systemd.unit=poweroff.target`.
  4. Run `qemu-system-x86_64 -enable-kvm -bios /usr/share/OVMF/OVMF_CODE.fd -drive file=esp.img,format=raw -nographic -serial stdio -m 1G`. Capture stdout.
  5. Assert log contains `systemd[1]:`, contains the hostname (`minimal`), shutdown clean within 60s.
- [ ] **Step 2:** Commit: `git commit -am "Add QEMU boot smoke test"`

---

## Phase 14 — Final polish

### Task 14.1: ARCHITECTURE.md

**Files:** Create `docs/ARCHITECTURE.md`

- [ ] **Step 1:** Long-form description of the pipeline, cache key formula, executor namespace map, UKI section layout, dependency injection points.
- [ ] **Step 2:** Commit: `git commit -am "Add architecture document"`

### Task 14.2: package doc.go files

**Files:** Create `internal/<pkg>/doc.go` for every internal package

- [ ] **Step 1:** Each `doc.go` contains a paragraph-length package-level comment.
- [ ] **Step 2:** Commit: `git commit -am "Add package doc comments"`

### Task 14.3: Lint & coverage gate

**Files:** Modify `Makefile`

- [ ] **Step 1:** Add `make coverage` that runs `go test -coverprofile=cover.out ./internal/...`, prints summary.
- [ ] **Step 2:** Run `make lint` — 0 issues.
- [ ] **Step 3:** Run `make test-all` — all green.
- [ ] **Step 4:** Commit: `git commit -am "Add coverage target and lint clean"`

### Task 14.4: Release sanity

- [ ] **Step 1:** `./atomos build examples/minimal.atomos.yaml` from a clean cache — produces a UKI.
- [ ] **Step 2:** Run QEMU smoke test (`make test-all`) — boots, prints systemd, powers off.
- [ ] **Step 3:** `git log --oneline` — confirm clean history of small English commits.
- [ ] **Step 4:** Commit (if anything left): `git commit -am "Final release sanity"`

---

## Self-Review Checklist (run after writing the plan)

- [x] Spec coverage: every spec section maps to at least one task.
- [x] No "TBD"/"TODO" placeholders.
- [x] Type names consistent across tasks (e.g., `LayerStore`, `Module`, `Rootfs`).
- [x] Required-modules check has its own task (1.4).
- [x] QEMU smoke is its own gated task (13.2).
- [x] Each module gets its own task with its own tests.
- [x] Commit cadence: ~50+ commits, each a single conceptual change.
