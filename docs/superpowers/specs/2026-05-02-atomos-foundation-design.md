# atomos — foundation design

**Status:** approved (brainstorming complete, awaiting user review of this document)
**Date:** 2026-05-02
**Scope:** v1 foundation — fully working end-to-end pipeline that turns a YAML config into one bootable EFI Unified Kernel Image

---

## 1. Summary

`atomos` is a single Go binary that builds **embedded operating system images** from a YAML config. Each build:

1. Pulls the official Debian rootfs from an OCI registry (`debian:stable` by default).
2. Runs an ordered list of user-configured **modules** (typed Go packages compiled into the binary) that customise the rootfs.
3. Packs the finished rootfs into a zstd-compressed cpio initramfs.
4. Assembles a Unified Kernel Image (UKI) — a single `.efi` file containing kernel + initramfs + cmdline + os-release + uname.

The pipeline is **content-addressed and Docker-style cached** so re-runs only re-execute steps whose inputs changed. Mid-pipeline failures preserve scratch state for inspection; the next run reuses every successful prior layer automatically.

Successor to the bash-driven `tssh` build framework. Replaces `mmdebstrap` (we pull from OCI), `systemd-nspawn` (native user-namespace executor), `cpio`+`zstd` binaries (pure-Go), and `ukify` (native-Go PE writer).

## 2. Goals

In priority order:

1. **Speed.** Sub-millisecond cache hits per step on re-runs. Btrfs CoW snapshots when available; tar layer chains as a portable fallback.
2. **Testability.** Pure-Go logic targets 100% line coverage. Integration tests build a real tiny rootfs end-to-end. A QEMU smoke test boots the produced UKI under OVMF.
3. **Continuability.** Failed builds leave inspectable scratch state; subsequent runs reuse every cached prior step.
4. **Single binary.** Zero hard host package dependencies for builds. Kernel-only requirements (user namespaces, optional btrfs).
5. **Rootless.** Runs as an unprivileged user via single-uid `CLONE_NEWUSER` namespaces. Same approach as `mmdebstrap --mode=unshare`.

## 3. Non-goals (explicit)

- mmdebstrap shell-out, systemd-nspawn, fakechroot, or any wrapper around external bootstrap tooling.
- UEFI Secure Boot signing.
- Splash screens, microcode embedding into the UKI (microcode goes into the initramfs prefix in a future spec).
- Bootloader installation, disk partitioning, install-to-disk.
- Variable interpolation in YAML (`${var}`).
- Multi-arch (only `amd64` in v1).
- Parallel step execution (steps are sequential by definition).
- Remote/shared cache (push/pull layers to/from OCI).
- Cross-distro base images (Debian only in v1).

## 4. Architecture

```
[bootstrap: pull docker.io/library/debian:<tag>]
        │
        ▼  layer 0  ── stored in cache by OCI digest
[step 1: module "kernel-install"]
        │
        ▼  layer 1  ── stored
[step 2: module "apt-install"]
        │
        ▼  layer 2 …
        │
        ▼  layer N
[output: pack rootfs as cpio.zst initramfs]
        │
        ▼
[output: assemble UKI (stub + sections)]
        │
        ▼
artifacts/<name>.efi   +   artifacts/build.manifest.json
```

Each arrow that produces a layer is keyed by:

```
key(step_i) = SHA256(
    key(step_{i-1})
 || atomos_version
 || module_id
 || canonical_yaml(step.with)
 || sorted(module.AuxInputs())
)
```

`AuxInputs()` is an optional method modules implement to declare side inputs (e.g. `file-copy` hashes the content of every `src` file). Re-runs hit cache when keys match; mismatch invalidates that layer and every subsequent one.

## 5. Project layout

```
atomos/
├── cmd/atomos/                # cobra CLI entrypoint
├── internal/
│   ├── config/                # YAML schema, load, validate, lockfile
│   ├── manifest/              # build manifest + layer manifest types
│   ├── cache/                 # LayerStore interface
│   │   ├── tarstore/          #   tar driver (default, portable)
│   │   └── btrfsstore/        #   btrfs ioctl driver (auto-selected)
│   ├── bootstrap/             # OCI pull + extract (no interface, single source in v1)
│   ├── executor/              # user-ns + chroot runner (rootless)
│   ├── modulekit/             # Module interface + shared helpers
│   ├── modules/               # built-in modules (one subpkg each)
│   │   ├── aptinstall/
│   │   ├── filecopy/
│   │   ├── btrfsmount/
│   │   ├── kernelinstall/
│   │   ├── timezone/
│   │   ├── keyboard/
│   │   ├── locale/
│   │   ├── hostname/
│   │   └── all/               #   blank-imports each module to register them
│   ├── initramfs/             # cpio newc + zstd builder (pure Go)
│   ├── uki/                   # PE section writer; stub reader
│   ├── engine/                # pipeline orchestrator (planner + runner)
│   ├── oci/                   # thin wrapper over go-containerregistry
│   └── logr/                  # slog setup
├── examples/
│   ├── minimal.atomos.yaml
│   └── full.atomos.yaml
├── test/
│   ├── integration/           # full rootfs build, no QEMU
│   ├── qemu/                  # OVMF boot smoke
│   └── fixtures/              # YAMLs, golden tars, golden PE blobs
├── docs/
│   ├── ARCHITECTURE.md
│   └── superpowers/specs/
├── Makefile
├── README.md
├── go.mod
└── .golangci.yml
```

## 6. YAML config schema

### 6.1 Top-level fields

| Field | Type | Required | Notes |
|---|---|---|---|
| `schema` | int | yes | Currently `1`. Bumped on incompatible changes. |
| `name` | string | yes | Build name; output filename is `<name>.efi`. |
| `bootstrap` | object | yes | OCI source. See §6.2. |
| `cache` | object | no | Defaults to `{dir: ~/.cache/atomos, backend: auto}`. |
| `output` | object | yes | Artifact destination + UKI options. See §6.3. |
| `steps` | list | yes | Ordered modules. Must include every required module (§7.1). |

### 6.2 `bootstrap`

```yaml
bootstrap:
  source: oci                        # only value in v1
  image: debian:stable               # tag; resolved to digest at build
  registry: docker.io/library/debian # optional; this is the default
  arch: amd64                        # only amd64 in v1
  # digest: sha256:…                 # populated in atomos.lock
```

### 6.3 `output`

```yaml
output:
  dir: ./artifacts
  initramfs:
    compression: zstd                # only zstd in v1
    level: 9                         # 1–22; default 9
  uki:
    cmdline: [rw, quiet, loglevel=3]
    # kernel, stub, os-release auto-discovered in rootfs;
    # override paths here if needed.
```

### 6.4 `steps[]`

Each entry:

```yaml
- id: <kebab-case>            # required, ^[a-z][a-z0-9-]*$, unique within file
  module: <module-id>         # required, must be registered
  with:                       # required, validated by module's typed config
    ...
```

### 6.5 Validation

All checks run before any cache lookup or build action:

- `schema == 1`.
- `step.id` matches `^[a-z][a-z0-9-]*$` and is unique.
- `step.module` is registered.
- `step.with` unmarshals into the module's typed config and `Validate()` passes.
- `bootstrap.source == "oci"`; `bootstrap.image` and `bootstrap.arch` non-empty.
- `cache.backend` ∈ `{auto, tar, btrfs}` (default `auto`).
- All required modules (§7.1) are present.

### 6.6 Lockfile (`atomos.lock`)

Sibling file generated/updated on every successful build. Pins resolved OCI digest:

```yaml
schema: 1
bootstrap:
  resolvedImage: docker.io/library/debian@sha256:abc...
  resolvedAt: 2026-05-02T10:14:00Z
atomos:
  version: 0.1.0
```

`atomos build --refresh` is the only thing that re-resolves the tag → new digest.

## 7. Modules

### 7.1 Required vs optional

Two modules are **mandatory** in every config because without them the produced UKI cannot boot or cannot be uniquely identified on a network:

| Module | Required? | Why required (cannot be optional) |
|---|---|---|
| `kernel-install` | **yes — always** | Without `linux-image-*`, `systemd`, and `systemd-boot-efi` in the rootfs, there is no kernel to embed in the UKI and no `linuxx64.efi.stub` to wrap it. The output stage fails late and confusingly without these. |
| `hostname` | **yes — always** | A booted system without `/etc/hostname` defaults to `localhost`, which makes networking, logs, and any centralised identity story (LDAP/Kerberos/etc.) ambiguous. Forcing the user to declare a hostname at build time prevents this silent footgun. |

The remaining modules are optional and chosen per project:

| Module | One-line purpose |
|---|---|
| `apt-install` | install arbitrary packages |
| `file-copy` | copy host files into rootfs |
| `btrfs-mount` | fstab entry for labeled btrfs volume + subvol binds |
| `timezone` | set system timezone |
| `keyboard` | set keyboard layout |
| `locale` | generate + set locales |

#### Enforcement (load-bearing)

Required-module enforcement is a **hard check in `internal/config.Validate`**, run before any cache lookup, OCI fetch, or executor spin-up. There is no flag to bypass it.

Concretely:

```go
// internal/config/validate.go
var requiredModules = []string{"kernel-install", "hostname"}

func (c *Config) checkRequiredModules() error {
    present := make(map[string]bool, len(c.Steps))
    for _, s := range c.Steps {
        present[s.Module] = true
    }
    var missing []string
    for _, m := range requiredModules {
        if !present[m] {
            missing = append(missing, m)
        }
    }
    if len(missing) > 0 {
        return &MissingRequiredModulesError{Missing: missing}
    }
    return nil
}
```

`MissingRequiredModulesError.Error()` produces a message that names every missing module **and explains why each is required**, e.g.:

```
config validation failed: 2 required modules missing from `steps`:
  - kernel-install: a kernel and the systemd UKI stub must be installed for
    the output stage to assemble a bootable .efi
  - hostname: every image must declare its hostname; defaulting to localhost
    is treated as a configuration error
add these modules to `steps` and re-run `atomos build`.
```

Test coverage:

- `TestRequiredModules_AllMissing` — empty steps list → error names both.
- `TestRequiredModules_OneMissing_Kernel` — only `hostname` present → error names `kernel-install`.
- `TestRequiredModules_OneMissing_Hostname` — only `kernel-install` present → error names `hostname`.
- `TestRequiredModules_BothPresent` — both present in any order → no error.
- `TestRequiredModules_DuplicateAllowed` — listing a required module twice is allowed (each step is independent).
- `TestRequiredModules_RunsBeforeOtherChecks` — even if other validation also fails, missing required modules surface so users see them on the same run.

### 7.2 Module interface (`internal/modulekit`)

```go
type Module interface {
    ID() string
    NewConfig() Config
    Run(ctx Context, cfg Config) error
}

type Config interface {
    Validate() error
}

// AuxInputs is optional. Modules that read host-side files implement it.
type AuxInputter interface {
    AuxInputs(cfg Config) ([]InputDigest, error)
}

type Context interface {
    Ctx() context.Context
    Log() *slog.Logger
    Rootfs() Rootfs
    Exec() Executor
    Vars() map[string]string
}

type Executor interface {
    Run(argv []string, opts RunOptions) error
    RunFakeroot(argv []string, opts RunOptions) error
}

type RunOptions struct {
    Stdin   io.Reader
    Env     map[string]string
    User    string
    Network bool
}
```

`Rootfs` is built on Go 1.24's `*os.Root` to refuse path traversal.

### 7.3 Shared helpers

In `modulekit`: `Apt` (install/update), `Dpkg` (reconfigure), `Files` (atomic write/symlink/chmod), `Systemd` (enable/mask). Modules import these rather than calling the executor directly.

### 7.4 Registration

Each module package has `func init() { modulekit.Register(&Module{}) }`. `internal/modules/all` blank-imports all module packages; `cmd/atomos/main.go` blank-imports `internal/modules/all`. Adding a new built-in = create a new package, blank-import it from `all`, recompile.

### 7.5 Per-module typed configs

Detailed schemas live in each module's package doc and are unit-tested. Brief summary:

- `kernel-install`: `packages: []string` (defaults include `linux-image-amd64`, `systemd`, `systemd-sysv`, `systemd-boot-efi`, `fakeroot`). Asserts kernel and stub exist in rootfs after install.
- `apt-install`: `packages: []string`, `recommends: bool` (default false).
- `file-copy`: `entries: [{src, dst, mode, owner?, group?}]`. `AuxInputs` hashes each `src` file's content.
- `btrfs-mount`: `label`, `mountpoint`, `mountOptions: []string`, `subvolumes: [{subvol, target}]`.
- `timezone`: `timezone: string` (Olson zone). Validates zone file presence.
- `keyboard`: `layout`, `variant?`, `model?`, `options?: []string`.
- `locale`: `generate: []string`, `default: string`.
- `hostname`: `hostname: string` (RFC 1123, 1–63 chars).

## 8. Build engine

### 8.1 Engine flow (`internal/engine`)

```
1. Load atomos.yaml + atomos.lock (if any).
2. Validate config + every step's typed `with:`.
3. Resolve bootstrap → digest (lockfile or fresh resolution).
4. Plan: derive ordered [Step] with cache keys per §4 formula.
5. Walk plan:
     for each step:
       if cache.Has(key) → restore layer, continue
       else            → run step → commit new layer
6. Output stage: initramfs.Build → uki.Build.
7. Write artifacts + updated lockfile + manifest.
```

### 8.2 `LayerStore` interface (`internal/cache`)

```go
type LayerStore interface {
    Has(key Digest) (bool, error)
    Restore(key Digest, dst string) error
    Commit(parent, key Digest, workdir string) error
    GarbageCollect(keepRefs []Digest) error
}
```

Two drivers in v1:

- **`tarstore`** (default, always built): layers are zstd-compressed diff tarballs in OCI whiteout format under `<cache>/blobs/sha256/<digest>.tar.zst`. Each layer has a tiny manifest with parent pointer. Pure Go, portable, no privileges.
- **`btrfsstore`** (auto-selected when cache dir is on btrfs and snapshots are permitted): each layer is a btrfs subvolume at `<cache>/subvols/<digest>`, manipulated via `containerd/btrfs/v2` ioctls. CoW snapshot for restore; finalised read-only for commit.

Auto-detection: stat cache dir's filesystem at engine start. Btrfs + writable + snapshot ioctl works → btrfsstore; else tarstore.

### 8.3 Bootstrap (`internal/bootstrap`)

Plain functions over `go-containerregistry`:

```go
func Resolve(ctx context.Context, ref string) (Resolved, error)
func Fetch(ctx context.Context, r Resolved, dst string) error
```

`Fetch` extracts every OCI layer blob into `dst`. The resolved digest is layer 0's cache key.

### 8.4 Executor (`internal/executor`)

For one `Run`:

1. `clone(CLONE_NEWUSER|NEWNS|NEWPID|NEWUTS|NEWIPC)` (network NOT unshared so apt works).
2. Parent writes single-uid `uid_map`/`gid_map` (`0 <hostuid> 1`). No setuid helpers needed.
3. Child: make root mount private; bind-mount workdir; bind-mount minimal `/proc /sys /dev /dev/pts`; copy host `/etc/resolv.conf`; `pivot_root`.
4. Child execs argv with clean env; output streamed to slog with step-scoped attributes.
5. Parent waits, returns exit code.

`RunFakeroot(argv, opts)` prepends `fakeroot --`. Used automatically by `apt-install`, `kernel-install`, and any module that triggers postinst chown to non-zero uids. Same approach as mmdebstrap's `unshare` mode.

### 8.5 Restartability

Continuation is emergent from the cache: a failed build leaves cached layers up to the failure intact. Re-running hits cache for everything before the failure and only re-executes from the failed step onward.

A failed step's working rootfs is preserved at `<cache>/scratch/<step-id>-<short-key>/` for inspection until the next `atomos cache prune` or successful re-run.

## 9. Output stage

### 9.1 Initramfs (`internal/initramfs`)

Pure-Go pipeline:

1. Discover init: `/sbin/init` else `/lib/systemd/systemd`. Symlink `/init` → discovered.
2. Walk rootfs; emit cpio newc records (`github.com/cavaliergopher/cpio`).
3. Stream-compress with `klauspost/compress/zstd` at configured level.
4. Output: `<cache>/output/<digest>.initramfs.zst` (cached so cmdline-only changes don't rebuild).

### 9.2 UKI (`internal/uki`)

Pure-Go PE writer:

1. Read `<rootfs>/usr/lib/systemd/boot/efi/linuxx64.efi.stub`. Error if missing.
2. Parse PE32+ with stdlib `debug/pe`.
3. Assemble sections to append:
   | Section | Source |
   |---|---|
   | `.osrel` | `<rootfs>/etc/os-release` |
   | `.cmdline` | YAML `output.uki.cmdline`, NUL-terminated |
   | `.uname` | discovered from `<rootfs>/lib/modules/<ver>/` |
   | `.linux` | `<rootfs>/boot/vmlinuz-<ver>` (or `/boot/vmlinuz`) |
   | `.initrd` | the cpio.zst from §9.1 |
4. For each new section: pick aligned `VirtualAddress` (`SectionAlignment`), aligned `PointerToRawData` (`FileAlignment`), set `Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ`.
5. Bump `NumberOfSections`, recompute `SizeOfImage`. Assert section table fits within `SizeOfHeaders` (the systemd stub leaves headroom; we error clearly if it doesn't).
6. Write `<output.dir>/<name>.efi` and `<output.dir>/<name>.efi.sha256`.

### 9.3 Build manifest

`<output.dir>/build.manifest.json` records every step's key, the OCI digest, atomos version, output digests, and timestamps. Source of truth for `atomos cache prune` reachability.

## 10. Sample configurations

### 10.1 `examples/minimal.atomos.yaml`

The smallest config that validates and produces a bootable UKI:

```yaml
schema: 1
name: minimal

bootstrap:
  source: oci
  image: debian:stable

cache:
  dir: ~/.cache/atomos
  backend: auto

output:
  dir: ./artifacts
  initramfs:
    compression: zstd
    level: 9
  uki:
    cmdline: [rw, quiet, loglevel=3]

steps:
  - id: kernel
    module: kernel-install
    with:
      packages:
        - linux-image-amd64
        - systemd
        - systemd-sysv
        - systemd-boot-efi
        - fakeroot

  - id: host
    module: hostname
    with:
      hostname: minimal
```

### 10.2 `examples/full.atomos.yaml`

Exercises every v1 module:

```yaml
schema: 1
name: client-base

bootstrap:
  source: oci
  image: debian:stable

cache:
  dir: ~/.cache/atomos
  backend: auto

output:
  dir: ./artifacts
  initramfs:
    compression: zstd
    level: 9
  uki:
    cmdline: [rw, quiet, loglevel=3]

steps:
  - id: kernel
    module: kernel-install
    with:
      packages:
        - linux-image-amd64
        - firmware-linux
        - amd64-microcode
        - intel-microcode
        - systemd
        - systemd-sysv
        - systemd-boot-efi
        - fakeroot

  - id: utils
    module: apt-install
    with:
      packages: [vim, htop, rsync, network-manager, curl, ca-certificates]

  - id: tz
    module: timezone
    with:
      timezone: Europe/Berlin

  - id: kb
    module: keyboard
    with:
      layout: de
      variant: nodeadkeys
      options: [ctrl:nocaps]

  - id: locales
    module: locale
    with:
      generate:
        - en_US.UTF-8 UTF-8
        - de_DE.UTF-8 UTF-8
      default: en_US.UTF-8

  - id: persistent-data
    module: btrfs-mount
    with:
      label: TSSH_ROOTFS
      mountpoint: /tsroot
      mountOptions: [x-systemd.automount, x-systemd.device-timeout=30s]
      subvolumes:
        - { subvol: "@home", target: /home }
        - { subvol: "@data", target: /data }

  - id: overlay
    module: file-copy
    with:
      entries:
        - { src: ./overlay/etc/hostname,        dst: /etc/hostname,        mode: 0644 }
        - { src: ./overlay/usr/local/bin/hello, dst: /usr/local/bin/hello, mode: 0755 }

  - id: host
    module: hostname
    with:
      hostname: client-base
```

## 11. Testing

### 11.1 Coverage targets

| Package | Target | Method |
|---|---|---|
| `internal/config` | 100% | YAML round-trip, validation, schema versioning, required-modules enforcement, hostname regex |
| `internal/manifest` | 100% | manifest read/write, lockfile semantics |
| `internal/cache/tarstore` | 100% | diff/restore on tmp dirs, OCI whiteout handling |
| `internal/cache/btrfsstore` | best effort | only on btrfs runner; skipped otherwise |
| `internal/initramfs` | 100% | cpio newc round-trip, init discovery, zstd round-trip |
| `internal/uki` | 100% | PE parse + section append; goldens for known stub fixtures |
| `internal/oci` | 100% | crane mocked via `httptest` |
| `internal/modulekit` | 100% | helpers tested with mock `Executor` |
| `internal/modules/*` | 100% | each module: mock `Executor` + memory-backed `Rootfs` |
| `internal/executor` | best effort | syscall surface; covered by integration tests |
| `internal/engine` | 100% | planner/key-derivation tested with stub layer store + stub bootstrap |

`internal/executor` is honest about line coverage: its interesting behaviour is in the kernel. Integration tests cover it.

### 11.2 Integration tests (`test/integration`)

- `TestBuildMinimal` — run pipeline against `examples/minimal.atomos.yaml`; assert EFI exists, parses as PE32+, has all five UKI sections, embedded initramfs decompresses + extracts.
- `TestCacheHit` — build twice; assert second run executes no module steps and finishes in well under a second.
- `TestPartialFailure` — inject a failing module; assert workdir preserved; re-run with the failure removed reuses earlier layers.
- Network-dependent tests respect `-test.short`.

### 11.3 QEMU smoke (`test/qemu`)

- Build minimal example.
- Place UKI at `EFI/BOOT/BOOTX64.EFI` in a FAT32 ESP image (built with `go-diskfs`).
- Launch `qemu-system-x86_64 -bios <OVMF> -drive file=esp.img,format=raw -nographic -serial stdio` with cmdline appending `console=ttyS0 systemd.unit=poweroff.target`.
- Assert known systemd boot strings + the hostname appear on serial; assert clean shutdown within 60s.
- Skipped (`t.Skip`) if `qemu-system-x86_64` or OVMF firmware not present.

### 11.4 Dev workflow

- `make test` — short tests (unit + fast integration).
- `make test-all` — everything including QEMU.
- `make lint` — `go vet`, `staticcheck`, `golangci-lint`.
- `make build` — produces static `./atomos`.
- `make example` — builds `examples/minimal.atomos.yaml` against built binary.

### 11.5 Commit hygiene

After each meaningful step (package scaffolded, test green, feature wired up), commit with a short English message. No tool/AI attribution lines in any commit.

## 12. CLI surface

| Command | Purpose |
|---|---|
| `atomos build <config.yaml>` | Run the pipeline. Writes `<output.dir>/<name>.efi` and updates `atomos.lock`. |
| `atomos build <config.yaml> --refresh` | Re-resolve `bootstrap.image` tag → digest before building. |
| `atomos validate <config.yaml>` | Validate config + module `with:` schemas. No build, no network. |
| `atomos cache prune` | Garbage-collect cached layers not reachable from any recent build manifest. |
| `atomos cache info` | Print cache dir, backend, total size, layer count. |
| `atomos version` | Print atomos version + Go runtime + selected cache backend. |

Global flags: `--log-level={debug,info,warn,error}`, `--cache-dir=<path>`, `--no-color`.

## 13. Dependencies

### 13.1 Runtime (build host)

**Hard:** Linux kernel with `unprivileged_userns_clone=1` (default on Debian/Fedora/Arch).

**Optional:** btrfs filesystem under cache dir to enable `btrfsstore`; falls back to `tarstore` automatically.

**No host packages required.** Internet only on first build (to pull the OCI image; subsequently cached).

### 13.2 Test host

**Hard for QEMU smoke only:** `qemu-system-x86_64`, `ovmf` package. Other tests run without them.

### 13.3 Go libraries

| Concern | Library |
|---|---|
| OCI client | `github.com/google/go-containerregistry` |
| CLI | `github.com/spf13/cobra` |
| YAML | `sigs.k8s.io/yaml` |
| Logging | stdlib `log/slog` |
| Testing | stdlib `testing` + `github.com/stretchr/testify/assert` |
| CPIO | `github.com/cavaliergopher/cpio` |
| zstd | `github.com/klauspost/compress/zstd` |
| btrfs ioctls | `github.com/containerd/btrfs/v2` |
| FAT32 (QEMU ESP) | `github.com/diskfs/go-diskfs` |
| PE parsing | stdlib `debug/pe` |

## 14. Glossary

- **UKI** — Unified Kernel Image. Single PE/EFI binary embedding kernel + initramfs + cmdline.
- **Layer** — Cached snapshot of the rootfs after one step, keyed by content digest.
- **Modulekit** — `internal/modulekit`; the only API surface modules see.
- **Executor** — User-namespace-rooted command runner inside a chroot.
- **Stub** — `linuxx64.efi.stub` from systemd; the EFI executable that loads UKI sections.
