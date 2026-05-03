# atomos

Build bootable, embedded operating system images from a YAML config — one EFI
file out, every step cached like Docker, no shell scripts.

## What atomos is

`atomos` turns a short YAML file into a single Unified Kernel Image (UKI): one
`.efi` binary that contains a Linux kernel, an initramfs holding the entire
root filesystem, the kernel command line, and OS metadata. UEFI firmware loads
and runs that file directly — no GRUB, no second-stage bootloader, no separate
kernel/initrd files to manage.

The image is produced by a content-addressed pipeline:

1. Pull the official Debian rootfs from an OCI registry.
2. Run an ordered list of modules (compiled-in Go packages) that customise the
   rootfs — install packages, copy files, set timezone, declare a hostname,
   add fstab entries for labeled btrfs volumes, and so on.
3. Compress the finished rootfs into a read-only Squashfs image (zstd by
   default).
4. Build a small init initramfs containing atomos' own `atomos-init`
   binary, the kernel modules required for `squashfs` + `overlay` + `loop`,
   and the squashfs blob from step 3.
5. Assemble the UKI by appending PE sections to the systemd
   `linuxx64.efi.stub` that ships in the rootfs.

At boot, `atomos-init` mounts the embedded squashfs read-only, lays a
tmpfs overlay over it (default 80 % of system RAM), runs a
busybox-style `switch_root`, and execs `/sbin/init`. The system runs
out of RAM but only the working set of the squashfs is decompressed at
any time; writes go to the small overlay tmpfs. A 700 MiB rootfs costs
roughly 250–400 MiB of RAM at runtime instead of 700 MiB as an
extracted cpio initramfs.

Every step in this pipeline is cached by content digest. Re-running a build
that changed nothing is sub-second; changing one step invalidates only that
step's layer and everything after it.

## Design philosophy

The YAML describes the **state** the running system should be in, not the
procedure to get there. Atomos is opinionated about what that means in
practice:

- **No shell, no manual files, no templated config files in the user's
  hands.** Where current tools have you write `apt-get install …`, copy
  systemd unit files in, and hope the post-install hooks did the right
  thing, atomos exposes typed Go modules that take a small set of
  declarative options and generate the correct, secure config behind the
  scenes. The YAML is "I want a service running this command as user
  `app`", not "here's a 60-line .service file, please put it at this
  path and chmod it 0644".
- **Modules are pre-baked building blocks, like cloud-provider services.**
  AWS exposes "RDS" and "Lambda"; you do not write SQL DDL or binary
  loaders. Atomos exposes [`systemd-service`](docs/modules/systemd-service.md),
  [`systemd-timer`](docs/modules/systemd-timer.md), `users`,
  `apt-install`, … each one is a small, well-tested, secure-by-default
  primitive. New modules are added when a new pattern is common enough
  to deserve one — not by users hand-rolling .ini files.
- **Secure by default; the security defaults are not toggleable.** Every
  systemd-service unit atomos generates carries `NoNewPrivileges`,
  `PrivateTmp`, `ProtectSystem=strict`, `ProtectHome`, the
  `ProtectKernel*` set, and the `Restrict*` set automatically. These are
  systemd's recommended baseline; they do not break ~99% of normal
  services. Services that legitimately need any of these relaxed drop
  to the low-level [`systemd-units`](docs/modules/systemd-units.md)
  module — the escape hatch exists, but it is not the default path.
- **Modules compose.** A module should do *one thing*; bigger
  capabilities are built by stacking modules. `systemd-service` does
  not write unit files itself — it generates a unit body and composes
  onto `systemd-units`, which knows how to install + enable. A future
  `web-app` module would compose `apt-install` + `users` +
  `systemd-service` + a TLS module. The composition mechanism is a
  first-class part of `modulekit`; see
  [docs/contributing-modules.md](docs/contributing-modules.md#composition).
- **Tests inherit through composition.** When module A composes onto B
  which composes onto C, the test runner asks every level for its
  auto-derived assertions and runs them all. A module can ship its own
  tests *and* automatically benefit from the assertions every module
  it builds on already wrote. Coverage compounds; it does not have to
  be re-implemented at each layer.

These principles are why `atomos build --test` is the gating loop. The
YAML describes desired state; auto-derived tests verify that state was
actually achieved on a freshly booted image. A module is only worth
shipping if its `Tests()` can prove its end of the deal.

## What atomos solves

Most embedded-Debian build tooling falls into two camps. Either it is a stack
of shell scripts that wrap `mmdebstrap` and `cpio` and `ukify` (slow,
hard to test, hard to extend), or it is a containers-and-orchestration story
that does not produce a bootable single-file image. `atomos` exists to give a
small project a third option:

- **One Go binary, almost no host packages.** No `mmdebstrap`, no
  `systemd-nspawn`, no `cpio`, no `ukify`, no `objcopy`. The Debian rootfs
  comes from the official OCI image. We do shell out to `mksquashfs`
  (from `squashfs-tools`) since there is no mature pure-Go writer for
  the Squashfs container format; that is the one mandatory build-host
  dependency.
- **Rootless builds.** A user namespace mapped via `unshare --map-root-user`
  plus the user's `/etc/subuid` range so dpkg postinst chowns to non-root
  succeed without `fakeroot` gymnastics. Same model as `mmdebstrap
  --mode=unshare`, with the multi-uid mapping that mmdebstrap also uses.
- **Docker-style caching.** Re-running after editing one step is fast.
  Failed builds resume from the last successful step.
- **Custom modules in Go, not shell.** A module is a typed Go package that
  imports `internal/modulekit`. It receives a structured config from YAML, a
  scoped logger, an executor, and a path-traversal-safe rootfs handle.
- **Test-driven.** Pure-Go logic targets 100% line coverage. Integration tests
  build a real rootfs end-to-end. A QEMU smoke test boots the produced UKI
  under OVMF and asserts a clean shutdown.

`atomos` does **not** install bootloaders, partition disks, or write to the
target machine. It produces the `.efi` file. How that file ends up on the
target is left to a separate concern (a USB live medium, an installer, an
update channel — out of scope for v1).

## Quick install

Build from source. Requires Go ≥ 1.22.

```
git clone <repository-url> atomos
cd atomos
make build
sudo install -m 0755 atomos /usr/local/bin/atomos
```

Or run without installing:

```
./atomos build examples/minimal.atomos.yaml
```

## Hello world

```yaml
# atomos.yaml
schema: 1
name: hello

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
      hostname: hello
```

```
atomos build atomos.yaml
ls artifacts/
# hello.efi  hello.efi.sha256  build.manifest.json
```

The first run downloads the Debian OCI image and runs every step. The second
run is sub-second — every layer is a cache hit.

## CLI commands

| Command | Purpose |
|---|---|
| `atomos build <config.yaml>` | Run the pipeline. Writes `<output.dir>/<name>.efi` and updates `atomos.lock`. |
| `atomos build <config.yaml> --refresh` | Re-resolve `bootstrap.image` tag → digest before building. Drops the lockfile pin. |
| `atomos build <config.yaml> --no-cache` | Ignore cache hits and re-execute every step from scratch. Existing cache layers at the same key are replaced (or, on btrfs without `user_subvol_rm_allowed`, renamed out of the way as `<digest>.orphan-<nanos>` for later sweeping). |
| `atomos build <config.yaml> --plain` | Force the structured-log UI instead of the default spinner UI. |
| `atomos build <config.yaml> -v / --verbose` | Stream every command's stdout/stderr to the console verbatim, prefixed by `[step-id]`. Implies `--plain` and `--log-level=debug`. |
| `atomos build <config.yaml> --test` | Instead of writing the production UKI, build a test variant (with the in-VM daemon injected), boot under QEMU, run every module's auto-derived assertions. All other build flags (`--refresh`, `--no-cache`, `--plain`, `--verbose`) work identically with or without `--test`. Exit non-zero on any failure. See [docs/modules/](docs/modules/README.md) for what each module asserts. |
| `atomos build … --test --skip <name>` | Exclude one or more test names. Repeatable. Unknown names are an error. Only valid alongside `--test`. |
| `atomos build … --test --keep-artifacts` | Keep the augmented YAML and built test UKI on disk for debugging. Only valid alongside `--test`. |
| `atomos validate <config.yaml>` | Validate config and every module's `with:` schema. No build, no network. |
| `atomos cache prune` | Garbage-collect cached layers no longer reachable from any recent build manifest. |
| `atomos cache info` | Print cache dir, selected backend (tar/btrfs), total size, layer count. |
| `atomos version` | Print atomos version, Go runtime, selected cache backend. |

Global flags: `--log-level={debug,info,warn,error}`, `--cache-dir=<path>`, `--no-color`.

`atomos build` chooses its UI automatically: a styled spinner-and-checkmark
display when stdout is a TTY, or one structured-log line per event when it
is not (CI, log files, pipes). Pass `--plain` to force the latter even from
an interactive shell, or `--log-level=debug` to surface every detail
(implies plain).

## YAML reference

See the spec at
[`docs/superpowers/specs/2026-05-02-atomos-foundation-design.md`](docs/superpowers/specs/2026-05-02-atomos-foundation-design.md)
for the full schema, the typed config of every module, and the cache key
formula. A short summary:

- `schema: 1` — schema version.
- `name: <string>` — output basename, produces `<name>.efi`.
- `bootstrap.source: oci`, `bootstrap.image: debian:stable` — the only source
  in v1.
- `cache.backend: auto` — picks btrfs subvolumes if available, tar fallback
  otherwise.
- `output.uki.cmdline: [...]` — kernel command line baked into the UKI.
  Default is `[rw]`. The writable overlay tmpfs is sized at boot via
  `atomos.upper_size=` (default `80%`); pass any tmpfs `size=` value to
  override (e.g. `atomos.upper_size=4G`).
- `output.squashfs.compression: zstd` (default), `level: 15` (default),
  `blockSize: 262144` (256 KiB, default), `excludes: [...]` — knobs for
  the squashfs phase. atomos always excludes `/proc /sys /dev /run /tmp
  /var/cache/apt/archives /var/lib/apt/lists /var/log/apt`; entries
  listed here are appended.
- `steps:` — ordered list of `{id, module, with}`. Must include the two
  required modules: `kernel-install` and `hostname` (auto-injected if
  omitted).

## Built-in modules

| Module | Auto | Purpose |
|---|---|---|
| [`kernel-install`](docs/modules/kernel-install.md) | yes | install kernel, systemd, UKI stub, microcode/firmware |
| [`hostname`](docs/modules/hostname.md) | yes | write `/etc/hostname` and `/etc/hosts` |
| [`timezone`](docs/modules/timezone.md) | yes | set system timezone |
| [`keyboard`](docs/modules/keyboard.md) | yes | set keyboard layout (XKB) |
| [`locale`](docs/modules/locale.md) | yes | generate locales and set the default |
| [`apt-install`](docs/modules/apt-install.md) | no | install arbitrary `.deb` packages |
| [`file-copy`](docs/modules/file-copy.md) | no | copy host files into the rootfs |
| [`btrfsmount`](docs/modules/btrfsmount.md) | no | mount a btrfs subvolume at boot |
| [`users`](docs/modules/users.md) | no | manage groups, users, and the root password |
| [`systemd-service`](docs/modules/systemd-service.md) | no | run a command as a hardened systemd service (composes onto `systemd-units`) |
| [`systemd-timer`](docs/modules/systemd-timer.md) | no | schedule a timer that triggers a service (composes onto `systemd-units`) |
| [`systemd-units`](docs/modules/systemd-units.md) | no | low-level: install / enable / disable / mask unit files. Used by the `systemd-*` composers above |
| [`tests`](docs/modules/tests.md) | no | user-authored runtime assertions for `atomos build --test` |

Modules in the **Auto** column are auto-injected by the engine if the user
omits them, so a config with just `name:` still produces a working bootable
image. The CLI logs a one-line summary of every default that was applied so
you can see what fell back to which value.

Each module's full schema, examples, and the auto-derived test
endpoints it exposes are documented under [docs/modules/](docs/modules/README.md).
Adding a third-party module is described in
[docs/contributing-modules.md](docs/contributing-modules.md).

## Testing

The test suite has three layers, each addressing a different blast radius.

### Unit tests (fast, run on every commit)

```
make test
# or
go test -short ./...
```

Every internal package has a `_test.go` file colocated with its code. Tests
are written against the public interface of the package and use mocks
(`internal/modulekit/mockctx` for the executor / rootfs / context surface)
rather than spawning processes, so the suite finishes in well under a second.

| Package | What its tests verify |
|---|---|
| `internal/config` | YAML parse + validation; required-modules enforcement (six dedicated tests for `kernel-install` + `hostname`); schema versioning; lockfile round-trip |
| `internal/manifest` | Build manifest JSON round-trip |
| `internal/oci` | Tar extractor (file + symlink + dir + traversal rejection); reference parsing |
| `internal/cache` | `Digest` parse / format / equality |
| `internal/cache/tarstore` | Layer commit, restore, garbage collection on real tmp dirs |
| `internal/cache/btrfsstore` | Negative-path test for non-btrfs hosts; round-trip skipped when btrfs is unavailable |
| `internal/modulekit` | Registry register/get/duplicates/sort; path-traversal-safe rootfs (write/read/symlink/chmod with negative tests for `..` escape and absolute paths) |
| `internal/modulekit/helpers` | `Apt.Install`, `Apt.EnsureInstalled`, `Dpkg.Reconfigure`, `Files.WriteIfChanged`, `Files.EnsureLine` — argv assembly checked against a recording mock executor |
| `internal/executor` | Argv assembly with and without the `fakeroot` prefix |
| `internal/initramfs` | cpio newc round-trip; init symlink discovery (`/sbin/init`, `/lib/systemd/systemd`, error if neither, idempotent); zstd end-to-end |
| `internal/uki` | PE32+ parse + section append against a hand-built fixture; rejection when the stub has no header padding; section name overflow; null-termination of textual sections; kernel-version discovery |
| `internal/engine` | Cache key derivation (stable for canonical-equal `with`, changes on any input); planner chains parents correctly; rejection of unknown modules |
| `internal/modules/*` | Each of the eight modules has its own test file covering `Validate`, `Run` (against mock executor), and idempotency where relevant |

### QEMU integration tests (the load-bearing acceptance tests)

```
make test-all
# or, more focused:
go test -tags=qemu -timeout=10m ./test/qemu/...
```

There are two integration tests, both `//go:build qemu`-gated and both
auto-skipped if `qemu-system-x86_64` or OVMF is missing.

**`test/qemu/boot_test.go` — kernel boot smoke test.** Builds a minimal
image via `engine.BuildAll`, hands the UKI to QEMU + OVMF directly with
`-kernel`, and asserts that the serial console shows `systemd[1]:`, the
configured hostname, and a clean `Reached target poweroff.target`. This
test is the floor: if the kernel does not boot, nothing else is worth
running.

**`test/qemu/combined_test.go` — module assertion sweep.** This is
where the per-module behaviour is verified end-to-end. It writes a
fixture YAML that exercises every module's canonical configuration,
calls `internal/testharness.Run` (the same code path
`atomos build --test` uses — there is no separate "internal" test
framework), and reports each module's auto-derived assertion as a
named subtest:

```
=== RUN   TestCombinedImage/timezone:/etc/timezone
=== RUN   TestCombinedImage/timezone:/etc/localtime
=== RUN   TestCombinedImage/locale:/etc/default/locale
=== RUN   TestCombinedImage/hostname:running
=== RUN   TestCombinedImage/users:passwd/tester
…
```

Adding a new module to this test is one entry in `combinedYAML(...)`;
its `TestProducer.Tests()` is picked up automatically, so contributors
do not write per-module test wiring by hand. The principle behind what
each `Tests()` should assert is in
[docs/contributing-modules.md](docs/contributing-modules.md#writing-tests-for-a-module).

Typical timings on a developer laptop with KVM:

- First run (cold cache, full OCI pull + apt install): ~50 seconds for
  the kernel boot test, ~90 seconds for the combined sweep
- Subsequent runs (cache hit): ~7 seconds for kernel boot, ~18 seconds
  for the combined sweep

### Coverage

```
make coverage
# go test -short -count=1 -coverprofile=cover.out -covermode=atomic ./internal/...
# prints summary
```

Pure-Go logic targets 100% line coverage. The executor and the btrfs cache
driver are honest about their numbers: the executor's interesting behaviour
is in the kernel (namespace + chroot + exec), and the btrfs driver shells
out to `btrfs(8)`. Both are exercised end to end by the QEMU smoke test.

### Test isolation

Every test that touches the filesystem uses `t.TempDir()`. Cache state
between tests is isolated via the same mechanism, except the QEMU smoke
test which deliberately reuses `~/.cache/atomos` so the OCI image is not
pulled on every invocation.

## Caching and reproducibility

- Cache layout: `<cache-dir>/blobs/sha256/<digest>.tar.zst` (tar driver) or
  `<cache-dir>/subvols/<digest>` (btrfs driver). Auto-detected.
- Each step's cache key is `SHA256(parent || atomos_version || module_id ||
  canonical_yaml(with) || aux_inputs)`. Modules that read host-side files
  (e.g. `file-copy`) hash file content; the YAML alone is not enough.
- The build `name` is mixed into layer 0's key, so renaming a build (e.g.
  from `client-base` to `server-base`) gets a completely fresh chain
  even if every step is otherwise identical. Two builds with different
  names share nothing in the cache.
- The first successful build writes `atomos.lock` next to the YAML, pinning
  the resolved OCI digest. Subsequent builds reuse the pin until you pass
  `--refresh`.
- Failed builds preserve the failing step's working rootfs at
  `<cache-dir>/scratch/<step-id>-<short-key>/` for inspection. `cache prune`
  cleans these up.
- `atomos build --no-cache` re-runs every step in the plan even when its
  key is in the cache. The pre-existing layer is freed first (deleted on
  the tar backend; deleted-or-renamed on the btrfs backend depending on
  whether the mount allows unprivileged subvolume removal). Use it to
  pick up changes to upstream packages or to verify a build is
  reproducible from scratch.

## Dependencies

### To run `atomos build` (after the binary is built)

| Requirement | Mandatory | Notes |
|---|---|---|
| Linux kernel with `unprivileged_userns_clone=1` | **yes** | Default on Debian, Fedora, Arch. Ubuntu may need a sysctl flip. |
| `mksquashfs` from `squashfs-tools` | **yes** | Builds the read-only rootfs image. Atomos has no pure-Go alternative. |
| Internet (first build only) | **yes (once)** | To pull the Debian OCI image. Subsequent builds are offline. |
| btrfs filesystem under cache dir | optional | Enables the btrfs cache backend. Without it the tar backend is used automatically. |
| btrfs kernel module loaded | optional | Same — only needed for btrfs backend. |

**No required userspace packages** for plain `atomos build`. The OCI client,
cpio writer, zstd compressor, and PE writer are all linked into the binary.

`util-linux` provides `unshare(8)` and `newuidmap(1)` / `newgidmap(1)`, which
the executor uses to set up the rootless namespace with a multi-uid mapping
from `/etc/subuid`. These are present on every Debian/Ubuntu/Fedora install
by default; if `/etc/subuid` is empty for your user, the executor falls back
to single-uid mapping (which limits some Debian package installs that try to
chown to non-root inside the chroot — `fakeroot` inside the rootfs can
mediate, mirroring `mmdebstrap --mode=unshare`).

The btrfs cache backend additionally requires the `btrfs(8)` userspace tool;
without it the auto-selector falls back to the tar backend.

### To build `atomos` from source

| Requirement | Mandatory | Notes |
|---|---|---|
| Go ≥ 1.22 | yes | We use Go 1.24's `*os.Root` for path-traversal-safe rootfs ops. Go 1.22 works with a small back-port shim; recommend ≥ 1.24. |
| `make` | yes | Drives `make build`, `make test`, `make lint`. |
| `git` | yes | Just to clone. |

### To run the test suite

| Requirement | Mandatory | Notes |
|---|---|---|
| `go` toolchain | yes | Same version as for build. |
| `qemu-system-x86_64` | only for QEMU smoke test | Built tag `qemu` gates `test/qemu/...`. The test calls `t.Skip()` if absent. Other tests run without it. |
| `ovmf` package (UEFI firmware) | only for QEMU smoke test | Same — skipped if absent. Path is auto-discovered (`/usr/share/OVMF/OVMF_CODE_4M.fd` on Debian 13+, `/usr/share/OVMF/OVMF_CODE.fd` on older releases). |
| KVM kernel module | recommended for QEMU smoke test | The test passes `accel=kvm:tcg`, so without `/dev/kvm` it falls back to TCG (still works, ~3× slower). |

### Inside the produced rootfs (installed automatically by `kernel-install`)

The build pipeline puts these into the image — they are not host requirements,
they are image contents:

- `linux-image-amd64` (the kernel)
- `systemd`, `systemd-sysv` (PID 1 and SysV init compatibility)
- `systemd-boot-efi` (provides `/usr/lib/systemd/boot/efi/linuxx64.efi.stub`,
  read by atomos at UKI assembly time)
- `fakeroot` (used inside the chroot when postinst scripts chown to non-root)
- Anything additional listed in `kernel-install.with.packages` (e.g. firmware,
  microcode) and in any later `apt-install` steps

## Status

Pre-1.0. Schema version `1`. Breaking changes will bump the schema and be
called out in release notes.

## License

To be decided before public release.
